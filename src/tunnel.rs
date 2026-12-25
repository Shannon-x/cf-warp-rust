//! WireGuard 隧道句柄。内部持有 `ManagedTunnel`，对外暴露 `dial_tcp` /
//! `bind_udp`；通过 `ArcSwap` 支持热替换，supervisor 重建隧道时不需要把
//! 在飞的拨号请求全部锁住。
//!
//! 一个 [`Tunnel`] 对应 `[warp] tunnels` 里的一条隧道（一个 WARP 账号）。几条
//! 隧道之间怎么分配新连接见 `crate::pool`。

use crate::error::{Error, Result};
use crate::metrics::{M_ACTIVE_TUNNEL_GENERATIONS, M_TUNNEL_GENERATIONS_FORCED_RETIRE};
use arc_swap::ArcSwap;
use metrics::{counter, gauge};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, warn};
use wireguard_netstack::{
    ManagedTunnel, NetStack, StandbyTransport, TcpConnection as NetstackTcpConnection,
    UdpHandle as NetstackUdpHandle, WireGuardConfig,
};

/// 上游 TCP 连接租约。除了 netstack socket，还持有创建它的
/// `ManagedTunnel`，使隧道热替换时旧连接的 poll/WireGuard 任务不会
/// 被提前 abort。
pub struct TunnelTcpConnection {
    inner: NetstackTcpConnection,
    lease: Arc<TunnelGeneration>,
}

impl TunnelTcpConnection {
    pub async fn read(
        &self,
        buf: &mut [u8],
    ) -> std::result::Result<usize, wireguard_netstack::Error> {
        tokio::select! {
            biased;
            _ = self.lease.retired.cancelled() => Err(wireguard_netstack::Error::ConnectionClosed),
            result = self.inner.read(buf) => result,
        }
    }

    /// 等到 [`Self::read`] 会立刻有结果：有数据可读，或者对端已经关闭。
    ///
    /// 中继任务用它等数据，等到了再去拿读缓冲，空闲连接不必一直占着一块。
    pub async fn readable(&self) -> std::result::Result<(), wireguard_netstack::Error> {
        tokio::select! {
            biased;
            _ = self.lease.retired.cancelled() => Err(wireguard_netstack::Error::ConnectionClosed),
            _ = self.inner.readable() => Ok(()),
        }
    }

    pub async fn write_all(
        &self,
        data: &[u8],
    ) -> std::result::Result<(), wireguard_netstack::Error> {
        tokio::select! {
            biased;
            _ = self.lease.retired.cancelled() => Err(wireguard_netstack::Error::ConnectionClosed),
            result = self.inner.write_all(data) => result,
        }
    }

    pub fn shutdown(&self) {
        self.inner.shutdown();
    }
}

/// 上游 UDP socket 租约，与 [`TunnelTcpConnection`] 相同地保活旧隧道。
pub struct TunnelUdpHandle {
    inner: NetstackUdpHandle,
    lease: Arc<TunnelGeneration>,
}

impl TunnelUdpHandle {
    pub async fn send_to(
        &self,
        payload: &[u8],
        dest: SocketAddr,
    ) -> std::result::Result<(), wireguard_netstack::Error> {
        tokio::select! {
            biased;
            _ = self.lease.retired.cancelled() => {
                counter!(
                    "warp_rust_udp_tx_dropped_total",
                    "reason" => "generation_retired"
                ).increment(1);
                Err(wireguard_netstack::Error::ConnectionClosed)
            },
            result = self.inner.send_to(payload, dest) => result,
        }
    }

    pub async fn recv_from(
        &self,
        buf: &mut [u8],
        timeout: Duration,
    ) -> std::result::Result<(usize, SocketAddr), wireguard_netstack::Error> {
        tokio::select! {
            biased;
            _ = self.lease.retired.cancelled() => Err(wireguard_netstack::Error::ConnectionClosed),
            result = self.inner.recv_from(buf, timeout) => result,
        }
    }
}

const DEFAULT_TUNNEL_DRAIN_GRACE: Duration = Duration::from_secs(5 * 60);
/// **故障恢复**时旧代际的 drain 窗口，远短于正常刷新的 5 分钟。
///
/// 旧代际是因为被判定不健康才被替换的，挂在它上面的连接基本不可能自行恢复
/// （现场表现为一律拨号超时）。但它们在被 retire 之前会一直占着全局
/// `max_concurrent_connections` 名额，于是新请求被 `连接被拒绝：达到
/// max_concurrent_connections` 挡在门外——故障被硬生生延长整整 5 分钟。
/// 现场时间线里 07:11:39 重建、07:16:39 旧隧道才退休，正好是这个常量。
///
/// 15 秒足够让真正还在传输的连接收尾（它们本来也熬不过一个 12s 的拨号超时），
/// 又能迅速把名额还给新请求。
const DEFAULT_TUNNEL_RECOVERY_DRAIN_GRACE: Duration = Duration::from_secs(15);
/// **换出口 IP** 时旧代际的 drain 窗口。
///
/// 旧隧道本身是好的，只是出口 IP 被 Google 判得不对；新旧两条用的是不同的密钥，
/// 互不干扰。现场实测（两台机器，各 1200 到 1600 条在途连接）大约三成的连接会活过
/// 5 分钟，按 5 分钟强制退休就等于每换一次 IP 切断几百条好好的连接。放长到 30 分钟，
/// 上面的连接全部结束时代际会自己提前释放，不会白占资源。
const DEFAULT_TUNNEL_EXIT_ROTATION_DRAIN_GRACE: Duration = Duration::from_secs(30 * 60);
const DEFAULT_TUNNEL_MAX_GENERATION_AGE: Duration = Duration::from_secs(26 * 60 * 60);
/// 无论绝对寿命怎么压缩，被替换的代际都至少保留这么长的 drain 窗口。
///
/// 一个正好活过 `max_age` 才被替换的代际同样承载着在途连接；把 drain 直接归零
/// 会让它们被硬切在半路（而 relay 会把这种切断翻译成对客户端的干净 FIN，看起来
/// 就像响应正常结束）。绝对寿命的作用是**压缩** drain 窗口，不是消灭它。
const MIN_TUNNEL_DRAIN_GRACE: Duration = Duration::from_secs(30);
static NEXT_GENERATION_ID: AtomicU64 = AtomicU64::new(1);

/// 替换隧道的原因。决定旧代际能 drain 多久——这两种情形对「旧隧道还有没有
/// 救」的判断完全相反，不能共用一个窗口。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReplaceReason {
    /// 周期性配置刷新。旧隧道大概率仍然可用，给足 drain 窗口让长连接自然结束。
    Refresh,
    /// 故障恢复。旧隧道已被判定不健康，继续占着连接名额只会挤掉新请求。
    Recovery,
    /// 换出口 IP。旧隧道是健康的，让上面的连接尽量自己结束。
    ExitRotation,
}

#[derive(Clone, Copy)]
struct GenerationPolicy {
    drain_grace: Duration,
    recovery_drain_grace: Duration,
    exit_rotation_drain_grace: Duration,
    max_age: Duration,
}

impl GenerationPolicy {
    fn grace_for(&self, reason: ReplaceReason) -> Duration {
        match reason {
            ReplaceReason::Refresh => self.drain_grace,
            ReplaceReason::Recovery => self.recovery_drain_grace,
            ReplaceReason::ExitRotation => self.exit_rotation_drain_grace,
        }
    }
}

impl Default for GenerationPolicy {
    fn default() -> Self {
        Self {
            drain_grace: DEFAULT_TUNNEL_DRAIN_GRACE,
            recovery_drain_grace: DEFAULT_TUNNEL_RECOVERY_DRAIN_GRACE,
            exit_rotation_drain_grace: DEFAULT_TUNNEL_EXIT_ROTATION_DRAIN_GRACE,
            max_age: DEFAULT_TUNNEL_MAX_GENERATION_AGE,
        }
    }
}

/// 一个刚被替换掉的代际还能再存活多久。
///
/// 语义（注意不是「每个 generation 有 26 小时绝对寿命」——活跃代际不受任何
/// 定时器约束，只有**被替换后**才开始计时）：
/// - 起点是 `reason` 对应的 grace：正常刷新 5 分钟，故障恢复 15 秒，换出口 IP
///   30 分钟；
/// - 换出口 IP 时不按年龄压缩：用得越久的出口越稳，上面的长连接也越多，压缩只会
///   让「稳定了一天多才换一次」的机器反而在 30 秒后被切断；
/// - 代际已经很老时，用 `max_age - age` 压缩这个窗口，使总寿命收敛到
///   `created_at + max_age`；
/// - 但压缩有下限，绝不会退化成立即硬切。下限本身还要再 `min` 一次 grace，
///   这样故障恢复的 15 秒不会被 30 秒的下限反过来拉长。
fn retirement_delay(age: Duration, policy: GenerationPolicy, reason: ReplaceReason) -> Duration {
    let grace = policy.grace_for(reason);
    if reason == ReplaceReason::ExitRotation {
        return grace;
    }
    grace
        .min(policy.max_age.saturating_sub(age))
        .max(MIN_TUNNEL_DRAIN_GRACE.min(grace))
}

/// 决定「一条隧道是谁」的那部分配置：密钥、隧道内地址，以及 netstack 的形状。
///
/// 两份配置的 `TunnelIdentity` 相同，就意味着新配置可以直接套在**现有的**
/// netstack 上——只换外层 UDP socket 与 WireGuard 会话即可（见
/// [`Tunnel::reconnect_in_place`]），不需要再起一条隧道。endpoint 及其候选列表
/// 刻意不在其中：换 endpoint 正是原地重连要做的事。
#[derive(Clone, PartialEq, Eq)]
struct TunnelIdentity {
    private_key: [u8; 32],
    peer_public_key: [u8; 32],
    preshared_key: Option<[u8; 32]>,
    tunnel_ip: std::net::Ipv4Addr,
    tunnel_ipv6: Option<std::net::Ipv6Addr>,
    keepalive_seconds: Option<u16>,
    mtu: Option<u16>,
    tcp_buffer_size: Option<usize>,
    reserved: Option<[u8; 3]>,
    netstack_shards: Option<usize>,
}

impl TunnelIdentity {
    fn of(cfg: &WireGuardConfig) -> Self {
        Self {
            private_key: cfg.private_key,
            peer_public_key: cfg.peer_public_key,
            preshared_key: cfg.preshared_key,
            tunnel_ip: cfg.tunnel_ip,
            tunnel_ipv6: cfg.tunnel_ipv6,
            keepalive_seconds: cfg.keepalive_seconds,
            mtu: cfg.mtu,
            tcp_buffer_size: cfg.tcp_buffer_size,
            reserved: cfg.reserved,
            netstack_shards: cfg.netstack_shards,
        }
    }
}

struct TunnelGeneration {
    id: u64,
    /// 所属隧道的编号，写进指标的 `tunnel` 标签。
    tunnel: Arc<str>,
    managed: ManagedTunnel,
    /// 建立这个代际时所用配置的身份部分；用于判断新配置能否原地套用。
    identity: TunnelIdentity,
    retired: CancellationToken,
    created_at: Instant,
}

impl TunnelGeneration {
    fn new(connected: ConnectedTunnel, tunnel: Arc<str>) -> Self {
        let id = NEXT_GENERATION_ID.fetch_add(1, Ordering::Relaxed);
        gauge!(M_ACTIVE_TUNNEL_GENERATIONS, "tunnel" => tunnel.to_string()).increment(1.0);
        Self {
            id,
            tunnel,
            identity: TunnelIdentity::of(&connected.config),
            managed: connected.managed,
            retired: CancellationToken::new(),
            created_at: Instant::now(),
        }
    }

    fn schedule_retirement(self: &Arc<Self>, policy: GenerationPolicy, reason: ReplaceReason) {
        let delay = retirement_delay(self.created_at.elapsed(), policy, reason);
        let weak = Arc::downgrade(self);
        let id = self.id;
        if delay.is_zero() {
            self.force_retire();
            return;
        }
        match tokio::runtime::Handle::try_current() {
            Ok(handle) => {
                handle.spawn(async move {
                    tokio::time::sleep(delay).await;
                    // Weak 不会为了计时器保活旧 tunnel；只有仍有连接 lease 时才强退。
                    if let Some(generation) = weak.upgrade() {
                        warn!(
                            tunnel = %generation.tunnel,
                            generation = id,
                            ?delay,
                            ?reason,
                            "retiring drained tunnel generation"
                        );
                        generation.force_retire();
                    }
                });
            }
            Err(_) => {
                // replace 正常只会在 Tokio runtime 内调用；防御性地避免无 runtime
                // 时把旧 generation 永久保留。
                self.force_retire();
            }
        }
    }

    fn force_retire(&self) {
        if !self.retired.is_cancelled() {
            self.retired.cancel();
            counter!(
                M_TUNNEL_GENERATIONS_FORCED_RETIRE,
                "tunnel" => self.tunnel.to_string()
            )
            .increment(1);
        }
    }
}

impl Drop for TunnelGeneration {
    fn drop(&mut self) {
        gauge!(M_ACTIVE_TUNNEL_GENERATIONS, "tunnel" => self.tunnel.to_string()).decrement(1.0);
        debug!(generation = self.id, "tunnel generation dropped");
    }
}

pub struct Tunnel {
    /// 隧道编号（`[warp] tunnels` 里的第几条），写进指标的 `tunnel` 标签。
    label: Arc<str>,
    /// 账号还没准备好、或者重建期间为 `None`；此时拨号会返回 `TunnelNotReady`。
    inner: ArcSwap<Option<Arc<TunnelGeneration>>>,
    generation_policy: GenerationPolicy,
}

/// 已完成握手的候选隧道，以及它实际使用的配置。WARP ingress 在默认端口
/// 不可达时可能通过备用 UDP 端口建联；调用方必须保存 `config`，否则下一轮
/// reconnect 又会退回原来的坏端口。
pub struct ConnectedTunnel {
    pub managed: ManagedTunnel,
    pub config: WireGuardConfig,
}

impl ConnectedTunnel {
    /// 通过这条**尚未启用**的候选隧道拨号，用于在切换之前先验证它的出口。
    pub fn probe_dialer(&self) -> ProbeDialer {
        ProbeDialer {
            netstack: self.managed.netstack(),
            has_ipv6: self.managed.wg_tunnel().tunnel_ipv6().is_some(),
            _lease: None,
        }
    }
}

/// 绑定到某一条具体隧道（当前活跃的，或还没启用的候选）的探测拨号句柄。
///
/// 探测要回答的问题是「**这条**隧道的出口怎么样」，所以不能走
/// [`Tunnel::dial_tcp`]——那永远拨的是当前活跃代际。
#[derive(Clone)]
pub struct ProbeDialer {
    netstack: Arc<NetStack>,
    has_ipv6: bool,
    /// 探测活跃隧道时持有代际租约，保证探测期间它的后台任务不会被回收。
    _lease: Option<Arc<TunnelGeneration>>,
}

impl ProbeDialer {
    pub fn has_ipv6(&self) -> bool {
        self.has_ipv6
    }

    pub async fn dial(&self, addr: SocketAddr) -> Result<NetstackTcpConnection> {
        NetstackTcpConnection::connect(self.netstack.clone(), addr)
            .await
            .map_err(|e| Error::Dial {
                addr,
                source: Box::new(e),
            })
    }
}

/// [`Tunnel::reconnect_in_place`] 的结果。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InPlaceOutcome {
    /// 传输层已切到这个 endpoint；netstack 与其上的全部连接原样保留。
    Switched(SocketAddr),
    /// 新配置的密钥 / 隧道地址 / netstack 形状变了，无法原地套用，必须整条重建。
    IdentityChanged,
}

// Cloudflare WARP WireGuard ingress 的官方端口集合。API 通常返回 2408；部分
// VPS/运营商会限制该端口，但允许同一 ingress IP 的 IPsec 兼容端口。
const WARP_WG_FALLBACK_PORTS: [u16; 4] = [2408, 500, 1701, 4500];

fn endpoint_ports(original_port: u16) -> Vec<u16> {
    let mut ports = Vec::with_capacity(1 + WARP_WG_FALLBACK_PORTS.len());
    ports.push(original_port);
    ports.extend(
        WARP_WG_FALLBACK_PORTS
            .into_iter()
            .filter(|port| *port != original_port),
    );
    ports
}

/// 展开为真正要尝试的 `(IP, port)` 列表。当前 active endpoint 永远排第一，
/// 然后按 DNS/API 候选顺序扩展；每个 IP 都尝试原端口和 WARP 备用端口。
fn endpoint_attempts(cfg: &WireGuardConfig) -> Vec<SocketAddr> {
    let mut bases = Vec::new();
    bases.push(cfg.peer_endpoint);
    for endpoint in &cfg.peer_endpoint_candidates {
        if !bases.contains(endpoint) {
            bases.push(*endpoint);
        }
    }

    let mut attempts = Vec::new();
    // 先让每个 IP 都有一次原端口机会，避免在一个坏 IP 上串行耗尽四个端口
    // 之后才切到下一枚 A/AAAA。
    for base in &bases {
        if !attempts.contains(base) {
            attempts.push(*base);
        }
    }
    for base in bases {
        for port in endpoint_ports(base.port()) {
            let candidate = SocketAddr::new(base.ip(), port);
            if !attempts.contains(&candidate) {
                attempts.push(candidate);
            }
        }
    }
    attempts
}

/// 把 `endpoint` 挪到候选列表末尾（列表里只有它一个时保持不变）。
fn demote_endpoint(attempts: &mut Vec<SocketAddr>, endpoint: SocketAddr) {
    if attempts.len() > 1 {
        if let Some(index) = attempts.iter().position(|candidate| *candidate == endpoint) {
            let demoted = attempts.remove(index);
            attempts.push(demoted);
        }
    }
}

/// 两份配置是否描述同一条隧道（密钥、隧道地址、netstack 形状都相同）。
/// 相同则新配置可以经 [`Tunnel::reconnect_in_place`] 原地套用。
pub fn same_identity(a: &WireGuardConfig, b: &WireGuardConfig) -> bool {
    TunnelIdentity::of(a) == TunnelIdentity::of(b)
}

const MAX_PARALLEL_ENDPOINT_ATTEMPTS: usize = 2;

/// 依次（最多两路并行）尝试 `attempts` 里的 endpoint，返回第一个成功的结果。
///
/// 每完成一个就补一个，始终最多两路握手：既避免用同一 keypair 无界并发握手，
/// 又让不同 IP 尽早参与竞争。第一个候选给 10s，其余 5s。全部失败时返回每个
/// endpoint 的失败原因。
async fn race_endpoints<T, F, Fut>(
    attempts: Vec<SocketAddr>,
    connect: F,
) -> std::result::Result<(SocketAddr, T), Vec<(SocketAddr, String)>>
where
    T: Send + 'static,
    F: Fn(SocketAddr, Duration) -> Fut,
    Fut: std::future::Future<Output = wireguard_netstack::Result<T>> + Send + 'static,
{
    let mut pending = attempts.into_iter().enumerate();
    let mut probes = tokio::task::JoinSet::new();
    let spawn_next =
        |probes: &mut tokio::task::JoinSet<_>,
         pending: &mut std::iter::Enumerate<std::vec::IntoIter<SocketAddr>>| {
            if let Some((index, endpoint)) = pending.next() {
                let timeout = if index == 0 {
                    Duration::from_secs(10)
                } else {
                    Duration::from_secs(5)
                };
                let attempt = connect(endpoint, timeout);
                probes.spawn(async move { (endpoint, attempt.await) });
                true
            } else {
                false
            }
        };
    for _ in 0..MAX_PARALLEL_ENDPOINT_ATTEMPTS {
        if !spawn_next(&mut probes, &mut pending) {
            break;
        }
    }

    let mut failures = Vec::new();
    while let Some(joined) = probes.join_next().await {
        let _ = spawn_next(&mut probes, &mut pending);
        match joined {
            Ok((endpoint, Ok(value))) => {
                probes.shutdown().await;
                return Ok((endpoint, value));
            }
            Ok((endpoint, Err(e))) => {
                warn!(
                    peer = %endpoint,
                    error = %e,
                    "WireGuard endpoint attempt failed"
                );
                failures.push((endpoint, e.to_string()));
            }
            // JoinError 没有对应的 endpoint；用 UNSPECIFIED:0 占位，并让它
            // 落进 firewall_hint 的「非 EPERM」分支从而抑制误报提示。
            Err(e) => failures.push((
                SocketAddr::new(IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED), 0),
                format!("endpoint probe task failed: {e}"),
            )),
        }
    }
    Err(failures)
}

fn all_endpoints_failed(failures: &[(SocketAddr, String)]) -> Error {
    let detail = failures
        .iter()
        .map(|(endpoint, message)| format!("{endpoint}: {message}"))
        .collect::<Vec<_>>()
        .join("; ");
    Error::other(format!(
        "all WARP WireGuard endpoint candidates failed: {detail}{}",
        firewall_hint(failures)
    ))
}

/// 从错误文案里回捞 `(os error N)` 里的 N。
///
/// 隧道构造失败在 vendored crate 里被逐层包成 `String`，结构化的 `io::Error`
/// 早已丢失，只能从 Display 里往回解析。但**errno 数字比文案稳健得多**：同一个
/// errno 在不同平台的文案并不一样，例如 EADDRNOTAVAIL 在 macOS 是
/// `"Can't assign requested address"`、在 Linux 是 `"Cannot assign requested
/// address"`，靠文案匹配必然漏掉一半平台。
fn os_errno(failure: &str) -> Option<i32> {
    const MARKER: &str = "(os error ";
    let start = failure.rfind(MARKER)? + MARKER.len();
    let rest = &failure[start..];
    rest[..rest.find(')')?].trim().parse().ok()
}

/// 「该地址族 / 路由在本机根本不可用」这一类失败，与本机防火墙无关。
///
/// v0.4.5 把 DNS 的全部 A/AAAA 和 API 的 v4/v6 都放进候选之后，纯 IPv4 的 VPS
/// 上必然会出现 IPv6 尝试失败（Docker 默认关 IPv6 → EAFNOSUPPORT；有模块但无
/// 全局路由 → ENETUNREACH；有默认路由但网关不可达 → EHOSTUNREACH）。如果把
/// 这些也算进 EPERM 判断，`all()` 永远是 false，v0.4.3 起就有的防火墙提示在真实
/// 环境里 100% 出不来——而单元测试只喂纯 IPv4 的 EPERM 字符串，所以测试还是全绿。
///
/// 注意这里**不能**顺手把 EACCES 也算进来：`ip route add prohibit` 给的正是
/// EACCES，那是需要用户干预的策略性拒绝，应当留在判据里。
fn is_address_family_unavailable(failure: &str) -> bool {
    use std::io::ErrorKind;
    // 首选 errno→ErrorKind：它跟着当前平台走，未来新增的 errno 映射也能自动吃到。
    if let Some(errno) = os_errno(failure) {
        if matches!(
            std::io::Error::from_raw_os_error(errno).kind(),
            ErrorKind::NetworkUnreachable
                | ErrorKind::HostUnreachable
                | ErrorKind::NetworkDown
                | ErrorKind::AddrNotAvailable
        ) {
            return true;
        }
    }
    // 文案兜底，两个原因缺一不可：
    // 1. errno **数值是平台相关的**——`from_raw_os_error(97)` 在 Linux 上是
    //    EAFNOSUPPORT，在 macOS 上却是 ENOLINK。上面那步只在「文案和二进制来自
    //    同一平台」时准确，跨平台的日志/固定字符串会落空。
    // 2. EAFNOSUPPORT / EPFNOSUPPORT 在任何平台都没有专属 ErrorKind（都落到
    //    Uncategorized），只能按文案。
    // 因此这里把 Linux 与 macOS 两套 Display 文案都列全。
    const UNAVAILABLE_TEXTS: [&str; 6] = [
        // EAFNOSUPPORT / EPFNOSUPPORT：
        // "Address family not supported by protocol[ family]" / "Protocol family not supported"
        "family not supported",
        "Network is unreachable",          // ENETUNREACH
        "No route to host",                // EHOSTUNREACH
        "Network is down",                 // ENETDOWN
        "Cannot assign requested address", // EADDRNOTAVAIL (Linux)
        "Can't assign requested address",  // EADDRNOTAVAIL (macOS)
    ];
    UNAVAILABLE_TEXTS.iter().any(|text| failure.contains(text))
}

/// 当所有**与防火墙相关**的 endpoint 尝试都是 EPERM（内核对 sendto 返回
/// "Operation not permitted"）时，返回一条本机防火墙放行提示；否则返回空串。
///
/// 关键：用精确 Display 文案 `"Operation not permitted"` 判断，而不是
/// `contains("os error 1")`——后者会把 `os error 10/13/101/111`（网络不可达 /
/// 权限拒绝 / 连接拒绝等）误判成 EPERM。提示里只列**实际被 EPERM 拒绝**的
/// 那些 IP，避免把一长串无关候选塞进 iptables 建议里。
fn firewall_hint(failures: &[(SocketAddr, String)]) -> String {
    let relevant: Vec<&(SocketAddr, String)> = failures
        .iter()
        .filter(|(_, message)| !is_address_family_unavailable(message))
        .collect();
    if relevant.is_empty()
        || !relevant
            .iter()
            .all(|(_, message)| message.contains("Operation not permitted"))
    {
        return String::new();
    }

    let mut blocked_ips: Vec<IpAddr> = Vec::new();
    for (endpoint, _) in &relevant {
        if !blocked_ips.contains(&endpoint.ip()) {
            blocked_ips.push(endpoint.ip());
        }
    }
    let peers = blocked_ips
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(", ");
    let rules = blocked_ips
        .iter()
        .map(|ip| {
            let tool = if ip.is_ipv4() {
                "iptables"
            } else {
                "ip6tables"
            };
            format!("{tool} -A OUTPUT -p udp -d {ip} -j ACCEPT")
        })
        .collect::<Vec<_>>()
        .join("; ");
    format!(
        " —— 所有可判定的尝试都是 EPERM，通常是本机防火墙(iptables/nftables OUTPUT)拦截了\
         到 WARP endpoint [{peers}] 的出站 UDP。请放行到这些地址的\
         2408/500/1701/4500（例：`{rules}`）"
    )
}

impl Tunnel {
    /// 第 `index` 条隧道的句柄，里面还没有隧道：账号准备好、握手完成之后用
    /// [`Self::replace`] 装进去。在那之前拨号返回 `TunnelNotReady`。
    pub fn empty(index: usize) -> Arc<Self> {
        Arc::new(Self {
            label: Arc::from(index.to_string()),
            inner: ArcSwap::new(Arc::new(None)),
            generation_policy: GenerationPolicy::default(),
        })
    }

    /// 现在能不能经它拨号（已经建好，而且没有被退休）。
    pub fn is_ready(&self) -> bool {
        self.live_generation().is_ok()
    }

    /// 整条重建：新起一套 WireGuard 会话 + netstack，并原子地替换掉原来的隧道。
    ///
    /// 只应在身份（密钥 / 隧道地址）变了的时候使用。身份没变时应当走
    /// [`Self::reconnect_in_place`]：用同一把密钥同时跑两条隧道，Cloudflare 只会
    /// 把回程流量发给最近一次认证成功的那个源地址，新旧两套 netstack 会互相
    /// RST 对方的连接。
    ///
    /// `reason` 决定旧代际的 drain 窗口：故障恢复时旧隧道已经不可用，必须尽快
    /// 把它占用的连接名额还回来，不能按正常刷新那样 drain 5 分钟。
    pub async fn rebuild(
        &self,
        cfg: WireGuardConfig,
        reason: ReplaceReason,
    ) -> Result<WireGuardConfig> {
        info!(?reason, "rebuilding WireGuard tunnel");
        let connected = Self::connect_candidate(cfg).await?;
        let active_config = connected.config.clone();
        self.replace(connected, reason);
        Ok(active_config)
    }

    /// 原地重连：保留 netstack 和上面的全部 TCP/UDP 连接，只换掉外层 UDP socket
    /// 与 WireGuard 会话。
    ///
    /// 这是故障恢复的首选手段。旧实现每次「重连」都新建一个隧道代际并在 15 秒后
    /// 强制退休旧代际——也就是说，哪怕只是一次探针抖动，所有在途连接都会被切断；
    /// 而这里换完传输层之后，连接只是经历一次 TCP 重传。
    ///
    /// 备用传输层先在旁路完成握手，成功了才切换；全部 endpoint 都握手失败时
    /// 现有传输层原封不动。
    ///
    /// `prefer_other_endpoints`：把当前 endpoint 挪到候选列表末尾。第一次重连
    /// 仍然先试当前 endpoint（多数故障是本机 NAT 映射或会话状态失效，换个
    /// socket 重新握手就好）；如果这样重连之后还是不通，说明这个 ingress 握手
    /// 正常但数据面有问题，下一次就应当优先换一个 IP / 端口。
    pub async fn reconnect_in_place(
        &self,
        cfg: &WireGuardConfig,
        prefer_other_endpoints: bool,
    ) -> Result<InPlaceOutcome> {
        let generation = self.live_generation()?;
        if generation.identity != TunnelIdentity::of(cfg) {
            return Ok(InPlaceOutcome::IdentityChanged);
        }
        let wg = generation.managed.wg_tunnel();
        let previous = wg.peer_endpoint();
        let mut attempts = endpoint_attempts(cfg);
        if prefer_other_endpoints {
            demote_endpoint(&mut attempts, previous);
        }
        let raced = race_endpoints(attempts, |endpoint, timeout| {
            let wg = wg.clone();
            async move { wg.prepare_transport(endpoint, timeout).await }
        })
        .await;
        match raced {
            Ok((endpoint, standby)) => {
                wg.activate_transport(standby).await;
                // 让各 shard 立刻跑一轮：积压在发送缓冲里的段不必等重传定时器。
                generation.managed.netstack().kick();
                info!(
                    generation = generation.id,
                    previous = %previous,
                    active = %endpoint,
                    "WireGuard transport reconnected in place; existing connections preserved"
                );
                Ok(InPlaceOutcome::Switched(endpoint))
            }
            Err(failures) => Err(all_endpoints_failed(&failures)),
        }
    }

    /// 建立且完成握手的候选隧道，但不改动当前流量。按 DNS/API 返回的 IP 顺序，
    /// 对每个 IP 尝试原端口及 WARP 备用端口。
    ///
    /// 竞速的是**未确认的握手**，不是整条隧道：只有胜出的那个端点才会向对端
    /// 确认并起后台任务。此前是两条完整的隧道并行建联、各自确认，而对端只认
    /// 后确认的那个会话——只要输家比赢家晚确认，赢家就会单向黑洞约 15 秒，
    /// 健康探针随即失败并再次触发重连。
    pub async fn connect_candidate(cfg: WireGuardConfig) -> Result<ConnectedTunnel> {
        let original = cfg.peer_endpoint;
        let raced = race_endpoints(endpoint_attempts(&cfg), |endpoint, timeout| {
            let cfg = cfg.clone();
            async move { StandbyTransport::prepare(&cfg, endpoint, timeout).await }
        })
        .await;
        match raced {
            Ok((endpoint, standby)) => {
                if endpoint != original {
                    warn!(
                        original = %original,
                        active = %endpoint,
                        "WireGuard connected through fallback endpoint"
                    );
                }
                let mut config = cfg;
                config.peer_endpoint = endpoint;
                let managed = ManagedTunnel::from_standby(&config, standby).await?;
                Ok(ConnectedTunnel { managed, config })
            }
            Err(failures) => Err(all_endpoints_failed(&failures)),
        }
    }

    /// 候选隧道和账号都已验证/持久化后，做最后的原子切换。句柄里还没有隧道时
    /// 就是把第一条装进去。
    pub fn replace(&self, new: ConnectedTunnel, reason: ReplaceReason) {
        let new = Arc::new(TunnelGeneration::new(new, self.label.clone()));
        let old = self.inner.swap(Arc::new(Some(new)));
        if let Some(old) = old.as_ref() {
            old.schedule_retirement(self.generation_policy, reason);
            debug!(
                generation = old.id,
                ?reason,
                grace = ?self.generation_policy.grace_for(reason),
                max_age = ?self.generation_policy.max_age,
                "previous tunnel generation draining"
            );
        }
    }

    /// 通过当前活跃隧道拨号的探测句柄。
    pub fn probe_dialer(&self) -> Result<ProbeDialer> {
        let generation = self.live_generation()?;
        Ok(ProbeDialer {
            netstack: generation.managed.netstack(),
            has_ipv6: generation.managed.wg_tunnel().tunnel_ipv6().is_some(),
            _lease: Some(generation),
        })
    }

    /// 当前代际的编号；隧道还没建好时为 `None`。换了账号（也就换了出口 IP）编号
    /// 就变，原地重连不变。
    pub fn generation_id(&self) -> Option<u64> {
        self.live_generation().ok().map(|generation| generation.id)
    }

    /// 旧代际按 `reason` 对应的窗口 drain 多久后会被强制退休。
    pub fn drain_grace(&self, reason: ReplaceReason) -> Duration {
        self.generation_policy.grace_for(reason)
    }

    /// 距上次成功的 WireGuard 握手过了多久；从未握手成功时为 `None`。
    ///
    /// 活跃会话每 ~120s 会重新握手，所以这个值显著超过 120s 就说明会话已经
    /// 陈旧——此时拨号必然失败，健康探针不必再干等一个完整的 8s 超时。
    /// 这个能力 vendored crate 一直提供，但在 v0.4.5 之前 `src/` 里零调用。
    pub fn time_since_last_handshake(&self) -> Option<Duration> {
        let snapshot = self.inner.load_full();
        snapshot
            .as_ref()
            .as_ref()
            .and_then(|generation| generation.managed.time_since_last_handshake())
    }

    /// 取当前代际的快照。已经被退休的代际视同「隧道未就绪」。
    ///
    /// `load_full()` 与 swap 之间存在天然的快照竞态，而 `dial_tcp` 的 connect 还
    /// 会 await 数秒——期间代际可能被 `clear()` 或零延迟退休分支同步 cancel 掉。
    /// 如果不查这一下，调用方会拿到一个 lease 已失效的连接：SOCKS5 先回成功应答，
    /// 客户端紧接着读到 0 字节干净关闭，看起来就像「服务器返回了空响应」。
    fn live_generation(&self) -> Result<Arc<TunnelGeneration>> {
        let snapshot = self.inner.load_full();
        let generation = match snapshot.as_ref() {
            Some(t) => t.clone(),
            None => return Err(Error::TunnelNotReady),
        };
        if generation.retired.is_cancelled() {
            return Err(Error::TunnelNotReady);
        }
        Ok(generation)
    }

    /// 通过隧道拨号一个 TCP 目标。处于重建窗口期时返回 `TunnelNotReady`，
    /// SOCKS5 客户端通常会自动重试。
    pub async fn dial_tcp(&self, addr: SocketAddr) -> Result<TunnelTcpConnection> {
        // 从 Option 里 clone 出内层的 `Arc<TunnelGeneration>` —— 这样既不阻塞下
        // 一次 swap，也保证当前这条连接的整个生命周期里底层隧道不会被释放。
        let generation = self.live_generation()?;

        let inner = NetstackTcpConnection::connect(generation.managed.netstack(), addr)
            .await
            .map_err(|e| Error::Dial {
                addr,
                source: Box::new(e),
            })?;
        // connect 期间可能过去好几秒，出来后再确认一次代际仍然有效，避免把一条
        // 注定立刻被切断的连接交给客户端。
        if generation.retired.is_cancelled() {
            return Err(Error::TunnelNotReady);
        }
        Ok(TunnelTcpConnection {
            inner,
            lease: generation,
        })
    }

    /// 在隧道 netstack 内分配一个用户态 IPv4 UDP socket（ephemeral 端口）。
    pub fn bind_udp(&self) -> Result<TunnelUdpHandle> {
        let generation = self.live_generation()?;
        let inner = generation.managed.netstack().create_udp_socket(0)?;
        Ok(TunnelUdpHandle {
            inner,
            lease: generation,
        })
    }

    /// v0.2.2：在隧道 netstack 内分配一个用户态 IPv6 UDP socket。
    /// 如果 WARP 未提供 IPv6 tunnel 地址（即非双栈），返回 `Ok(None)`。
    pub fn bind_udp_v6(&self) -> Result<Option<TunnelUdpHandle>> {
        let generation = self.live_generation()?;
        if generation.managed.wg_tunnel().tunnel_ipv6().is_none() {
            return Ok(None);
        }
        let inner = generation
            .managed
            .netstack()
            .create_udp_socket_with(0, true)?;
        Ok(Some(TunnelUdpHandle {
            inner,
            lease: generation,
        }))
    }

    /// 释放内部隧道（主要供优雅停机调用）。
    pub fn clear(&self) {
        let old = self.inner.swap(Arc::new(None));
        if let Some(old) = old.as_ref() {
            old.force_retire();
        }
    }

    /// 隧道当前是否具备 IPv6 出口（WARP 双栈时为 true）。
    ///
    /// 拨号层据此过滤 v6 候选：向无 v6 的隧道拨 v6 目标必定在 netstack 里触发
    /// `Ipv6NotSupported`——既浪费一次 socket 分配，历史上也是泄漏触发点（现已被
    /// `TcpConnection::connect` 的 RAII guard 兜底，但仍应从源头省掉无谓拨号）。
    pub fn has_ipv6(&self) -> bool {
        let snapshot = self.inner.load_full();
        snapshot
            .as_ref()
            .as_ref()
            .map(|t| t.managed.wg_tunnel().tunnel_ipv6().is_some())
            .unwrap_or(false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::net::{IpAddr, Ipv4Addr};

    #[test]
    fn endpoint_fallback_keeps_api_port_first_without_duplicates() {
        assert_eq!(endpoint_ports(2408), vec![2408, 500, 1701, 4500]);
        assert_eq!(endpoint_ports(500), vec![500, 2408, 1701, 4500]);
        assert_eq!(endpoint_ports(12345), vec![12345, 2408, 500, 1701, 4500]);
    }

    fn ip() -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(162, 159, 192, 1))
    }

    fn config_with_candidates() -> WireGuardConfig {
        WireGuardConfig {
            private_key: [1u8; 32],
            peer_public_key: [2u8; 32],
            peer_endpoint: "162.159.192.1:2408".parse().unwrap(),
            peer_endpoint_candidates: vec![
                "162.159.192.1:2408".parse().unwrap(),
                "162.159.193.1:500".parse().unwrap(),
                "[2606:4700::1]:2408".parse().unwrap(),
            ],
            tunnel_ip: Ipv4Addr::new(172, 16, 0, 2),
            tunnel_ipv6: None,
            preshared_key: None,
            keepalive_seconds: Some(25),
            mtu: Some(1280),
            tcp_buffer_size: Some(4096),
            reserved: Some([1, 2, 3]),
            netstack_shards: Some(2),
            tcp_buffer_budget: None,
        }
    }

    /// 原地重连的前提是「身份没变」。endpoint 及其候选列表不属于身份——换
    /// endpoint 正是原地重连要做的事；而密钥、隧道地址、reserved、MTU 任何一项
    /// 变了，都必须整条重建。
    #[test]
    fn tunnel_identity_ignores_endpoints_but_tracks_everything_else() {
        let base = config_with_candidates();
        let identity = TunnelIdentity::of(&base);

        let mut moved = base.clone();
        moved.peer_endpoint = "162.159.193.1:500".parse().unwrap();
        moved.peer_endpoint_candidates.clear();
        assert!(identity == TunnelIdentity::of(&moved));

        let mut rekeyed = base.clone();
        rekeyed.private_key = [9u8; 32];
        assert!(identity != TunnelIdentity::of(&rekeyed));

        let mut readdressed = base.clone();
        readdressed.tunnel_ip = Ipv4Addr::new(172, 16, 0, 3);
        assert!(identity != TunnelIdentity::of(&readdressed));

        let mut reserved = base.clone();
        reserved.reserved = None;
        assert!(identity != TunnelIdentity::of(&reserved));

        let mut mtu = base.clone();
        mtu.mtu = Some(1420);
        assert!(identity != TunnelIdentity::of(&mtu));

        assert!(same_identity(&base, &moved));
        assert!(!same_identity(&base, &rekeyed));
    }

    #[test]
    fn demoting_the_current_endpoint_moves_it_last() {
        let cfg = config_with_candidates();
        let mut attempts = endpoint_attempts(&cfg);
        let total = attempts.len();
        let current = cfg.peer_endpoint;
        assert_eq!(attempts[0], current);
        demote_endpoint(&mut attempts, current);
        assert_eq!(attempts.len(), total);
        assert_eq!(*attempts.last().unwrap(), current);
        assert_ne!(attempts[0], current);

        // 只有一个候选时不能把它挪没了。
        let mut only = vec![current];
        demote_endpoint(&mut only, current);
        assert_eq!(only, vec![current]);
        // 不在列表里的 endpoint：不变。
        let mut untouched = endpoint_attempts(&cfg);
        demote_endpoint(&mut untouched, "9.9.9.9:1".parse().unwrap());
        assert_eq!(untouched, endpoint_attempts(&cfg));
    }

    #[test]
    fn endpoint_attempts_cover_all_ips_and_ports_without_duplicates() {
        let attempts = endpoint_attempts(&config_with_candidates());
        assert_eq!(attempts[0], "162.159.192.1:2408".parse().unwrap());
        for ip in ["162.159.192.1", "162.159.193.1", "2606:4700::1"] {
            for port in [2408, 500, 1701, 4500] {
                let endpoint: SocketAddr = if ip.contains(':') {
                    format!("[{ip}]:{port}").parse().unwrap()
                } else {
                    format!("{ip}:{port}").parse().unwrap()
                };
                assert!(attempts.contains(&endpoint), "missing {endpoint}");
            }
        }
        let unique: std::collections::HashSet<_> = attempts.iter().collect();
        assert_eq!(unique.len(), attempts.len());
    }

    #[test]
    fn retired_generation_uses_drain_and_absolute_deadlines() {
        let policy = GenerationPolicy {
            drain_grace: Duration::from_secs(300),
            recovery_drain_grace: DEFAULT_TUNNEL_RECOVERY_DRAIN_GRACE,
            exit_rotation_drain_grace: DEFAULT_TUNNEL_EXIT_ROTATION_DRAIN_GRACE,
            max_age: Duration::from_secs(26 * 60 * 60),
        };
        // 常态：完整的 drain 窗口。
        assert_eq!(
            retirement_delay(Duration::ZERO, policy, ReplaceReason::Refresh),
            Duration::from_secs(300)
        );
        // 接近绝对寿命：窗口被压缩，总寿命收敛到 created_at + max_age。
        assert_eq!(
            retirement_delay(
                Duration::from_secs(26 * 60 * 60 - 120),
                policy,
                ReplaceReason::Refresh
            ),
            Duration::from_secs(120)
        );
    }

    /// 回归（v0.4.5）：绝对寿命只能**压缩** drain 窗口，不能把它归零。
    ///
    /// 旧实现是裸的 `min(drain_grace, max_age - age)`，代际活过 max_age 才被
    /// replace 时 delay 变成 0 → 立刻 `force_retire()` → 所有在途 TCP/UDP 被
    /// 硬切，而 relay 会把它翻译成对客户端的干净 FIN（流式下载静默截断）。
    /// 默认 refresh_interval 是 24h，一旦刷新被推迟就会真实落到这个分支。
    #[test]
    fn retirement_delay_never_collapses_to_immediate_hard_cut() {
        let policy = GenerationPolicy {
            drain_grace: Duration::from_secs(300),
            recovery_drain_grace: DEFAULT_TUNNEL_RECOVERY_DRAIN_GRACE,
            exit_rotation_drain_grace: DEFAULT_TUNNEL_EXIT_ROTATION_DRAIN_GRACE,
            max_age: Duration::from_secs(26 * 60 * 60),
        };
        for age_hours in [26, 27, 48, 240] {
            let delay = retirement_delay(
                Duration::from_secs(age_hours * 60 * 60),
                policy,
                ReplaceReason::Refresh,
            );
            assert_eq!(
                delay, MIN_TUNNEL_DRAIN_GRACE,
                "age={age_hours}h 时 drain 窗口不应归零"
            );
        }
        // 刚好卡在下限附近也不能低于 MIN。
        assert_eq!(
            retirement_delay(
                Duration::from_secs(26 * 60 * 60 - 5),
                policy,
                ReplaceReason::Refresh
            ),
            MIN_TUNNEL_DRAIN_GRACE
        );
    }

    /// 回归（v0.4.6）：故障恢复时旧代际必须**很快**退休，不能按正常刷新那样
    /// drain 5 分钟。
    ///
    /// 现场时间线：07:11:39 判定故障并重建隧道，07:16:39 旧隧道才退休——正好
    /// 5 分钟。这期间旧代际上那些已经拨号超时、永远不会恢复的连接一直占着全局
    /// `max_concurrent_connections` 名额，新请求被「连接被拒绝：达到
    /// max_concurrent_connections」挡在门外，故障因此被硬生生延长了 5 分钟。
    #[test]
    fn recovery_retires_the_old_generation_far_sooner_than_refresh() {
        let policy = GenerationPolicy::default();

        let refresh = retirement_delay(Duration::ZERO, policy, ReplaceReason::Refresh);
        let recovery = retirement_delay(Duration::ZERO, policy, ReplaceReason::Recovery);

        assert_eq!(
            refresh, DEFAULT_TUNNEL_DRAIN_GRACE,
            "正常刷新保持完整 drain"
        );
        assert_eq!(recovery, DEFAULT_TUNNEL_RECOVERY_DRAIN_GRACE);
        assert!(
            recovery < refresh,
            "故障恢复的 drain 窗口必须显著短于正常刷新: {recovery:?} vs {refresh:?}"
        );
        // 现场那 5 分钟的占用是问题的核心，退休必须在一个数量级以内完成。
        assert!(
            recovery <= Duration::from_secs(30),
            "恢复期 drain 不应超过 30s，实际 {recovery:?}"
        );
    }

    /// 30 秒的通用下限不能反过来把 15 秒的恢复窗口拉长——那会让上面那条修复
    /// 失效一半。
    #[test]
    fn recovery_grace_is_not_inflated_by_the_generic_floor() {
        let policy = GenerationPolicy::default();
        assert!(
            DEFAULT_TUNNEL_RECOVERY_DRAIN_GRACE < MIN_TUNNEL_DRAIN_GRACE,
            "这条测试的前提是恢复窗口比通用下限还短"
        );
        for age_hours in [0, 1, 26, 48] {
            let delay = retirement_delay(
                Duration::from_secs(age_hours * 60 * 60),
                policy,
                ReplaceReason::Recovery,
            );
            assert_eq!(
                delay, DEFAULT_TUNNEL_RECOVERY_DRAIN_GRACE,
                "age={age_hours}h 时恢复窗口被改变了"
            );
        }
    }

    /// 恢复窗口同样不能归零——旧代际上可能还有正在正常传输的连接，硬切会被
    /// relay 翻译成对客户端的干净 FIN，表现为响应静默截断。
    #[test]
    fn recovery_grace_still_never_reaches_zero() {
        let policy = GenerationPolicy::default();
        for age_hours in [26, 27, 240] {
            let delay = retirement_delay(
                Duration::from_secs(age_hours * 60 * 60),
                policy,
                ReplaceReason::Recovery,
            );
            assert!(!delay.is_zero(), "age={age_hours}h 时恢复窗口归零了");
        }
    }

    /// policy 本身把 drain_grace 配得比下限还短时，下限不应该反过来把它拉长。
    #[test]
    fn retirement_delay_respects_a_shorter_configured_grace() {
        let policy = GenerationPolicy {
            drain_grace: Duration::from_secs(5),
            recovery_drain_grace: Duration::from_secs(5),
            exit_rotation_drain_grace: Duration::from_secs(5),
            max_age: Duration::from_secs(60),
        };
        assert_eq!(
            retirement_delay(Duration::ZERO, policy, ReplaceReason::Refresh),
            Duration::from_secs(5)
        );
        assert_eq!(
            retirement_delay(Duration::from_secs(600), policy, ReplaceReason::Refresh),
            Duration::from_secs(5)
        );
    }

    fn v4(port: u16) -> SocketAddr {
        SocketAddr::new(ip(), port)
    }

    fn v6(port: u16) -> SocketAddr {
        SocketAddr::new("2606:4700::1".parse().unwrap(), port)
    }

    const EPERM: &str =
        "Failed to create WireGuard tunnel: IO error: Operation not permitted (os error 1)";

    #[test]
    fn firewall_hint_all_eperm_mentions_real_ip() {
        let f = vec![(v4(2408), EPERM.to_string()), (v4(500), EPERM.to_string())];
        let h = firewall_hint(&f);
        assert!(h.contains("162.159.192.1"), "应嵌入真实 peer IP: {h}");
        assert!(h.contains("iptables"));
    }

    /// 回归（v0.4.5）：候选里必然混入 IPv6，而纯 v4 的 VPS 上 IPv6 尝试会返回
    /// EAFNOSUPPORT / ENETUNREACH。这些与本机防火墙无关，不能让它们把 IPv4 上
    /// 真实存在的 EPERM 信号淹掉——否则这条可操作提示在生产环境永远出不来。
    #[test]
    fn firewall_hint_survives_unreachable_ipv6_candidates() {
        let f = vec![
            (v4(2408), EPERM.to_string()),
            (v4(500), EPERM.to_string()),
            (
                v6(2408),
                "Failed to create WireGuard tunnel: IO error: Address family not supported by protocol (os error 97)"
                    .to_string(),
            ),
            (
                v6(500),
                "Failed to create WireGuard tunnel: IO error: Network is unreachable (os error 101)"
                    .to_string(),
            ),
        ];
        let h = firewall_hint(&f);
        assert!(h.contains("162.159.192.1"), "IPv4 的 EPERM 信号应保留: {h}");
        assert!(
            !h.contains("2606:4700::1"),
            "不该把不可达的 v6 候选写进 iptables 建议: {h}"
        );
    }

    /// 回归：判据必须按 **errno** 而不是 Display 文案。同一个 errno 在不同平台
    /// 文案不同（EADDRNOTAVAIL 在 macOS 是 "Can't ..."、Linux 是 "Cannot ..."），
    /// 只匹配 Linux 文案会让整条防火墙提示在 macOS 上失效——而项目有
    /// release-macos.yml，macOS 是正式发布目标。
    /// 两个平台上「地址族/路由不可用」的真实 Display 文案。errno 数值是平台
    /// 相关的（97 在 Linux 是 EAFNOSUPPORT、在 macOS 是 ENOLINK），所以这里钉的是
    /// **文案**——判据必须与二进制跑在哪个平台无关。
    const UNAVAILABLE_MESSAGES: [(&str, &str); 11] = [
        (
            "Address family not supported by protocol (os error 97)",
            "linux EAFNOSUPPORT",
        ),
        ("Network is unreachable (os error 101)", "linux ENETUNREACH"),
        (
            "Cannot assign requested address (os error 99)",
            "linux EADDRNOTAVAIL",
        ),
        ("No route to host (os error 113)", "linux EHOSTUNREACH"),
        ("Network is down (os error 100)", "linux ENETDOWN"),
        (
            "Protocol family not supported (os error 96)",
            "linux EPFNOSUPPORT",
        ),
        (
            "Address family not supported by protocol family (os error 47)",
            "macos EAFNOSUPPORT",
        ),
        (
            "Can't assign requested address (os error 49)",
            "macos EADDRNOTAVAIL",
        ),
        ("No route to host (os error 65)", "macos EHOSTUNREACH"),
        ("Network is down (os error 50)", "macos ENETDOWN"),
        (
            "Protocol family not supported (os error 46)",
            "macos EPFNOSUPPORT",
        ),
    ];

    #[test]
    fn address_family_unavailable_covers_both_platforms() {
        for (rendered, label) in UNAVAILABLE_MESSAGES {
            let message = format!("Failed to create WireGuard tunnel: IO error: {rendered}");
            assert!(
                is_address_family_unavailable(&message),
                "{label} 应被判为地址族/路由不可用: {rendered}"
            );
        }

        // 反向：这些必须留在判据里，不能被当成「地址族不可用」剔除。
        // EACCES 尤其重要——`ip route add prohibit` 给的就是它，属于需要用户
        // 干预的策略性拒绝。
        for (rendered, label) in [
            ("Operation not permitted (os error 1)", "EPERM"),
            ("Permission denied (os error 13)", "EACCES"),
            ("Connection refused (os error 111)", "ECONNREFUSED"),
            ("WireGuard handshake timeout", "无 errno 的超时"),
        ] {
            let message = format!("Failed to create WireGuard tunnel: IO error: {rendered}");
            assert!(
                !is_address_family_unavailable(&message),
                "{label} 不该被剔除: {rendered}"
            );
        }
    }

    /// errno→ErrorKind 这条路径在**当前平台**上必须真的生效，而不是全靠文案兜底。
    #[test]
    fn address_family_unavailable_uses_errno_on_the_host_platform() {
        // ENETUNREACH 的当前平台 errno：Linux 101 / macOS 51。
        let errno = if cfg!(target_os = "macos") { 51 } else { 101 };
        let rendered = std::io::Error::from_raw_os_error(errno).to_string();
        assert_eq!(
            std::io::Error::from_raw_os_error(errno).kind(),
            std::io::ErrorKind::NetworkUnreachable,
            "当前平台 errno {errno} 应映射为 NetworkUnreachable: {rendered}"
        );
        assert!(is_address_family_unavailable(&format!(
            "IO error: {rendered}"
        )));
    }

    /// 端到端确认这些失败不会否决 IPv4 上真实的 EPERM 信号。
    #[test]
    fn firewall_hint_survives_every_unavailable_message() {
        for (rendered, label) in UNAVAILABLE_MESSAGES {
            let failures = vec![
                (v4(2408), EPERM.to_string()),
                (v4(500), EPERM.to_string()),
                (
                    v6(2408),
                    format!("Failed to create WireGuard tunnel: IO error: {rendered}"),
                ),
            ];
            let hint = firewall_hint(&failures);
            assert!(
                hint.contains("162.159.192.1"),
                "{label} 不应吞掉 IPv4 的 EPERM 提示: {rendered}"
            );
            assert!(
                !hint.contains("2606:4700::1"),
                "{label} 的 v6 候选不该进 iptables 建议: {hint}"
            );
        }
    }

    #[test]
    fn os_errno_parses_trailing_marker_only() {
        assert_eq!(
            os_errno("IO error: Operation not permitted (os error 1)"),
            Some(1)
        );
        assert_eq!(os_errno("no errno here"), None);
        // 嵌套文案取最后一个 marker，即最内层那个真正的 errno。
        assert_eq!(
            os_errno("outer (os error 5): inner failed (os error 101)"),
            Some(101)
        );
    }

    /// 只有 v6 不可达、没有任何可判定的失败时，不应该凭空断言是防火墙。
    #[test]
    fn firewall_hint_blank_when_only_family_unavailable() {
        let f = vec![(
            v6(2408),
            "IO error: Address family not supported by protocol (os error 97)".to_string(),
        )];
        assert!(firewall_hint(&f).is_empty());
    }

    /// 回归：`contains("os error 1")` 曾把 os error 10/13/101/111 误判成 EPERM。
    #[test]
    fn firewall_hint_not_triggered_by_other_errnos() {
        for s in [
            "Connection refused (os error 111)",
            "Permission denied (os error 13)",
            "WireGuard handshake timeout",
        ] {
            assert!(
                firewall_hint(&[(v4(2408), s.to_string())]).is_empty(),
                "不应对该错误给出防火墙提示: {s}"
            );
        }
    }

    #[test]
    fn firewall_hint_mixed_or_empty_is_blank() {
        // 混合（一个 EPERM 一个超时）→ 不下结论
        let mixed = vec![
            (v4(2408), "Operation not permitted (os error 1)".to_string()),
            (v4(500), "handshake timeout".to_string()),
        ];
        assert!(firewall_hint(&mixed).is_empty());
        assert!(firewall_hint(&[]).is_empty());
    }

    /// 换出口 IP 时旧隧道是好的：给 30 分钟，而且不因为它用得久就压缩。
    #[test]
    fn exit_rotation_keeps_the_old_generation_long_enough_to_drain() {
        let policy = GenerationPolicy::default();
        for age_hours in [0, 25, 26, 240] {
            assert_eq!(
                retirement_delay(
                    Duration::from_secs(age_hours * 60 * 60),
                    policy,
                    ReplaceReason::ExitRotation
                ),
                Duration::from_secs(30 * 60),
                "age={age_hours}h"
            );
        }
    }
}

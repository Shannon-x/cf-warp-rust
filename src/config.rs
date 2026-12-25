//! 配置 schema，通过 figment 按 默认值 → config.toml → 环境变量 三层叠加。
//!
//! 即便 M1 阶段只用到其中一部分，schema 也是完整写出来的；M2/M3 直接复用，
//! 不需要再回头改结构体。

use figment::{
    providers::{Env, Format, Serialized, Toml},
    Figment,
};
use metrics::counter;
use serde::{Deserialize, Serialize};
use std::net::{Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::metrics::{M_CONTAINER_OPEN_PROXY_WARN, M_OPEN_PROXY_ALLOWED};

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct Config {
    #[serde(default)]
    pub server: ServerConfig,
    #[serde(default)]
    pub logging: LoggingConfig,
    #[serde(default)]
    pub warp: WarpConfig,
    #[serde(default)]
    pub health: HealthConfig,
    #[serde(default)]
    pub recovery: RecoveryConfig,
    #[serde(default)]
    pub metrics: MetricsConfig,
    #[serde(default)]
    pub hot_reload: HotReloadConfig,
    #[serde(default)]
    pub limits: LimitsConfig,
    #[serde(default)]
    pub dns: DnsConfig,
    #[serde(default)]
    pub reputation: ReputationConfig,
    #[serde(default)]
    pub egress: EgressConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerConfig {
    pub bind: SocketAddr,
    #[serde(default)]
    pub auth: Option<AuthConfig>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthConfig {
    pub username: String,
    pub password: String,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            bind: "127.0.0.1:1080".parse().unwrap(),
            auth: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LoggingConfig {
    pub level: String,
    pub format: LogFormat,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum LogFormat {
    Pretty,
    Compact,
    Json,
}

impl Default for LoggingConfig {
    fn default() -> Self {
        Self {
            level: "warn,warp_rust=info,wireguard_netstack=warn".to_string(),
            format: LogFormat::Pretty,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WarpConfig {
    pub data_dir: PathBuf,
    pub device_model: String,
    #[serde(default)]
    pub license_key: Option<String>,
    #[serde(with = "humantime_serde", default = "default_refresh_interval")]
    pub refresh_interval: Duration,
    #[serde(with = "humantime_serde", default = "default_register_cooldown")]
    pub register_cooldown: Duration,
    /// WireGuard 隧道接口 MTU（隧道内层可承载的最大 IP 包）。
    ///
    /// v0.4.2 起默认 **1280**——这是 IPv6 的最小 MTU，最保守：无论底层路径 MTU
    /// 多小（VPS 常见自带隧道封装、PPPoE、GRE，实际路径 MTU 常 <1500），1280 的
    /// 内层包加上 WireGuard 封装后（约 +60 字节，已含外层 IPv4+UDP 头）通常仍
    /// ≤1340，不会因超过路径 MTU 而被丢或分片。wgcf 默认也是 1280。
    ///
    /// 说明（避免误导）：Cloudflare 官方客户端用更大的值（约 1381），带宽敏感
    /// 且确认路径 MTU 足够（如物理机 1500）时可上调；范围 576..=1420。
    /// 注意：MTU 只影响“满载大包/传输阶段”，对 SYN 这类小包的建连超时通常无效。
    #[serde(default = "default_mtu")]
    pub mtu: u16,
    /// 每条 TCP 连接每个方向的缓冲上限。缓冲按需分配，空闲连接不占用。
    #[serde(default = "default_tcp_buffer_size")]
    pub tcp_buffer_size: usize,
    /// 是否在每个 WireGuard 报文头里携带 WARP 的 `client_id`（即 wgcf /
    /// sing-box / xray 配置里的 `reserved`）。
    ///
    /// Cloudflare 用这三个字节识别设备；不带它时部分地区的 ingress 会直接丢弃
    /// 握手或在握手成功后悄悄丢数据，表现为「偶发握手超时、莫名断流」。官方客户端
    /// 始终携带，因此默认开启；仅在极少数自建/非 WARP 对端上才需要关掉。
    #[serde(default = "default_true")]
    pub reserved_bytes: bool,
    /// 用户态 TCP/IP 栈的分片数。`0`（默认）= 自动：按并发上限每 256 条连接
    /// 一个分片，不少于 CPU 核数（核数部分上限 8），最多 256。
    ///
    /// 每个分片有独立的锁和 poll 任务，连接按分片分摊。协议栈每处理一个包都要
    /// 把所在分片的连接扫几遍，所以分片里的连接越少越快；分片只是异步任务，
    /// 数量不必受核数限制。
    #[serde(default)]
    pub netstack_shards: usize,
    /// 同时使用多少个 WARP 账号、多少条隧道。默认 `1`：和以前完全一样。
    ///
    /// 每条隧道是一个独立的 WARP 账号（独立的密钥和出口会话），新连接在它们
    /// 之间分摊，见 [`TunnelSelect`]。现场观察到单条隧道每秒新建的连接数一高，
    /// 新连接的握手包就在 Cloudflare 一侧被丢（已建立的连接不受影响），把
    /// 新建连接分到几条隧道上之后不再出现。
    ///
    /// 账号文件：第 0 条就是 `data_dir/account.json`（原来的账号，位置不变，
    /// 所以随时可以改回 `1` 或换回旧版本），第 N 条在 `data_dir/tN/account.json`，
    /// 不存在时自动注册。
    #[serde(default = "default_tunnels")]
    pub tunnels: usize,
    /// 新连接分给哪一条隧道，见 [`TunnelSelect`]。只有一条隧道时不起作用。
    #[serde(default)]
    pub tunnel_select: TunnelSelect,
    /// 给多出来的隧道注册新账号时，相邻两次注册之间至少隔这么久。Cloudflare 的
    /// 注册接口按来源 IP 限流，一口气注册几个容易被拒。
    #[serde(with = "humantime_serde", default = "default_tunnel_register_spacing")]
    pub tunnel_register_spacing: Duration,
}

/// 隧道条数的上限。每条隧道是一套独立的用户态协议栈和一个 WARP 账号；同一个
/// IP 上同时在线的账号太多有被 Cloudflare 风控的可能，没有理由开得更多。
pub(crate) const MAX_TUNNELS: usize = 16;

fn default_tunnels() -> usize {
    1
}

fn default_tunnel_register_spacing() -> Duration {
    Duration::from_secs(30)
}

/// `[warp] tunnel_select` 的取值：新连接分给哪一条隧道。
///
/// 两种方式都只在**健康**的隧道里选，已经建好的连接不会被挪动。
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum TunnelSelect {
    /// 分给最近 1 秒内新建连接（含还在建连中的）最少的那一条。要压低的是每条
    /// 隧道每秒新建连接的数量，不是连接总数，所以按新建速率分，而不是按连接数。
    #[default]
    LeastNewConns,
    /// 轮流分配。
    RoundRobin,
}

/// `[health] reject_when` 的取值：什么情况下直接拒绝新连接。
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum RejectWhen {
    /// 所有隧道都被判为不健康时拒绝（返回 SOCKS5 GeneralFailure，让客户端快速
    /// 退避）。只要还有一条健康的，新连接就分给它。
    #[default]
    AllUnhealthy,
    /// 不因为健康状态拒绝：所有隧道都不健康时仍然挑一条去试。探针目标自己不通
    /// 而隧道其实能用的环境可以用它；代价是隧道真的断了时，客户端要等到拨号
    /// 超时才知道。
    Never,
}

fn default_true() -> bool {
    true
}

fn default_refresh_interval() -> Duration {
    Duration::from_secs(86_400)
}

fn default_register_cooldown() -> Duration {
    Duration::from_secs(600)
}

fn default_mtu() -> u16 {
    1280
}

/// 单实例并发上限的硬顶。
///
/// 用户态 TCP 栈有 32768 个本地端口，每条连接占一个；建连阶段 Happy Eyeballs
/// 的备选连接和刚关闭、还在收尾的连接也各占一个，所以给它们留出约 2700 个。
/// 再往上需要本地端口按四元组复用，或者拆成多个实例。
pub(crate) const MAX_CONCURRENT_CONNECTIONS: usize = 30_000;

/// 用户态 TCP 临时端口的总数（`wireguard-netstack` 的 32768..=65535）。
const TCP_PORT_CAPACITY: usize = 32_768;

/// 一条连接不随流量变化的内存开销，按上限估：
///
/// - socket 结构、三个中继任务、通知句柄等，实测合计 7 到 9 KiB；
/// - 收发缓冲各自的保底（内存预算用完后仍然给的那一块），2 × 4 KiB；
/// - 中继缓冲的保底，2 × 4 KiB。
///
/// 空闲连接实际只占第一项。内存护栏和自动并发都按这个上限算，保证预算用完、
/// 每条连接都退到保底时内存仍然有界。
pub(crate) const CONNECTION_FIXED_BYTES: usize = 24 * 1024;

/// 自动并发：连接的固定开销最多占物理内存的这个比例。
const ADAPTIVE_CONNECTIONS_PERCENT: usize = 35;
/// 自动缓冲预算：占物理内存的这个比例。
const ADAPTIVE_BUFFER_PERCENT: usize = 25;
/// 自动缓冲预算与连接固定开销合计的上限，离内存护栏留出余量。
const ADAPTIVE_MEMORY_CAP_PERCENT: usize = 75;
/// 内存护栏：连接固定开销加缓冲预算达到物理内存的这个比例就拒绝启动。
const MEMORY_GUARD_REFUSE_PERCENT: usize = 80;
/// 缓冲预算的下限。再小的话几十条大流量连接就能把它占满。
const MIN_BUFFER_MEMORY_BYTES: usize = 16 * 1024 * 1024;
/// 读不到物理内存时的缓冲预算。
const FALLBACK_BUFFER_MEMORY_BYTES: usize = 256 * 1024 * 1024;

/// 默认并发上限：**按物理内存自适应**，而不是一个写死的数字。
///
/// v0.6.0 起连接缓冲按需分配、空闲归还，并且全部连接共用一个内存预算
/// （见 [`LimitsConfig::buffer_memory_mb`]），所以并发上限不再由「每条连接
/// 预分配 320 KiB」决定，而只由每条连接的固定开销 [`CONNECTION_FIXED_BYTES`]
/// 决定：固定开销合计不超过物理内存的 35%。
///
/// | 物理内存 | 默认并发 | 默认缓冲预算 |
/// |---|---|---|
/// | 512 MiB | 7645 | 128 MiB |
/// | 1 GiB | 15291 | 256 MiB |
/// | 2 GiB 及以上 | 30000（单实例上限）| 内存的 25% |
///
/// 读不到 `/proc/meminfo`（非 Linux）时回退到保守的 2048——宁可少也不要在
/// 未知环境上把内存吃光。
pub fn default_max_concurrent_connections() -> usize {
    adaptive_max_concurrent_connections(total_system_memory_bytes())
}

/// 见 [`default_max_concurrent_connections`]。物理内存作为参数注入，便于单测。
pub(crate) fn adaptive_max_concurrent_connections(total_memory_bytes: Option<usize>) -> usize {
    let Some(total) = total_memory_bytes else {
        return 2048;
    };
    ((total / 100).saturating_mul(ADAPTIVE_CONNECTIONS_PERCENT) / CONNECTION_FIXED_BYTES)
        .clamp(1, MAX_CONCURRENT_CONNECTIONS)
}

/// 没有配置 `buffer_memory_mb` 时的缓冲预算：物理内存的 25%，但和连接的固定
/// 开销加起来不超过 75%——并发上限被手动调高之后，预算自动让出空间，自动算
/// 出来的预算永远过得了内存护栏。
pub(crate) fn adaptive_buffer_memory_bytes(
    max_concurrent_connections: usize,
    total_memory_bytes: Option<usize>,
) -> usize {
    let Some(total) = total_memory_bytes else {
        return FALLBACK_BUFFER_MEMORY_BYTES;
    };
    let fixed = max_concurrent_connections.saturating_mul(CONNECTION_FIXED_BYTES);
    let share = (total / 100).saturating_mul(ADAPTIVE_BUFFER_PERCENT);
    let room = (total / 100)
        .saturating_mul(ADAPTIVE_MEMORY_CAP_PERCENT)
        .saturating_sub(fixed);
    share.min(room).max(MIN_BUFFER_MEMORY_BYTES)
}

/// 本进程能用的内存总量：物理内存和 cgroup 内存上限里较小的那个。拿不到物理
/// 内存时返回 `None`，调用方回退到固定值。
///
/// 自动并发和自动缓冲预算都按它算。容器的 `--memory`、systemd 的 `MemoryMax=`
/// 都是 cgroup 上限：16 GiB 的宿主机上给容器 512 MiB 时，按宿主机内存推算出来的
/// 数会让进程被 OOM killer 杀掉。
fn total_system_memory_bytes() -> Option<usize> {
    let physical = physical_memory_bytes()?;
    Some(match cgroup_memory_limit_bytes() {
        Some(limit) => physical.min(limit),
        None => physical,
    })
}

/// 读取本机物理内存总量。
///
/// 只实现 Linux（/proc/meminfo）——生产部署形态就是 Linux + systemd 或容器；
/// 其它平台按「未知」处理，不做猜测。
fn physical_memory_bytes() -> Option<usize> {
    let meminfo = std::fs::read_to_string("/proc/meminfo").ok()?;
    for line in meminfo.lines() {
        if let Some(rest) = line.strip_prefix("MemTotal:") {
            let kb: usize = rest.trim().trim_end_matches(" kB").trim().parse().ok()?;
            return kb.checked_mul(1024);
        }
    }
    None
}

/// cgroup 给本进程的内存上限（字节）。没有限制、不是 Linux、读不到都返回 `None`。
fn cgroup_memory_limit_bytes() -> Option<usize> {
    let membership = std::fs::read_to_string("/proc/self/cgroup").ok()?;
    cgroup_memory_limit_in(Path::new("/sys/fs/cgroup"), &membership)
}

/// 见 [`cgroup_memory_limit_bytes`]。cgroup 文件系统的挂载点和
/// `/proc/self/cgroup` 的内容作为参数注入，便于单测。
///
/// 从本进程所在的 cgroup 逐级向上读到挂载点，取最小的那个限制：上限可以设在
/// 任何一级（比如 systemd 的 slice）。cgroup v2 读 `memory.max`（没有限制时是
/// `max`），v1 读 `memory.limit_in_bytes`（没有限制时是一个极大的数，和物理内存
/// 取较小值之后自然不起作用）。
fn cgroup_memory_limit_in(mount: &Path, membership: &str) -> Option<usize> {
    let mut limit: Option<usize> = None;
    for line in membership.lines() {
        // 每行的格式：层级号:控制器列表:路径。cgroup v2 只有一行 `0::/路径`。
        let mut fields = line.splitn(3, ':');
        let (Some(_), Some(controllers), Some(path)) =
            (fields.next(), fields.next(), fields.next())
        else {
            continue;
        };
        let (base, file) = if controllers.is_empty() {
            (mount.to_path_buf(), "memory.max")
        } else if controllers.split(',').any(|name| name == "memory") {
            (mount.join("memory"), "memory.limit_in_bytes")
        } else {
            continue;
        };
        // cgroup 命名空间之外的路径显示成 `/../..`，在这里没有对应的目录；
        // 这种情况只读挂载点那一级。
        let relative = Path::new(path.trim_start_matches('/'));
        let inside = relative
            .components()
            .all(|part| matches!(part, std::path::Component::Normal(_)));
        let mut dir = if inside {
            base.join(relative)
        } else {
            base.clone()
        };
        loop {
            let value = std::fs::read_to_string(dir.join(file))
                .ok()
                .and_then(|text| text.trim().parse::<usize>().ok());
            if let Some(bytes) = value {
                limit = Some(limit.map_or(bytes, |seen| seen.min(bytes)));
            }
            if dir == base || !dir.pop() {
                break;
            }
        }
    }
    limit
}

/// 每条连接每个方向的 TCP 缓冲上限，也是向对端通告的最大接收窗口。
///
/// 单连接吞吐受它限制，约为 `tcp_buffer_size / RTT`：128 KiB、150ms 时约
/// 7 Mbps。v0.6.0 起它只是上限，缓冲按需分配，调大它不再让每条连接多占内存，
/// 只是让大流量连接能从共用的缓冲预算里多拿一些。
pub(crate) const DEFAULT_TCP_BUFFER_BYTES: usize = 128 * 1024;

fn default_tcp_buffer_size() -> usize {
    DEFAULT_TCP_BUFFER_BYTES
}

impl Default for WarpConfig {
    fn default() -> Self {
        Self {
            data_dir: PathBuf::from("./data"),
            device_model: "warp-rust".to_string(),
            license_key: None,
            refresh_interval: default_refresh_interval(),
            register_cooldown: default_register_cooldown(),
            mtu: default_mtu(),
            tcp_buffer_size: default_tcp_buffer_size(),
            reserved_bytes: true,
            netstack_shards: 0,
            tunnels: default_tunnels(),
            tunnel_select: TunnelSelect::default(),
            tunnel_register_spacing: default_tunnel_register_spacing(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HealthConfig {
    #[serde(with = "humantime_serde")]
    pub interval: Duration,
    #[serde(with = "humantime_serde")]
    pub timeout: Duration,
    /// 从隧道内拨号的独立目标。包含 Cloudflare 内部与外部网络，避免只探测
    /// 1.1.1.1 时把“隧道握手活着但公网出口坏了”误判为健康。
    #[serde(default = "default_health_targets")]
    pub targets: Vec<SocketAddr>,
    /// 一轮至少成功多少个目标才算健康。
    #[serde(default = "default_health_min_successes")]
    pub min_successes: usize,
    /// 一轮探针失败后，隔这么久再探一次；两次都失败才上报故障。
    ///
    /// 单轮失败很可能只是一次丢包或对端抖动，而上报故障的代价是暂停接受新连接
    /// 并启动恢复流程——必须先确认。设为 `0s` 可关闭确认。
    #[serde(with = "humantime_serde", default = "default_health_confirm_delay")]
    pub confirm_delay: Duration,
    /// 「业务拨号失败率过高」时用来做对照的金丝雀目标（`域名:端口`）。
    ///
    /// 业务失败率高有两种截然不同的原因：出口真的坏了，或者只是客户端在拨一批
    /// 本来就不通的目标（扫描器、失效的订阅地址）。后者不该触发隧道恢复。判定
    /// 出口降级之前先经隧道拨这些知名站点：过半可达就说明出口没问题。
    /// 留空则不做对照，直接按失败率判定（v0.4.6 的行为）。
    #[serde(default = "default_health_canary_hosts")]
    pub canary_hosts: Vec<String>,
    /// 一条隧道连续多少轮探测失败，才停止给它分配新连接。默认 `2`。
    ///
    /// v0.6.0 及之前是 1：一轮失败就把服务判成不健康，到恢复动作做完、复查
    /// 通过之前（约 7 秒）所有新连接都被拒绝，而这时已建立的连接往往还在正常
    /// 收发。恢复动作不受这一项影响：第一轮失败照样立刻原地重连（见
    /// `[recovery] reconnect_after`），只是重连期间不再拒绝新连接。设为 `1`
    /// 回到原来的行为。
    #[serde(default = "default_health_unhealthy_after")]
    pub unhealthy_after: u8,
    /// 什么情况下直接拒绝新连接，见 [`RejectWhen`]。
    #[serde(default)]
    pub reject_when: RejectWhen,
}

fn default_health_unhealthy_after() -> u8 {
    2
}

fn default_health_confirm_delay() -> Duration {
    Duration::from_secs(3)
}

fn default_health_canary_hosts() -> Vec<String> {
    [
        "www.cloudflare.com:443",
        "www.apple.com:443",
        "www.microsoft.com:443",
    ]
    .into_iter()
    .map(str::to_owned)
    .collect()
}

fn default_health_targets() -> Vec<SocketAddr> {
    ["1.1.1.1:443", "8.8.8.8:53", "9.9.9.9:53"]
        .into_iter()
        .map(|value| value.parse().expect("static health target"))
        .collect()
}

fn default_health_min_successes() -> usize {
    2
}

impl Default for HealthConfig {
    fn default() -> Self {
        Self {
            interval: Duration::from_secs(30),
            timeout: Duration::from_secs(8),
            targets: default_health_targets(),
            min_successes: default_health_min_successes(),
            confirm_delay: default_health_confirm_delay(),
            canary_hosts: default_health_canary_hosts(),
            unhealthy_after: default_health_unhealthy_after(),
            reject_when: RejectWhen::default(),
        }
    }
}

/// 出口 IP 信誉监测：发现当前 WARP 出口 IP 被 Google 判定为「异常流量」
/// （要求人机验证），或者被 Google 当成中国大陆的 IP 时，自动换一个出口 IP。
///
/// 换 IP 的方式与 fscarmen/warp 的「更换 WARP IP」一致：注册一个新的 WARP 账户
/// （新账户通常会分到不同的出口 IP）。区别在于这里是**先验后切**：新账户的隧道
/// 先在旁路建好，经它探测 Google 确认干净之后才切换流量；不干净就丢弃再换下一个。
/// 旧隧道在切换后保留一个 drain 窗口，在途连接不会被切断。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReputationConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// 正常情况下多久探测一次。
    #[serde(
        with = "humantime_serde",
        default = "default_reputation_check_interval"
    )]
    pub check_interval: Duration,
    /// 发现被拦截后，隔多久复核一次。
    #[serde(with = "humantime_serde", default = "default_reputation_recheck_delay")]
    pub recheck_delay: Duration,
    /// 最近 `confirm_window` 之内有多少次探测发现问题才触发换 IP。`1` = 一次就换。
    ///
    /// 不要求连续：有的出口在「中国」和「美国」之间来回跳，要求连续就总被中间
    /// 碰巧正常的一次打断，永远换不掉。
    #[serde(default = "default_reputation_confirm_checks")]
    pub confirm_checks: u32,
    /// 数 `confirm_checks` 时往回看多久。
    #[serde(
        with = "humantime_serde",
        default = "default_reputation_confirm_window"
    )]
    pub confirm_window: Duration,
    /// 单次探测（建连 + TLS + HTTP）的超时。
    #[serde(with = "humantime_serde", default = "default_reputation_timeout")]
    pub timeout: Duration,
    /// 探测用的 URL，必须是 `https://`。`{q}` 会被替换成一个随机的常见搜索词。
    /// 每个 URL 在 IPv4 出口和 IPv6 出口上各探一次，两族分开下结论：一族里任意
    /// 一个 URL 被拦截，就算这一族被标记。要不要换 IP 只看实际在用的那一族
    /// （见 `[egress] family`）。默认探 Google 首页和搜索页。
    #[serde(default = "default_reputation_urls")]
    pub urls: Vec<String>,
    /// 探测请求使用的 User-Agent。
    #[serde(default = "default_reputation_user_agent")]
    pub user_agent: String,
    /// 一轮换 IP 最多尝试多少个候选账户。
    #[serde(default = "default_reputation_max_candidates")]
    pub max_candidates_per_rotation: u32,
    /// 一个候选出口要连续通过多少遍检测才切过去。只测一遍会把时好时坏的出口
    /// 当成好的，切过去几分钟后又要换。
    #[serde(default = "default_reputation_candidate_checks")]
    pub candidate_checks: u32,
    /// 换 IP 成功后，至少在新出口上停留多久才允许再换。新出口没撑到 2 小时就又
    /// 要换时，下一次的停留时间翻倍，封顶 2 小时（见 `supervisor::RotationGovernor`）。
    #[serde(
        with = "humantime_serde",
        default = "default_reputation_min_exit_dwell"
    )]
    pub min_exit_dwell: Duration,
    /// 没换成的一轮之后，隔多久再试。连续没换成时按 2 倍递增，封顶 1 小时。
    #[serde(
        with = "humantime_serde",
        default = "default_reputation_rotation_cooldown"
    )]
    pub rotation_cooldown: Duration,
    /// 每小时最多发起多少轮换 IP，防止在整段 IP 都被标记时无休止地注册账户。
    #[serde(default = "default_reputation_max_rotations_per_hour")]
    pub max_rotations_per_hour: u32,
    /// 换 IP 成功后是否向 Cloudflare 注销被替换下来的旧账户（在旧隧道 drain
    /// 结束之后执行）。探测后没被采用的候选账户无论此项如何都会被注销。
    /// `identities/` 身份池里的账户永远不会被注销。
    ///
    /// 使用 WARP+ license 时务必保持开启：一个 license 最多绑定 5 台设备，
    /// 不注销旧设备的话换几次 IP 之后就无法再注册。
    #[serde(default = "default_true")]
    pub delete_replaced_account: bool,
    /// 出口 IP 被 Google 当成中国大陆 IP（`www.google.com` 被引到
    /// `google.com.hk`，俗称「送中」）时是否同样换 IP。
    #[serde(default = "default_true")]
    pub detect_cn_region: bool,
    /// 连续多少轮都换不到「非中国大陆」的出口，就暂停因地区换 IP。
    ///
    /// Cloudflare 让 WARP 出口 IP 的地理位置跟随本机的真实位置：本机 IP 自己被
    /// 归到中国大陆时，换多少个账户拿到的都还是同一类地址。没有这个上限就会
    /// 白白注册账户。
    #[serde(default = "default_reputation_cn_region_give_up_after")]
    pub cn_region_give_up_after: u32,
    /// 暂停多久之后再试一轮（那一轮仍然换不到就接着暂停）。暂停期间检测照常
    /// 进行，人机验证触发的换 IP 不受影响。
    #[serde(
        with = "humantime_serde",
        default = "default_reputation_cn_region_pause"
    )]
    pub cn_region_pause: Duration,
    /// Google 把出口判到这些国家时（`policies.google.com/terms` 页面上的
    /// 「Country version」，或跳转到这些国家的 Google 域名），按被标记处理并换
    /// IP。国家名用英文，与 Google 页面上的写法一致，不分大小写。留空即关闭。
    #[serde(default = "default_reputation_flag_countries")]
    pub flag_countries: Vec<String>,
}

fn default_reputation_flag_countries() -> Vec<String> {
    vec!["Russia".to_owned(), "Iran".to_owned(), "China".to_owned()]
}

fn default_reputation_check_interval() -> Duration {
    Duration::from_secs(300)
}

fn default_reputation_recheck_delay() -> Duration {
    Duration::from_secs(20)
}

fn default_reputation_confirm_checks() -> u32 {
    2
}

fn default_reputation_confirm_window() -> Duration {
    Duration::from_secs(30 * 60)
}

fn default_reputation_candidate_checks() -> u32 {
    3
}

fn default_reputation_min_exit_dwell() -> Duration {
    Duration::from_secs(30 * 60)
}

fn default_reputation_timeout() -> Duration {
    Duration::from_secs(10)
}

/// 首页和搜索页都探。Google 对两者的拦截是分开判断的：实际出现过首页要求人机
/// 验证而搜索页照常返回结果的情况，只探搜索页就发现不了（v0.5.2 起加上首页）。
fn default_reputation_urls() -> Vec<String> {
    vec![
        "https://www.google.com/".to_owned(),
        "https://www.google.com/search?q={q}&hl=en".to_owned(),
        // 未登录时这页写着 Google 按 IP 给出的国家，用来发现被判到俄罗斯、伊朗。
        "https://policies.google.com/terms?hl=en".to_owned(),
    ]
}

fn default_reputation_user_agent() -> String {
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) \
     Chrome/142.0.0.0 Safari/537.36"
        .to_owned()
}

fn default_reputation_max_candidates() -> u32 {
    4
}

fn default_reputation_rotation_cooldown() -> Duration {
    Duration::from_secs(300)
}

fn default_reputation_max_rotations_per_hour() -> u32 {
    4
}

fn default_reputation_cn_region_give_up_after() -> u32 {
    3
}

fn default_reputation_cn_region_pause() -> Duration {
    Duration::from_secs(12 * 60 * 60)
}

impl Default for ReputationConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            check_interval: default_reputation_check_interval(),
            recheck_delay: default_reputation_recheck_delay(),
            confirm_checks: default_reputation_confirm_checks(),
            confirm_window: default_reputation_confirm_window(),
            timeout: default_reputation_timeout(),
            urls: default_reputation_urls(),
            user_agent: default_reputation_user_agent(),
            max_candidates_per_rotation: default_reputation_max_candidates(),
            candidate_checks: default_reputation_candidate_checks(),
            min_exit_dwell: default_reputation_min_exit_dwell(),
            rotation_cooldown: default_reputation_rotation_cooldown(),
            max_rotations_per_hour: default_reputation_max_rotations_per_hour(),
            delete_replaced_account: true,
            detect_cn_region: true,
            cn_region_give_up_after: default_reputation_cn_region_give_up_after(),
            cn_region_pause: default_reputation_cn_region_pause(),
            flag_countries: default_reputation_flag_countries(),
        }
    }
}

/// 出口地址族：新连接走 WARP 的 IPv4 出口还是 IPv6 出口。
///
/// 一个 WARP 账户的 IPv4 出口和 IPv6 出口是两个不同的 IP，Google 对它们的判断
/// 经常不一样（比如 IPv4 被当成中国大陆 IP，而 IPv6 完全正常）。决策逻辑见
/// `crate::family`。
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct EgressConfig {
    /// 用哪一族，见 [`FamilyMode`]。
    #[serde(default)]
    pub family: FamilyMode,
    /// 选定了某一族之后，遇到这一族到不了的目标（比如只用 IPv6 时访问一个只有
    /// IPv4 地址的网站）怎么办：`false`（默认）= 这类目标仍然走另一族；`true` =
    /// 直接拒绝。两族都用的时候这一项不起作用。
    #[serde(default)]
    pub strict_family: bool,
    /// 给每条隧道单独指定地址族，按隧道编号排列，取值和 `family` 相同。没写到的
    /// 隧道用 `family`。例如 `["auto", "auto", "v4"]`：第 2 条只用 IPv4。
    ///
    /// 每条隧道是不同的账号，出口 IP 不同，Google 对它们的判断也可能不同：
    /// `auto` 本来就是每条隧道各自按自己的检测结果选，这一项用来把某一条固定住。
    #[serde(default)]
    pub family_per_tunnel: Vec<FamilyMode>,
}

/// `[egress] family` 的取值。
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum FamilyMode {
    /// 按信誉检测的结果自动选：只用通过检测的那一族；两族一样好（或一样糟）时
    /// 两族都用。需要 `[reputation] enabled = true`，否则等同于 `dual`。
    #[default]
    Auto,
    /// 两族都用：先拨这条隧道上最近成功率高的那一族（一开始是 IPv6），失败了
    /// 或者迟迟连不上（`[limits] family_fallback_delay`）再拨另一族。任意一族
    /// 有问题都算出口有问题。
    Dual,
    /// 只用 IPv6：有 IPv6 地址的目标只走 IPv6，不会因为慢而退回 IPv4。也可以
    /// 写成 `v6`。
    #[serde(alias = "v6")]
    Ipv6,
    /// 只用 IPv4：有 IPv4 地址的目标只走 IPv4。也可以写成 `v4`。
    #[serde(alias = "v4")]
    Ipv4,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RecoveryConfig {
    pub reconnect_after: u8,
    pub rebuild_config_after: u8,
    pub reregister_after: u8,
    pub rotate_identity_after: u8,
    #[serde(with = "humantime_serde")]
    pub backoff_min: Duration,
    #[serde(with = "humantime_serde")]
    pub backoff_max: Duration,
}

impl Default for RecoveryConfig {
    fn default() -> Self {
        Self {
            reconnect_after: 1,
            rebuild_config_after: 3,
            reregister_after: 5,
            rotate_identity_after: 10,
            backoff_min: Duration::from_millis(500),
            backoff_max: Duration::from_secs(30),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MetricsConfig {
    pub enabled: bool,
    pub bind: SocketAddr,
}

impl Default for MetricsConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            bind: "127.0.0.1:9090".parse().unwrap(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct HotReloadConfig {
    #[serde(default)]
    pub enabled: bool,
}

/// DoS 防护与资源限制
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LimitsConfig {
    /// 同时在飞 SOCKS5 连接上限；满后新连接立刻关闭并记 metric
    #[serde(default = "default_max_concurrent_connections")]
    pub max_concurrent_connections: usize,
    /// 同时处于 DNS/上游 TCP 建连阶段的请求上限。失败线路上的拨号会占着
    /// smoltcp socket 和本地端口，必须单独限流，避免重试风暴放大资源占用。
    #[serde(default = "default_max_pending_dials")]
    pub max_pending_dials: usize,
    /// SOCKS5 握手（含 read_command）超时；超时即关
    #[serde(with = "humantime_serde")]
    pub handshake_timeout: Duration,
    /// 从开始拨第一个候选到整体失败的总时限，覆盖所有 Happy Eyeballs 尝试。
    #[serde(with = "humantime_serde", default = "default_connect_timeout")]
    pub connect_timeout: Duration,
    /// 相邻候选的错峰启动间隔。
    #[serde(with = "humantime_serde", default = "default_happy_eyeballs_delay")]
    pub happy_eyeballs_delay: Duration,
    /// 两族都用时，先拨的那一族过了这么久还没连上，才开始拨另一族（先拨的那
    /// 一族明确失败时不等）。默认 2 秒。
    ///
    /// v0.6.0 及之前另一族和同族的备选地址一样，只错开 `happy_eyeballs_delay`
    /// （200ms）：握手稍慢一点，一个请求就在隧道里开出两条新连接。隧道丢握手包
    /// 的时候所有握手都慢，新建连接的数量正好在最不该多的时候翻倍。2 秒让丢了
    /// 一个握手包、靠 1 秒后的重传连上的请求不再触发另一族。设成和
    /// `happy_eyeballs_delay` 一样就是原来的行为。
    #[serde(with = "humantime_serde", default = "default_family_fallback_delay")]
    pub family_fallback_delay: Duration,
    /// 单个目标最多尝试多少条 DNS 候选，防止恶意响应放大资源占用。
    #[serde(default = "default_max_dial_candidates")]
    pub max_dial_candidates: usize,
    /// 同一客户端拨号同时在飞的候选上限。
    #[serde(default = "default_max_parallel_dials")]
    pub max_parallel_dials: usize,
    /// 双向 relay 的 idle 超时；上下行都无数据传输到达时关连接
    #[serde(with = "humantime_serde")]
    pub idle_timeout: Duration,
    /// SOCKS TCP relay 每次读写使用的 buffer 大小。有数据要转发时才从池里取，
    /// 转发完归还，空闲连接不占用。
    #[serde(default = "default_relay_buffer_size")]
    pub relay_buffer_size: usize,
    /// 全部连接的收发缓冲和中继缓冲合计的内存预算，单位 MiB。`0`（默认）=
    /// 自动：物理内存的 25%。
    ///
    /// 预算用完后程序不会多分配：每条连接退到保底的几 KiB，通告给对端的窗口
    /// 随之收小，大流量连接变慢，但所有连接都还能走，也不会因为内存耗尽被
    /// 系统杀掉。`warp_rust_buffer_memory_bytes` 是当前用量。
    #[serde(default)]
    pub buffer_memory_mb: usize,
    /// 鉴权失败后延迟，缓解暴破
    #[serde(with = "humantime_serde")]
    pub auth_fail_sleep: Duration,
    /// v0.3.2：双向 relay 中一侧退出后，给对端的「优雅退出」窗口；超时则 abort。
    /// 默认 500ms（对端正常会在毫秒级响应 CancellationToken + shutdown，grace 只是兜底）。
    #[serde(with = "humantime_serde", default = "default_relay_close_grace")]
    pub relay_close_grace: Duration,
}

/// v0.4.7：64KiB → 32KiB。上下行各用一块，v0.6.0 起有数据时才占用。
pub(crate) const DEFAULT_RELAY_BUFFER_BYTES: usize = 32 * 1024;

fn default_relay_buffer_size() -> usize {
    DEFAULT_RELAY_BUFFER_BYTES
}

/// v0.4.7：128 → 512。
///
/// 这个信号量只覆盖「DNS 解析 + 上游建连」，进入 relay 就释放，所以它约束的是
/// **建连速率**而非并发数：`max_pending_dials / connect_timeout` 就是每秒能接纳
/// 的新连接上限。旧的 128/12s 在拨号大面积超时时会把速率压到 10.7 次/秒，其余
/// 全部秒拒——现场那次故障里 40.9 次/秒的 dial_pressure 拒绝就是这么来的。
/// 512/8s = 64 次/秒，正常路径（握手 50-300ms）下实际可达 1700+ 次/秒。
fn default_max_pending_dials() -> usize {
    512
}

/// v0.4.7：12s → 8s。
///
/// WARP 隧道内的 TCP 握手正常在 50-300ms 完成，8s 有 25 倍余量。缩短它同时抬高了
/// 拨号池在故障期的周转率（见 [`default_max_pending_dials`]），让「一个坏目标拖垮
/// 整个端口」的窗口变窄。
fn default_connect_timeout() -> Duration {
    Duration::from_secs(8)
}

fn default_happy_eyeballs_delay() -> Duration {
    Duration::from_millis(200)
}

fn default_family_fallback_delay() -> Duration {
    Duration::from_secs(2)
}

fn default_max_dial_candidates() -> usize {
    8
}

fn default_max_parallel_dials() -> usize {
    2
}

fn default_relay_close_grace() -> Duration {
    Duration::from_millis(500)
}

impl Default for LimitsConfig {
    fn default() -> Self {
        Self {
            max_concurrent_connections: default_max_concurrent_connections(),
            max_pending_dials: default_max_pending_dials(),
            handshake_timeout: Duration::from_secs(10),
            connect_timeout: default_connect_timeout(),
            happy_eyeballs_delay: default_happy_eyeballs_delay(),
            family_fallback_delay: default_family_fallback_delay(),
            max_dial_candidates: default_max_dial_candidates(),
            max_parallel_dials: default_max_parallel_dials(),
            idle_timeout: Duration::from_secs(300),
            relay_buffer_size: default_relay_buffer_size(),
            buffer_memory_mb: 0,
            auth_fail_sleep: Duration::from_secs(1),
            relay_close_grace: default_relay_close_grace(),
        }
    }
}

/// DNS 解析策略
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DnsConfig {
    /// 先问哪一处：
    /// "system"（默认，宿主 DNS，最快但泄漏域名）|
    /// "tunnel"（隧道内 UDP 拨 servers，更隐私，多一跳 RTT；带缓存后几乎无感）
    pub mode: DnsMode,
    /// 隧道内查询用的 DNS server 列表（IPv4:port）：`mode = "tunnel"` 时只问
    /// 它们，`mode = "system"` 时是宿主 DNS 问不到之后的后备（见 `fallback`）。
    pub servers: Vec<SocketAddr>,
    /// 单次 DNS 查询超时
    #[serde(with = "humantime_serde")]
    pub timeout: Duration,
    /// 有界缓存 TTL；命中跳过 DNS 查询
    #[serde(with = "humantime_serde")]
    pub cache_ttl: Duration,
    /// 服务器明确回答「没有」（域名不存在，或者没有这类记录）之后缓存多久。
    /// 防止不存在的域名被反复查询。默认 5s。
    ///
    /// v0.6.0 及之前查询**失败**（超时之类）也按它缓存：本机 DNS 超时一次，同一个
    /// 域名接下来 5 秒的请求都直接失败。现在查询失败按 `failure_ttl`。
    #[serde(with = "humantime_serde", default = "default_dns_negative_ttl")]
    pub negative_ttl: Duration,
    /// 查询没有得到回答（超时、服务器报错，后备路径也问过了）之后，隔多久才
    /// 再去查同一个域名。默认 1s；`0s` = 每个请求都重新查。
    #[serde(with = "humantime_serde", default = "default_dns_failure_ttl")]
    pub failure_ttl: Duration,
    /// 查询没有得到回答时，缓存过期不超过这么久的结果继续用。默认 1h；`0s` 关闭。
    ///
    /// 解析器一阵一阵出问题时，已经解析出来过的域名不受影响。地址变了的站点
    /// 在这期间可能连到旧地址——只在查询失败时才会用到过期的结果。
    #[serde(with = "humantime_serde", default = "default_dns_stale_ttl")]
    pub stale_ttl: Duration,
    /// `mode = "system"` 时，宿主 DNS 问不到（或者 1 秒还没回答）是否改经隧道
    /// 问 `servers`。默认 true。`mode = "tunnel"` 时没有作用：隧道里问不到也
    /// 不会去问宿主 DNS。
    ///
    /// 宿主 DNS 明确回答「没有这个域名」不算问不到，不会再去问另一边（本机用
    /// DNS 做屏蔽的不受影响）。例外是 Docker 镜像（glibc）和 macOS：那里宿主
    /// DNS 拒绝查询时系统报的也是「没有这个域名」，分不出来，所以会再经隧道
    /// 求证一次；要完全按宿主 DNS 的回答来，设 `fallback = false`。
    #[serde(default = "default_dns_fallback")]
    pub fallback: bool,
    /// DNS 缓存条目硬上限，避免客户端用随机域名让 HashMap 无界增长。
    #[serde(default = "default_dns_max_cache_entries")]
    pub max_cache_entries: usize,
}

fn default_dns_negative_ttl() -> Duration {
    Duration::from_secs(5)
}

fn default_dns_failure_ttl() -> Duration {
    Duration::from_secs(1)
}

fn default_dns_stale_ttl() -> Duration {
    Duration::from_secs(60 * 60)
}

fn default_dns_fallback() -> bool {
    true
}

fn default_dns_max_cache_entries() -> usize {
    4096
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum DnsMode {
    System,
    Tunnel,
}

impl Default for DnsConfig {
    fn default() -> Self {
        Self {
            mode: DnsMode::System,
            servers: vec!["1.1.1.1:53".parse().unwrap(), "1.0.0.1:53".parse().unwrap()],
            timeout: Duration::from_secs(3),
            cache_ttl: Duration::from_secs(60),
            negative_ttl: default_dns_negative_ttl(),
            failure_ttl: default_dns_failure_ttl(),
            stale_ttl: default_dns_stale_ttl(),
            fallback: default_dns_fallback(),
            max_cache_entries: default_dns_max_cache_entries(),
        }
    }
}

impl Config {
    /// 按 默认值 → `config.toml`（存在时）→ `WARP_RUST_*` 环境变量 三层叠加加载。
    ///
    /// 返回 `crate::error::Result<Self>` 而非 `Result<Self, figment::Error>`：
    ///   1) figment::Error 大小 208 B，直接当 Err 类型会让本函数签名触发
    ///      clippy::result_large_err（默认阈值 128 B），与 Error::Figment 是否 Box
    ///      无关；
    ///   2) 不再向 caller 泄漏配置后端实现细节；
    ///   3) main.rs / config_watch.rs 里原本就是 `?` 立刻转 crate Error，所以
    ///      caller 端零改动、行为不变。
    pub fn load(path: Option<&Path>) -> crate::error::Result<Self> {
        let mut user = Figment::new();
        if let Some(p) = path {
            if p.exists() {
                user = user.merge(Toml::file(p));
            }
        }
        let user = user.merge(Env::prefixed("WARP_RUST_").split("__"));
        Self::from_user_sources(user, total_system_memory_bytes())
    }

    /// 把用户提供的配置（文件 + 环境变量）叠到默认值上，并补全「留空 = 自适应」
    /// 的字段。物理内存作为参数注入，便于单测覆盖各种内存规模。
    fn from_user_sources(
        user: Figment,
        total_memory_bytes: Option<usize>,
    ) -> crate::error::Result<Self> {
        let mut cfg: Config = Figment::from(Serialized::defaults(Config::default()))
            .merge(&user)
            .extract()?;
        // 默认值层里的并发上限是按本机内存算的。用户没写这一项时，按注入的
        // 内存规模重算（两者只在单测里不同）。
        if user
            .find_value("limits.max_concurrent_connections")
            .is_err()
        {
            // 建连阶段的备选连接也要占本地端口。自动并发给它们让出位置，否则
            // 调大过 max_pending_dials / max_parallel_dials 的配置会在端口容量
            // 校验上启动失败。
            let dial_ports = cfg
                .limits
                .max_pending_dials
                .saturating_mul(cfg.limits.max_parallel_dials.saturating_sub(1));
            cfg.limits.max_concurrent_connections =
                adaptive_max_concurrent_connections(total_memory_bytes)
                    .min(TCP_PORT_CAPACITY.saturating_sub(dial_ports))
                    .max(1);
            // 极小内存的机器上自动并发可能低于默认的建连上限；建连上限也没写时
            // 跟着收紧，而不是让两个都没人写过的默认值互相校验不过。
            if user.find_value("limits.max_pending_dials").is_err() {
                cfg.limits.max_pending_dials = cfg
                    .limits
                    .max_pending_dials
                    .min(cfg.limits.max_concurrent_connections);
            }
        }
        Ok(cfg)
    }

    /// 不写 `max_concurrent_connections` 时本机会得到的并发上限。
    pub fn automatic_max_concurrent_connections() -> usize {
        adaptive_max_concurrent_connections(total_system_memory_bytes())
    }

    /// 缓冲预算（字节）：配置了 `buffer_memory_mb` 就用它，否则按内存自动推算。
    pub fn buffer_memory_bytes(&self) -> usize {
        self.buffer_memory_bytes_with(total_system_memory_bytes())
    }

    fn buffer_memory_bytes_with(&self, total_memory_bytes: Option<usize>) -> usize {
        match self.limits.buffer_memory_mb {
            0 => adaptive_buffer_memory_bytes(
                self.limits.max_concurrent_connections,
                total_memory_bytes,
            ),
            mb => mb.saturating_mul(1024 * 1024),
        }
    }

    /// 第 `index` 条隧道的地址族设置：`family_per_tunnel` 里写了就用它，否则用
    /// `family`。
    pub fn family_for_tunnel(&self, index: usize) -> FamilyMode {
        self.egress
            .family_per_tunnel
            .get(index)
            .copied()
            .unwrap_or(self.egress.family)
    }

    /// 第 `index` 条隧道的账号目录。第 0 条就是数据目录本身（`account.json` 的
    /// 位置和只有一条隧道时一样，旧版本读的也是它），其余在 `tN/` 下。
    pub fn account_dir_for_tunnel(&self, index: usize) -> PathBuf {
        match index {
            0 => self.warp.data_dir.clone(),
            n => self.warp.data_dir.join(format!("t{n}")),
        }
    }

    /// 每条隧道的用户态 TCP 栈实际使用的分片数：配置了就用配置的，否则按并发
    /// 上限推算。
    ///
    /// 多条隧道时每条隧道有自己的协议栈，连接在它们之间平分，所以按
    /// 「并发上限 ÷ 隧道数」算，再留一倍余量：有隧道不健康时，它的那一份由其余
    /// 几条分担。
    pub fn netstack_shards(&self) -> usize {
        match self.warp.netstack_shards {
            0 => {
                let limit = self.limits.max_concurrent_connections;
                let per_tunnel = match self.warp.tunnels {
                    0 | 1 => limit,
                    tunnels => (limit.div_ceil(tunnels) * 2).min(limit),
                };
                wireguard_netstack::netstack::shards_for_connections(per_tunnel)
            }
            shards => shards,
        }
    }

    /// 满并发、缓冲预算用完时的内存占用上限（字节）：每条连接的固定开销加上
    /// 缓冲预算。
    fn memory_ceiling_bytes(&self, total_memory_bytes: Option<usize>) -> usize {
        self.limits
            .max_concurrent_connections
            .saturating_mul(CONNECTION_FIXED_BYTES)
            .saturating_add(self.buffer_memory_bytes_with(total_memory_bytes))
    }

    /// 内存护栏：内存占用上限与物理内存比对。物理内存作为参数注入，便于单测
    /// 覆盖各种内存规模。
    fn check_memory_guard(&self, total_memory_bytes: Option<usize>) -> Result<(), String> {
        let Some(total) = total_memory_bytes else {
            return Ok(());
        };
        let ceiling = self.memory_ceiling_bytes(total_memory_bytes);
        let ratio = ceiling as f64 / total as f64;
        if ratio >= MEMORY_GUARD_REFUSE_PERCENT as f64 / 100.0 {
            return Err(format!(
                "[limits] 满并发时最多可占用 {:.1} GiB 内存（{} 条连接 × {} KiB 固定开销 + \
                 {} MiB 缓冲预算），达到可用内存 {:.1} GiB 的 {:.0}%，启动后有 OOM 的风险。\
                 请删掉 max_concurrent_connections 和 buffer_memory_mb 这两行（留空时\
                 按内存自动推算），或把它们调低",
                ceiling as f64 / 1073741824.0,
                self.limits.max_concurrent_connections,
                CONNECTION_FIXED_BYTES / 1024,
                self.buffer_memory_bytes_with(total_memory_bytes) / (1024 * 1024),
                total as f64 / 1073741824.0,
                ratio * 100.0
            ));
        }
        Ok(())
    }

    /// 配置的内存占用上限超出 cgroup 内存上限（容器的 `--memory`、systemd 的
    /// `MemoryMax=`）时的告警文案；没有这样的上限、或者没有超出时返回 `None`。
    ///
    /// 只告警、不拒绝启动：此前的版本不看 cgroup 上限，这样的配置一直能启动，
    /// 升级后直接拒绝会让服务起不来。不写并发上限和缓冲预算时两者都按 cgroup
    /// 上限自动推算，不会走到这里。
    pub fn cgroup_memory_warning(&self) -> Option<String> {
        let limit = cgroup_memory_limit_bytes()?;
        if physical_memory_bytes().is_some_and(|physical| physical <= limit) {
            return None;
        }
        self.check_memory_guard(Some(limit)).err()
    }

    /// 启动前安全校验：拒绝公网（非 loopback）+ 无鉴权组合。
    /// 用户若清楚自己在做什么，可设环境变量 `WARP_RUST_ALLOW_OPEN_PROXY=1` 跳过。
    ///
    /// v0.3.2 起，容器内 `0.0.0.0` 例外**额外**需要 `WARP_RUST_TRUSTED_HOST_NET=1`
    /// —— 语义即「部署方已用宿主 `-p 127.0.0.1:...` 限定，对宿主网络栈安全负责」。
    /// 仓库 `scripts/run-docker.sh`、`docker-compose.yml`、`scripts/quickstart.sh`
    /// 都显式注入此 env；走仓库脚本的用户完全无感。手搓 `docker run -p 1080:1080
    /// ghcr.io/...` 且不带 auth 的高危姿势会被堵住（v0.3.2 BREAKING change）。
    pub fn validate(&self) -> Result<(), String> {
        self.validate_with_container(detect_container())
    }

    /// 与 [`Self::validate`] 等价，但容器探测结果作为参数注入，便于单测覆盖两条分支。
    /// 内部读取 `WARP_RUST_TRUSTED_HOST_NET` env 后转交 [`Self::validate_with`]。
    pub fn validate_with_container(&self, is_container: bool) -> Result<(), String> {
        let trusted_host_net =
            std::env::var("WARP_RUST_TRUSTED_HOST_NET").ok().as_deref() == Some("1");
        self.validate_with(is_container, trusted_host_net)
    }

    /// 纯函数版校验：容器探测与「是否信任宿主网络」均由参数注入，**不读任何 env**。
    /// 单测直接调这个版本，避免 process-global env 在并行 cargo test 中互相污染。
    /// （ALLOW_OPEN_PROXY env 仍读，但作为显式 escape hatch，测试默认不触发该路径。）
    pub fn validate_with(&self, is_container: bool, trusted_host_net: bool) -> Result<(), String> {
        let ip = self.server.bind.ip();
        if !ip.is_loopback() && self.server.auth.is_none() {
            // 1) 用户显式声明接受风险，最高优先级（保留 v0.1.1 起的公共契约）
            if std::env::var("WARP_RUST_ALLOW_OPEN_PROXY").ok().as_deref() == Some("1") {
                tracing::warn!(
                    bind = %self.server.bind,
                    "WARP_RUST_ALLOW_OPEN_PROXY=1：跳过开放代理校验（你已显式接受高风险）"
                );
                counter!(M_OPEN_PROXY_ALLOWED).increment(1);
            // 2) 容器内 + 0.0.0.0 + 显式声明信任宿主网络 → 放行（warn + counter）。
            //    代码看不到宿主 -p，必须由部署方对宿主 loopback 限定负责。
            //    仅放行 IPv4 0.0.0.0；IPv6 :: 仍按原策略拒绝（双栈公网监听不在此例外里）。
            } else if is_container
                && ip == std::net::IpAddr::V4(Ipv4Addr::UNSPECIFIED)
                && trusted_host_net
            {
                tracing::warn!(
                    bind = %self.server.bind,
                    trusted_host_net = true,
                    "容器内监听 0.0.0.0 + 无 [server.auth] + WARP_RUST_TRUSTED_HOST_NET=1：\
                     放行；假设宿主 -p 已限定到 loopback（如 -p 127.0.0.1:1080:1080）。\
                     若实际用 -p 0.0.0.0:1080:1080 或 -p 1080:1080 暴露到公网，等于开放代理"
                );
                counter!(M_CONTAINER_OPEN_PROXY_WARN).increment(1);
                counter!(M_OPEN_PROXY_ALLOWED).increment(1);
            } else {
                // 容器场景下额外提示 trusted-host-net 这条出路；非容器场景不提（无意义）。
                let container_hint = if is_container
                    && ip == std::net::IpAddr::V4(Ipv4Addr::UNSPECIFIED)
                {
                    "\n  · 容器场景（v0.3.2+）：若宿主侧已用 `-p 127.0.0.1:<port>:<port>` 限定到 loopback，\
                     可设环境变量 WARP_RUST_TRUSTED_HOST_NET=1 表示你对宿主网络栈负责。\
                     仓库 scripts/run-docker.sh / docker-compose.yml / scripts/quickstart.sh 已默认注入；\
                     裸 `docker run` 或自定义部署需自己加。"
                } else {
                    ""
                };
                return Err(format!(
                    "拒绝启动：server.bind = {} 不是 loopback，但 [server.auth] 为空。\n  \
                     这等于把无鉴权的 SOCKS5 暴露给互联网。\n  \
                     · 改回本机：把 bind 改成 127.0.0.1:<port>\n  \
                     · 启用鉴权：在 config.toml 加 [server.auth] username/password（≥16 位强密码）\n  \
                     · 显式覆盖（不推荐）：设置环境变量 WARP_RUST_ALLOW_OPEN_PROXY=1{}",
                    self.server.bind,
                    container_hint,
                ));
            }
        }
        // metrics 端口同样校验：含运营信息，公网暴露不可（无 metrics 鉴权机制）
        let m = self.metrics.bind.ip();
        if self.metrics.enabled && !m.is_loopback() {
            tracing::warn!(
                bind = %self.metrics.bind,
                "metrics 监听非 loopback；建议改为 127.0.0.1:9090 或通过反代/SSH 转发访问"
            );
        }
        if self.warp.mtu < 576 || self.warp.mtu > 1420 {
            return Err(format!(
                "[warp] mtu = {} 超出建议范围；请使用 576..=1420，WARP 常用 1280 或 1420",
                self.warp.mtu
            ));
        }
        if self.health.targets.is_empty()
            || self.health.min_successes == 0
            || self.health.min_successes > self.health.targets.len()
        {
            return Err(format!(
                "[health] min_successes={} 必须在 1..=targets.len()={} 范围内",
                self.health.min_successes,
                self.health.targets.len()
            ));
        }
        if self.health.interval.is_zero() || self.health.timeout.is_zero() {
            return Err("[health] interval 和 timeout 必须大于 0".into());
        }
        for host in &self.health.canary_hosts {
            if crate::health::parse_host_port(host).is_none() {
                return Err(format!(
                    "[health] canary_hosts 里的 {host:?} 不是合法的 `域名:端口`"
                ));
            }
        }
        if !(1..=MAX_TUNNELS).contains(&self.warp.tunnels) {
            return Err(format!(
                "[warp] tunnels = {} 超出 1..={MAX_TUNNELS}",
                self.warp.tunnels
            ));
        }
        if self.warp.tunnel_register_spacing > Duration::from_secs(60 * 60) {
            return Err("[warp] tunnel_register_spacing 不能超过 1h".into());
        }
        if !(1..=10).contains(&self.health.unhealthy_after) {
            return Err(format!(
                "[health] unhealthy_after = {} 超出 1..=10",
                self.health.unhealthy_after
            ));
        }
        if self.warp.netstack_shards > wireguard_netstack::netstack::MAX_SHARDS {
            return Err(format!(
                "[warp] netstack_shards = {} 超出 0..={}（0 表示按并发上限自动选择）",
                self.warp.netstack_shards,
                wireguard_netstack::netstack::MAX_SHARDS
            ));
        }
        if self.reputation.enabled {
            let r = &self.reputation;
            if r.urls.is_empty() {
                return Err("[reputation] 启用时 urls 不能为空".into());
            }
            for url in &r.urls {
                if let Err(e) = crate::reputation::ProbeUrl::parse(url) {
                    return Err(format!("[reputation] urls 里的 {url:?} 无效：{e}"));
                }
            }
            if r.check_interval < Duration::from_secs(30) {
                return Err(
                    "[reputation] check_interval 不能小于 30s；探测过于频繁本身就会被当成异常流量"
                        .into(),
                );
            }
            if r.timeout.is_zero() || r.recheck_delay.is_zero() {
                return Err("[reputation] timeout 和 recheck_delay 必须大于 0".into());
            }
            if !(1..=10).contains(&r.confirm_checks) {
                return Err("[reputation] confirm_checks 必须在 1..=10".into());
            }
            if r.confirm_window < r.recheck_delay
                || r.confirm_window > Duration::from_secs(24 * 60 * 60)
            {
                return Err(
                    "[reputation] confirm_window 不能小于 recheck_delay，也不能超过 24h".into(),
                );
            }
            if !(1..=10).contains(&r.candidate_checks) {
                return Err("[reputation] candidate_checks 必须在 1..=10".into());
            }
            if r.min_exit_dwell > Duration::from_secs(24 * 60 * 60) {
                return Err("[reputation] min_exit_dwell 不能超过 24h".into());
            }
            if !(1..=10).contains(&r.max_candidates_per_rotation) {
                return Err("[reputation] max_candidates_per_rotation 必须在 1..=10".into());
            }
            if !(1..=30).contains(&r.max_rotations_per_hour) {
                return Err("[reputation] max_rotations_per_hour 必须在 1..=30".into());
            }
            if r.rotation_cooldown < Duration::from_secs(30) {
                return Err("[reputation] rotation_cooldown 不能小于 30s".into());
            }
            if r.detect_cn_region {
                if !(1..=20).contains(&r.cn_region_give_up_after) {
                    return Err("[reputation] cn_region_give_up_after 必须在 1..=20".into());
                }
                if r.cn_region_pause < Duration::from_secs(10 * 60) {
                    return Err(
                        "[reputation] cn_region_pause 不能小于 10m；它的作用就是不让程序反复注册账户"
                            .into(),
                    );
                }
            }
            if r.user_agent.trim().is_empty()
                || r.user_agent.bytes().any(|b| b == b'\r' || b == b'\n')
            {
                return Err("[reputation] user_agent 不能为空，也不能包含换行".into());
            }
        }
        if self.recovery.reconnect_after == 0
            || self.recovery.reconnect_after > self.recovery.rebuild_config_after
            || self.recovery.rebuild_config_after > self.recovery.reregister_after
            || self.recovery.reregister_after > self.recovery.rotate_identity_after
        {
            return Err(
                "[recovery] 阈值必须非零并按 reconnect <= rebuild <= reregister <= rotate 排列"
                    .into(),
            );
        }
        if self.recovery.backoff_min > self.recovery.backoff_max {
            return Err("[recovery] backoff_min 不能大于 backoff_max".into());
        }
        if self.warp.tcp_buffer_size < 65_535 {
            return Err(format!(
                "[warp] tcp_buffer_size = {} 太小；至少 65535，推荐 262144",
                self.warp.tcp_buffer_size
            ));
        }
        if self.warp.tcp_buffer_size > 8 * 1024 * 1024 {
            return Err(format!(
                "[warp] tcp_buffer_size = {} 过大；上限 8388608",
                self.warp.tcp_buffer_size
            ));
        }
        if self.limits.relay_buffer_size < 4096 {
            return Err(format!(
                "[limits] relay_buffer_size = {} 太小；至少 4096，推荐 65536",
                self.limits.relay_buffer_size
            ));
        }
        if self.limits.relay_buffer_size > 1024 * 1024 {
            return Err(format!(
                "[limits] relay_buffer_size = {} 过大；上限 1048576",
                self.limits.relay_buffer_size
            ));
        }
        if !(1..=MAX_CONCURRENT_CONNECTIONS).contains(&self.limits.max_concurrent_connections) {
            return Err(format!(
                "[limits] max_concurrent_connections = {} 超出 1..={MAX_CONCURRENT_CONNECTIONS}\
                 （单实例上限；需要更多请运行多个实例）",
                self.limits.max_concurrent_connections
            ));
        }
        if self.limits.buffer_memory_mb != 0
            && !(MIN_BUFFER_MEMORY_BYTES / (1024 * 1024)..=1024 * 1024)
                .contains(&self.limits.buffer_memory_mb)
        {
            return Err(format!(
                "[limits] buffer_memory_mb = {} 超出 {}..=1048576（0 或不写表示按内存自动选择）",
                self.limits.buffer_memory_mb,
                MIN_BUFFER_MEMORY_BYTES / (1024 * 1024)
            ));
        }
        if self.limits.max_pending_dials == 0
            || self.limits.max_pending_dials > self.limits.max_concurrent_connections
        {
            return Err(format!(
                "[limits] max_pending_dials={} 必须在 1..=max_concurrent_connections={} 范围内",
                self.limits.max_pending_dials, self.limits.max_concurrent_connections
            ));
        }
        if self.limits.connect_timeout.is_zero() {
            return Err("[limits] connect_timeout 必须大于 0".into());
        }
        if self.limits.handshake_timeout.is_zero() || self.limits.idle_timeout.is_zero() {
            return Err("[limits] handshake_timeout 和 idle_timeout 必须大于 0".into());
        }
        if self.limits.happy_eyeballs_delay.is_zero() {
            return Err("[limits] happy_eyeballs_delay 必须大于 0".into());
        }
        if self.limits.family_fallback_delay.is_zero() {
            return Err("[limits] family_fallback_delay 必须大于 0".into());
        }
        if !(1..=32).contains(&self.limits.max_dial_candidates) {
            return Err("[limits] max_dial_candidates 必须在 1..=32".into());
        }
        if !(1..=4).contains(&self.limits.max_parallel_dials) {
            return Err("[limits] max_parallel_dials 必须在 1..=4".into());
        }
        let max_dial_ports = self
            .limits
            .max_pending_dials
            .saturating_mul(self.limits.max_parallel_dials.saturating_sub(1));
        if self
            .limits
            .max_concurrent_connections
            .saturating_add(max_dial_ports)
            > TCP_PORT_CAPACITY
        {
            return Err(
                "[limits] max_concurrent_connections + max_pending_dials * (max_parallel_dials - 1) 不能超过 32768（用户态 TCP 临时端口容量）"
                    .into(),
            );
        }
        if self.dns.max_cache_entries == 0 || self.dns.max_cache_entries > 1_000_000 {
            return Err("[dns] max_cache_entries 必须在 1..=1000000".into());
        }
        if self.dns.timeout.is_zero() {
            return Err("[dns] timeout 必须大于 0".into());
        }
        if self.dns.mode == DnsMode::Tunnel && self.dns.servers.is_empty() {
            return Err("[dns] mode=tunnel 时 servers 不能为空".into());
        }
        // 护栏按物理内存算。cgroup 上限更小的情况只告警（见
        // [`Self::cgroup_memory_warning`]），不拒绝启动。
        self.check_memory_guard(physical_memory_bytes())?;
        // 鉴权字段健全性
        if let Some(auth) = &self.server.auth {
            if auth.username.is_empty() || auth.password.is_empty() {
                return Err("[server.auth] username 或 password 不能为空".into());
            }
            if auth.password.len() < 8 {
                return Err(format!(
                    "[server.auth] password 长度仅 {}，至少 8 位；推荐 ≥16 位强密码",
                    auth.password.len()
                ));
            }
            if !ip.is_loopback() {
                let strong = auth.password.len() >= 16
                    && auth.password.bytes().any(|c| c.is_ascii_lowercase())
                    && auth.password.bytes().any(|c| c.is_ascii_uppercase())
                    && auth.password.bytes().any(|c| c.is_ascii_digit());
                if !strong {
                    return Err(
                        "公网监听的 [server.auth] password 必须至少 16 位，并包含大小写字母和数字"
                            .into(),
                    );
                }
            }
        }
        Ok(())
    }
}

/// 容器环境探测：用于把 validate 的开放代理拒绝放宽为 warn。
///
/// 命中任一即认为是容器：
/// - 存在 `/.dockerenv`（Docker / 多数 OCI runtime 都会写）
/// - `/proc/1/cgroup` 含 `docker` / `containerd` / `kubepods` / `podman` / `lxc`
///
/// 故意不读 env（PID/HOSTNAME 之类太脆），有 io；测试请走 `validate_with_container`。
fn detect_container() -> bool {
    if std::path::Path::new("/.dockerenv").exists() {
        return true;
    }
    if let Ok(cg) = std::fs::read_to_string("/proc/1/cgroup") {
        for marker in ["docker", "containerd", "kubepods", "podman", "lxc"] {
            if cg.contains(marker) {
                return true;
            }
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg_with(bind: &str, auth: Option<(&str, &str)>) -> Config {
        let mut c = Config::default();
        c.server.bind = bind.parse().unwrap();
        c.server.auth = auth.map(|(u, p)| AuthConfig {
            username: u.into(),
            password: p.into(),
        });
        c
    }

    #[test]
    fn validate_loopback_no_auth_ok() {
        assert!(cfg_with("127.0.0.1:1080", None).validate().is_ok());
    }

    #[test]
    fn validate_public_no_auth_rejected() {
        let err = cfg_with("0.0.0.0:1080", None).validate().unwrap_err();
        assert!(err.contains("拒绝启动"));
    }

    #[test]
    fn validate_public_with_auth_ok() {
        assert!(cfg_with("0.0.0.0:1080", Some(("u", "MyStrongPass123!")))
            .validate()
            .is_ok());
    }

    #[test]
    fn validate_weak_password_rejected() {
        let err = cfg_with("0.0.0.0:1080", Some(("u", "short")))
            .validate()
            .unwrap_err();
        assert!(err.contains("password"));
    }

    #[test]
    fn validate_public_long_but_low_entropy_password_rejected() {
        let err = cfg_with("0.0.0.0:1080", Some(("u", "aaaaaaaaaaaaaaaaaaaa")))
            .validate()
            .unwrap_err();
        assert!(err.contains("大小写"));
    }

    #[test]
    fn validate_rejects_dial_concurrency_beyond_port_capacity() {
        let mut cfg = Config::default();
        cfg.limits.max_concurrent_connections = 16_384;
        cfg.limits.max_pending_dials = 16_384;
        cfg.limits.max_parallel_dials = 4;
        let err = cfg.validate().unwrap_err();
        assert!(err.contains("32768"));
    }

    #[test]
    fn validate_rejects_pending_dials_above_connection_limit() {
        let mut cfg = Config::default();
        cfg.limits.max_concurrent_connections = 64;
        cfg.limits.max_pending_dials = 65;
        let err = cfg.validate().unwrap_err();
        assert!(err.contains("max_pending_dials"));
    }
}

#[cfg(test)]
mod container_tests {
    use super::*;

    fn cfg(bind: &str) -> Config {
        let mut c = Config::default();
        c.server.bind = bind.parse().unwrap();
        c.server.auth = None;
        c
    }

    // 所有测试都走 validate_with(is_container, trusted_host_net) 直接传参，
    // 不动 process-global env —— 这样和 cargo 默认并行 test 完美兼容，
    // 也不需要 Mutex 串行（参见 v0.3.2 regression review 的核心要求）。

    #[test]
    fn validate_container_v4_no_auth_with_trust_ok() {
        // 容器 + 0.0.0.0 + 无 auth + 显式信任宿主网络 → 放行（warn + counter）
        assert!(cfg("0.0.0.0:1080").validate_with(true, true).is_ok());
    }

    #[test]
    fn validate_container_v4_no_auth_without_trust_rejected() {
        // 关键回归（v0.3.2 新增）：容器 + 0.0.0.0 + 无 auth + 未信任 → 拒绝。
        // 这条直接堵住裸 `docker run -p 1080:1080 ghcr.io/...` 把无鉴权 SOCKS5
        // 挂到宿主 INADDR_ANY 的开放代理姿势（用户决策：Dockerfile 不设默认 ENV，
        // 强制部署方显式 opt-in，BREAKING change）。
        let err = cfg("0.0.0.0:1080").validate_with(true, false).unwrap_err();
        assert!(err.contains("拒绝启动"));
        assert!(
            err.contains("WARP_RUST_TRUSTED_HOST_NET"),
            "容器场景的错误消息必须提示 trusted-host-net 这条出路；实际：{err}"
        );
        // 同时保留 ALLOW_OPEN_PROXY 这条已发布契约的提示
        assert!(err.contains("WARP_RUST_ALLOW_OPEN_PROXY"));
    }

    #[test]
    fn validate_non_container_v4_no_auth_still_rejected() {
        // 主机直跑：即便 trusted=true 也必须拒绝 —— trust 只对容器+0.0.0.0 组合生效。
        let err = cfg("0.0.0.0:1080").validate_with(false, true).unwrap_err();
        assert!(err.contains("拒绝启动"));
    }

    #[test]
    fn validate_container_v6_unspecified_still_rejected() {
        // 容器例外仅覆盖 IPv4 0.0.0.0；:: 仍走原策略，即便 trusted=true 也拒
        let err = cfg("[::]:1080").validate_with(true, true).unwrap_err();
        assert!(err.contains("拒绝启动"));
    }
}

#[cfg(test)]
mod adaptive_concurrency_tests {
    use super::*;

    /// 自适应默认值必须始终落在 validate() 接受的区间内，否则「用默认配置
    /// 启动」会被自己的校验拒绝——v0.4.7 的固定 4096 就是这么把 1GiB 机器
    /// 挡在门外的。
    #[test]
    fn adaptive_default_is_always_within_validated_range() {
        let value = default_max_concurrent_connections();
        assert!(
            (1..=MAX_CONCURRENT_CONNECTIONS).contains(&value),
            "自适应默认值 {value} 落在 validate 的范围之外"
        );
        assert!(Config::default().validate().is_ok());
    }

    const MIB: usize = 1024 * 1024;
    const GIB: usize = 1024 * MIB;

    /// 各种内存规模：128 MiB 的小鸡到 64 GiB 的大机器，外加「1 GiB」VPS 实际
    /// 报出来的 MemTotal（比标称少几十 MiB）。
    const MEMORY_SIZES: [usize; 11] = [
        128 * MIB,
        256 * MIB,
        512 * MIB,
        768 * MIB,
        961 * MIB,
        GIB,
        2 * GIB,
        4 * GIB,
        8 * GIB,
        16 * GIB,
        64 * GIB,
    ];

    fn load_with(toml: &str, total_memory_bytes: usize) -> Config {
        Config::from_user_sources(
            Figment::new().merge(Toml::string(toml)),
            Some(total_memory_bytes),
        )
        .expect("config must parse")
    }

    /// 自动并发与文档里的表一致：只由内存决定，2 GiB 起就是单实例上限。
    #[test]
    fn automatic_limit_follows_memory() {
        let limit = |total| load_with("", total).limits.max_concurrent_connections;
        assert_eq!(limit(512 * MIB), 7645);
        assert_eq!(limit(GIB), 15_291);
        assert_eq!(limit(2 * GIB), 30_000);
        assert_eq!(limit(4 * GIB), 30_000);
        assert_eq!(limit(64 * GIB), 30_000);

        // 并发上限低于默认的建连上限时，建连上限跟着收紧。
        let tiny = load_with("", 32 * MIB);
        assert!(tiny.limits.max_concurrent_connections < 512);
        assert_eq!(
            tiny.limits.max_pending_dials,
            tiny.limits.max_concurrent_connections
        );

        // 读不到物理内存：保守的固定值。
        let unknown = Config::from_user_sources(Figment::new(), None).unwrap();
        assert_eq!(unknown.limits.max_concurrent_connections, 2048);
        assert_eq!(unknown.buffer_memory_bytes_with(None), 256 * MIB);
    }

    /// cgroup 内存上限：逐级向上取最小值，v1 / v2 两种布局都认，没有限制时
    /// 返回 `None`。
    #[test]
    fn cgroup_memory_limit_is_the_smallest_on_the_path() {
        let mount = std::env::temp_dir().join(format!("warp-rust-cgroup-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&mount);
        let write = |relative: &str, text: &str| {
            let path = mount.join(relative);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, text).unwrap();
        };

        // v2：服务自己没有限制，上一级 slice 限 512 MiB，根没有这个文件。
        write("system.slice/warp-rust.service/memory.max", "max\n");
        write("system.slice/memory.max", "536870912\n");
        assert_eq!(
            cgroup_memory_limit_in(&mount, "0::/system.slice/warp-rust.service\n"),
            Some(512 * MIB)
        );
        // 自己的限制更小时用自己的。
        write("system.slice/warp-rust.service/memory.max", "268435456\n");
        assert_eq!(
            cgroup_memory_limit_in(&mount, "0::/system.slice/warp-rust.service\n"),
            Some(256 * MIB)
        );
        // 容器里（cgroup 命名空间的根）：直接读挂载点。
        write("memory.max", "1073741824\n");
        assert_eq!(cgroup_memory_limit_in(&mount, "0::/\n"), Some(GIB));
        // 命名空间之外的路径不会被拼进文件路径里。
        assert_eq!(cgroup_memory_limit_in(&mount, "0::/../..\n"), Some(GIB));

        // v1：只看 memory 控制器那一行；容器里看到的路径在挂载点下不存在时
        // 退到挂载点。
        write("memory/memory.limit_in_bytes", "2147483648\n");
        let v1 = "12:cpu,cpuacct:/docker/abc\n5:memory:/docker/abc\n1:name=systemd:/docker/abc\n";
        std::fs::remove_file(mount.join("memory.max")).unwrap();
        assert_eq!(cgroup_memory_limit_in(&mount, v1), Some(2 * GIB));

        // 没有任何限制、内容不认识：None。
        assert_eq!(cgroup_memory_limit_in(&mount, "0::/nowhere\n"), None);
        assert_eq!(cgroup_memory_limit_in(&mount, "garbage\n"), None);
        assert_eq!(cgroup_memory_limit_in(&mount, ""), None);

        std::fs::remove_dir_all(&mount).unwrap();
    }

    /// 自动并发给建连阶段的备选连接让出本地端口：调大过建连参数的配置
    /// （v0.5.3 的自动上限 16384 下能启动）在 30000 的上限下也必须能启动。
    #[test]
    fn automatic_limit_leaves_room_for_dial_ports() {
        let cfg = load_with(
            "[limits]\nmax_pending_dials = 1024\nmax_parallel_dials = 4\n",
            8 * GIB,
        );
        assert_eq!(cfg.limits.max_concurrent_connections, 32_768 - 3 * 1024);
        cfg.validate_with(false, false)
            .expect("automatic limit must leave room for dial ports");

        // 默认建连参数下不受影响。
        let cfg = load_with("", 8 * GIB);
        assert_eq!(cfg.limits.max_concurrent_connections, 30_000);

        // 显式写的并发上限不会被悄悄改小，照旧由校验报错。
        let cfg = load_with(
            "[limits]\nmax_concurrent_connections = 30000\nmax_pending_dials = 1024\nmax_parallel_dials = 4\n",
            8 * GIB,
        );
        assert_eq!(cfg.limits.max_concurrent_connections, 30_000);
        assert!(cfg.validate_with(false, false).is_err());
    }

    /// v0.6.0 起缓冲按需分配，调大 buffer 不再压低自动并发——此前 256KiB /
    /// 64KiB 的配置在 2 GiB 机器上只能得到 1638 条。
    #[test]
    fn automatic_limit_no_longer_depends_on_buffer_sizes() {
        let toml = r#"
            [warp]
            tcp_buffer_size = 262144
            [limits]
            relay_buffer_size = 65536
        "#;
        for total in MEMORY_SIZES {
            assert_eq!(
                load_with(toml, total).limits.max_concurrent_connections,
                load_with("", total).limits.max_concurrent_connections
            );
        }
        assert_eq!(
            load_with(toml, 2 * GIB).limits.max_concurrent_connections,
            30_000
        );
    }

    /// 自动缓冲预算：内存的 25%，不低于 16 MiB。
    #[test]
    fn automatic_buffer_budget_follows_memory() {
        let budget = |total| load_with("", total).buffer_memory_bytes_with(Some(total));
        assert_eq!(budget(512 * MIB) / MIB, 127);
        assert_eq!(budget(GIB) / MIB, 255);
        assert_eq!(budget(4 * GIB) / MIB, 1023);
        assert_eq!(budget(32 * MIB), 16 * MIB);

        // 显式配置优先。
        let cfg = load_with("[limits]\nbuffer_memory_mb = 300\n", GIB);
        assert_eq!(cfg.buffer_memory_bytes_with(Some(GIB)), 300 * MIB);
    }

    /// 任何内存规模下，全自动的配置都过得了内存护栏：连接的固定开销加缓冲预算
    /// 不超过内存的 75%。
    #[test]
    fn automatic_limits_always_pass_the_memory_guard() {
        for tcp in [65_535usize, 131_072, 1_048_576] {
            for relay in [4096usize, 32_768, 262_144] {
                let toml = format!(
                    "[warp]\ntcp_buffer_size = {tcp}\n[limits]\nrelay_buffer_size = {relay}\n"
                );
                for total in MEMORY_SIZES {
                    let cfg = load_with(&toml, total);
                    let ceiling = cfg.memory_ceiling_bytes(Some(total));
                    assert!(
                        ceiling * 100 <= total * ADAPTIVE_MEMORY_CAP_PERCENT,
                        "{} MiB：内存上限 {} MiB 超过了 75%",
                        total / MIB,
                        ceiling / MIB
                    );
                    cfg.check_memory_guard(Some(total)).unwrap_or_else(|e| {
                        panic!(
                            "{} MiB：自动并发 {} 被内存护栏拒绝：{e}",
                            total / MIB,
                            cfg.limits.max_concurrent_connections
                        )
                    });
                    assert!(cfg.limits.max_pending_dials <= cfg.limits.max_concurrent_connections);
                }
            }
        }
    }

    /// 手动把并发调到单实例上限时，自动的缓冲预算让出空间：1 GiB 的机器上
    /// 3 万条连接的固定开销已经占 69%，预算只剩保底附近，但仍然能启动。
    #[test]
    fn automatic_budget_makes_room_for_an_explicit_limit() {
        let cfg = load_with("[limits]\nmax_concurrent_connections = 30000\n", GIB);
        assert_eq!(cfg.limits.max_concurrent_connections, 30_000);
        let budget = cfg.buffer_memory_bytes_with(Some(GIB));
        assert_eq!(budget / MIB, 64);
        assert!(cfg.check_memory_guard(Some(GIB)).is_ok());

        // 512 MiB 放不下 3 万条连接的固定开销：拒绝启动，并说明怎么改。
        let cfg = load_with("[limits]\nmax_concurrent_connections = 30000\n", 512 * MIB);
        let err = cfg.check_memory_guard(Some(512 * MIB)).unwrap_err();
        assert!(err.contains("OOM") && err.contains("30000"), "{err}");

        // 并发和预算都写死、加起来超过内存：同样拒绝。
        let cfg = load_with(
            "[limits]\nmax_concurrent_connections = 20000\nbuffer_memory_mb = 600\n",
            GIB,
        );
        assert!(cfg.check_memory_guard(Some(GIB)).is_err());
        assert!(cfg.check_memory_guard(Some(2 * GIB)).is_ok());
    }

    #[test]
    fn explicit_limit_is_never_overridden() {
        let toml = r#"
            [warp]
            tcp_buffer_size = 262144
            [limits]
            max_concurrent_connections = 5000
            relay_buffer_size = 65536
        "#;
        let cfg = load_with(toml, GIB);
        assert_eq!(cfg.limits.max_concurrent_connections, 5000);
        // v0.5.x 里这份配置要 3 GiB 预分配，1 GiB 的机器会被拒绝启动。
        assert!(cfg.check_memory_guard(Some(GIB)).is_ok());

        // 环境变量之类的其他来源同样算显式设置。
        let cfg = Config::from_user_sources(
            Figment::new().merge(Serialized::default(
                "limits.max_concurrent_connections",
                1500usize,
            )),
            Some(64 * GIB),
        )
        .unwrap();
        assert_eq!(cfg.limits.max_concurrent_connections, 1500);

        // 显式写的建连上限不会被悄悄改小：与并发上限冲突时交给校验报错。
        let cfg = load_with("[limits]\nmax_pending_dials = 512\n", 32 * MIB);
        assert_eq!(cfg.limits.max_pending_dials, 512);
    }

    /// 存量配置里写死的旧上限值照常可用；超过单实例上限的值被校验拒绝。
    #[test]
    fn concurrency_limit_range() {
        for ok in [1usize, 1024, 2048, 16_384, 30_000] {
            let mut cfg = Config::default();
            cfg.limits.max_concurrent_connections = ok;
            cfg.limits.max_pending_dials = cfg.limits.max_pending_dials.min(ok);
            assert!(cfg.validate().is_ok(), "{ok} 应当可用");
        }
        for bad in [0usize, 30_001, 65_536] {
            let mut cfg = Config::default();
            cfg.limits.max_concurrent_connections = bad;
            let err = cfg.validate().unwrap_err();
            assert!(err.contains("max_concurrent_connections"), "{err}");
        }
    }

    #[test]
    fn buffer_memory_setting_is_validated() {
        let mut cfg = Config::default();
        cfg.limits.max_concurrent_connections = 1024;
        cfg.limits.buffer_memory_mb = 64;
        assert!(cfg.validate().is_ok());
        cfg.limits.buffer_memory_mb = 8;
        assert!(cfg.validate().unwrap_err().contains("buffer_memory_mb"));
        cfg.limits.buffer_memory_mb = 2_000_000;
        assert!(cfg.validate().unwrap_err().contains("buffer_memory_mb"));
    }

    /// 协议栈分片数：不写时按并发上限推算，写了就用写的。
    #[test]
    fn netstack_shards_follow_the_concurrency_limit() {
        let mut cfg = Config::default();
        cfg.limits.max_concurrent_connections = 30_000;
        assert_eq!(cfg.netstack_shards(), 118);
        // 多条隧道各有一个协议栈：按平分之后的连接数算，留一倍余量。
        cfg.warp.tunnels = 3;
        assert_eq!(cfg.netstack_shards(), 79);
        cfg.warp.tunnels = 2;
        assert_eq!(cfg.netstack_shards(), 118);
        cfg.warp.tunnels = 16;
        assert_eq!(cfg.netstack_shards(), 15);
        cfg.warp.tunnels = 1;
        cfg.limits.max_concurrent_connections = 16_384;
        assert_eq!(cfg.netstack_shards(), 64);
        cfg.limits.max_concurrent_connections = 100;
        cfg.limits.max_pending_dials = 100;
        assert!((1..=8).contains(&cfg.netstack_shards()));

        cfg.warp.netstack_shards = 3;
        assert_eq!(cfg.netstack_shards(), 3);
        cfg.warp.netstack_shards = 256;
        assert!(cfg.validate().is_ok());
        cfg.warp.netstack_shards = 257;
        assert!(cfg.validate().unwrap_err().contains("netstack_shards"));
    }

    /// 文档和脚本里引用的默认值，改动必须同步。
    #[test]
    fn documented_defaults() {
        let cfg = Config::default();
        assert_eq!(cfg.warp.tcp_buffer_size, DEFAULT_TCP_BUFFER_BYTES);
        assert_eq!(cfg.limits.relay_buffer_size, DEFAULT_RELAY_BUFFER_BYTES);
        assert_eq!(cfg.limits.buffer_memory_mb, 0);
        assert_eq!(DEFAULT_TCP_BUFFER_BYTES, 128 * 1024);
        assert_eq!(DEFAULT_RELAY_BUFFER_BYTES, 32 * 1024);
        assert_eq!(CONNECTION_FIXED_BYTES, 24 * 1024);
        assert_eq!(MAX_CONCURRENT_CONNECTIONS, 30_000);
        // 并发上限加默认建连余量，还要给收尾中的连接留出端口。
        let default_dial_ports = cfg.limits.max_pending_dials * (cfg.limits.max_parallel_dials - 1);
        assert!(
            MAX_CONCURRENT_CONNECTIONS
                + default_dial_ports
                + wireguard_netstack::netstack::MAX_ORPHANS_TOTAL
                <= TCP_PORT_CAPACITY
        );
    }

    /// v0.5.0 新增的配置段全部有默认值：存量配置文件里没有 `[reputation]`、
    /// 没有新的 `[warp]` / `[health]` 字段时，升级后必须照常启动并拿到默认行为。
    #[test]
    fn config_without_new_sections_gets_defaults() {
        let legacy = r#"
            [server]
            bind = "127.0.0.1:1080"
            [warp]
            data_dir = "./data"
            device_model = "warp-rust"
            mtu = 1280
            [health]
            interval = "30s"
            timeout = "8s"
        "#;
        let cfg: Config = Figment::from(Serialized::defaults(Config::default()))
            .merge(Toml::string(legacy))
            .extract()
            .expect("legacy config must still parse");
        assert!(cfg.validate().is_ok());
        assert!(cfg.reputation.enabled);
        assert_eq!(cfg.reputation.confirm_checks, 2);
        // v0.7.4 新增的几项：存量配置里没有，直接用默认值。
        assert_eq!(cfg.reputation.confirm_window, Duration::from_secs(1800));
        assert_eq!(cfg.reputation.candidate_checks, 3);
        assert_eq!(cfg.reputation.min_exit_dwell, Duration::from_secs(1800));
        assert!(cfg.reputation.detect_cn_region);
        assert_eq!(cfg.reputation.cn_region_give_up_after, 3);
        assert_eq!(
            cfg.reputation.cn_region_pause,
            Duration::from_secs(12 * 60 * 60)
        );
        assert!(cfg.warp.reserved_bytes);
        assert_eq!(cfg.warp.netstack_shards, 0);
        assert_eq!(cfg.health.confirm_delay, Duration::from_secs(3));
        assert_eq!(cfg.health.canary_hosts.len(), 3);
    }

    /// 仓库里的两份示例配置必须能被解析并通过校验（Docker 版绑定 0.0.0.0 且
    /// 无鉴权，按容器内受信宿主网络的方式校验）。
    #[test]
    fn example_configs_parse_and_validate() {
        for (path, container) in [
            ("config.toml.example", false),
            ("config.toml.docker.example", true),
        ] {
            // 照抄示例的配置必须在任何内存规模的机器上都能启动：此前示例把 buffer
            // 写成 256KiB、并发写死 1024，小内存机器会被内存护栏拒绝。
            for total in MEMORY_SIZES {
                let cfg =
                    Config::from_user_sources(Figment::new().merge(Toml::file(path)), Some(total))
                        .unwrap_or_else(|e| panic!("{path} failed to parse: {e}"));
                cfg.check_memory_guard(Some(total)).unwrap_or_else(|e| {
                    panic!("{path} 在 {} MiB 的机器上被内存护栏拒绝：{e}", total / MIB)
                });
            }
            let cfg = Config::from_user_sources(
                Figment::new().merge(Toml::file(path)),
                total_system_memory_bytes(),
            )
            .unwrap_or_else(|e| panic!("{path} failed to parse: {e}"));
            cfg.validate_with(container, container)
                .unwrap_or_else(|e| panic!("{path} failed validation: {e}"));
            // 示例里写出来的值就是默认值：用户照抄示例不应改变内存模型。
            let limits = LimitsConfig::default();
            assert_eq!(
                (
                    cfg.warp.tcp_buffer_size,
                    cfg.limits.relay_buffer_size,
                    cfg.limits.max_pending_dials,
                    cfg.limits.connect_timeout,
                ),
                (
                    DEFAULT_TCP_BUFFER_BYTES,
                    DEFAULT_RELAY_BUFFER_BYTES,
                    limits.max_pending_dials,
                    limits.connect_timeout,
                ),
                "{path}"
            );
            assert!(cfg.reputation.enabled, "{path}");
            assert_eq!(
                cfg.reputation.urls,
                ReputationConfig::default().urls,
                "{path}：示例里的探测 URL 应与默认值一致"
            );
            // 示例里写出来的值就是默认值：用户照抄示例不应改变行为。
            let defaults = ReputationConfig::default();
            assert_eq!(
                (
                    cfg.reputation.detect_cn_region,
                    cfg.reputation.cn_region_give_up_after,
                    cfg.reputation.cn_region_pause,
                ),
                (
                    defaults.detect_cn_region,
                    defaults.cn_region_give_up_after,
                    defaults.cn_region_pause,
                ),
                "{path}"
            );
            assert_eq!(
                (cfg.egress.family, cfg.egress.strict_family),
                (FamilyMode::Auto, false),
                "{path}：示例里的 [egress] 应与默认值一致"
            );
            // 多隧道相关的示例值也都是默认值：照抄示例仍然是一条隧道。
            let warp = WarpConfig::default();
            let health = HealthConfig::default();
            assert_eq!(
                (
                    cfg.warp.tunnels,
                    cfg.warp.tunnel_select,
                    cfg.warp.tunnel_register_spacing,
                    cfg.health.unhealthy_after,
                    cfg.health.reject_when,
                    cfg.limits.family_fallback_delay,
                    cfg.egress.family_per_tunnel.len(),
                ),
                (
                    1,
                    warp.tunnel_select,
                    warp.tunnel_register_spacing,
                    health.unhealthy_after,
                    health.reject_when,
                    limits.family_fallback_delay,
                    0,
                ),
                "{path}"
            );
            let dns = DnsConfig::default();
            assert_eq!(
                (
                    cfg.dns.mode,
                    cfg.dns.fallback,
                    cfg.dns.negative_ttl,
                    cfg.dns.failure_ttl,
                    cfg.dns.stale_ttl,
                    cfg.dns.timeout,
                ),
                (
                    dns.mode,
                    dns.fallback,
                    dns.negative_ttl,
                    dns.failure_ttl,
                    dns.stale_ttl,
                    dns.timeout,
                ),
                "{path}：示例里的 [dns] 应与默认值一致"
            );
            assert_eq!(cfg.dns.servers, dns.servers, "{path}");
        }
    }

    /// 多隧道的配置项：不写就是一条隧道；文档里的示例能解析；越界的值被拒绝。
    #[test]
    fn multi_tunnel_settings() {
        let cfg = load_with("", GIB);
        assert_eq!(cfg.warp.tunnels, 1);
        assert_eq!(cfg.warp.tunnel_select, TunnelSelect::LeastNewConns);
        assert_eq!(cfg.health.unhealthy_after, 2);
        assert_eq!(cfg.health.reject_when, RejectWhen::AllUnhealthy);
        assert_eq!(cfg.limits.family_fallback_delay, Duration::from_secs(2));
        assert!(cfg.egress.family_per_tunnel.is_empty());
        assert_eq!(cfg.family_for_tunnel(0), FamilyMode::Auto);

        let cfg = load_with(
            r#"
            [warp]
            tunnels = 3
            tunnel_select = "least_new_conns"

            [health]
            unhealthy_after = 2
            reject_when = "all_unhealthy"

            [egress]
            family = "dual"
            family_per_tunnel = ["auto", "auto", "v4"]
            "#,
            GIB,
        );
        cfg.validate_with(false, false).expect("文档里的示例");
        assert_eq!(cfg.warp.tunnels, 3);
        assert_eq!(cfg.family_for_tunnel(0), FamilyMode::Auto);
        assert_eq!(cfg.family_for_tunnel(2), FamilyMode::Ipv4);
        assert_eq!(
            cfg.family_for_tunnel(3),
            FamilyMode::Dual,
            "没写到的隧道用 [egress] family"
        );

        let cfg = load_with(
            "[warp]\ntunnel_select = \"round_robin\"\n[health]\nreject_when = \"never\"\n",
            GIB,
        );
        assert_eq!(cfg.warp.tunnel_select, TunnelSelect::RoundRobin);
        assert_eq!(cfg.health.reject_when, RejectWhen::Never);

        // 改回一条隧道时 family_per_tunnel 可以原样留着：多出来的几项不算错。
        let cfg = load_with(
            "[warp]\ntunnels = 1\n[egress]\nfamily_per_tunnel = [\"auto\", \"auto\", \"v4\"]\n",
            GIB,
        );
        cfg.validate_with(false, false).expect("回滚到一条隧道");

        for (toml, needle) in [
            ("[warp]\ntunnels = 0\n", "tunnels"),
            ("[warp]\ntunnels = 17\n", "tunnels"),
            ("[health]\nunhealthy_after = 0\n", "unhealthy_after"),
            (
                "[limits]\nfamily_fallback_delay = \"0s\"\n",
                "family_fallback_delay",
            ),
        ] {
            let error = load_with(toml, GIB)
                .validate_with(false, false)
                .unwrap_err();
            assert!(error.contains(needle), "{toml:?}: {error}");
        }
        for toml in [
            "[warp]\ntunnel_select = \"fastest\"\n",
            "[health]\nreject_when = \"sometimes\"\n",
            "[egress]\nfamily_per_tunnel = [\"auto\", \"ipv5\"]\n",
        ] {
            assert!(
                Config::from_user_sources(Figment::new().merge(Toml::string(toml)), Some(GIB))
                    .is_err(),
                "{toml:?} 应当被拒绝"
            );
        }
    }

    /// 第 0 条隧道的账号就是数据目录下原来那个 `account.json`：只有一条隧道时
    /// 文件位置不变，旧版本也能直接读。
    #[test]
    fn tunnel_zero_keeps_the_original_account_location() {
        let mut cfg = Config::default();
        cfg.warp.data_dir = PathBuf::from("/var/lib/warp-rust");
        assert_eq!(
            cfg.account_dir_for_tunnel(0),
            PathBuf::from("/var/lib/warp-rust")
        );
        assert_eq!(
            cfg.account_dir_for_tunnel(1),
            PathBuf::from("/var/lib/warp-rust/t1")
        );
        assert_eq!(
            cfg.account_dir_for_tunnel(2),
            PathBuf::from("/var/lib/warp-rust/t2")
        );
    }

    /// `[egress]`：不写就是自动；四个取值都认；写错了要报错而不是悄悄当成默认值。
    #[test]
    fn egress_family_setting() {
        let cfg = load_with("", GIB);
        assert_eq!(cfg.egress.family, FamilyMode::Auto);
        assert!(!cfg.egress.strict_family);

        for (value, expected) in [
            ("auto", FamilyMode::Auto),
            ("dual", FamilyMode::Dual),
            ("ipv6", FamilyMode::Ipv6),
            ("ipv4", FamilyMode::Ipv4),
            // v0.7.0 起也接受短写法。
            ("v6", FamilyMode::Ipv6),
            ("v4", FamilyMode::Ipv4),
        ] {
            let cfg = load_with(&format!("[egress]\nfamily = \"{value}\"\n"), GIB);
            assert_eq!(cfg.egress.family, expected, "{value}");
            assert!(!cfg.egress.strict_family);
            cfg.validate_with(false, false)
                .unwrap_or_else(|e| panic!("family = {value} 应当通过校验：{e}"));
        }

        let cfg = load_with("[egress]\nfamily = \"ipv6\"\nstrict_family = true\n", GIB);
        assert_eq!(cfg.egress.family, FamilyMode::Ipv6);
        assert!(cfg.egress.strict_family);

        for bad in ["IPv6", "ipv6_only", "6", ""] {
            let toml = format!("[egress]\nfamily = \"{bad}\"\n");
            assert!(
                Config::from_user_sources(Figment::new().merge(Toml::string(&toml)), Some(GIB))
                    .is_err(),
                "family = {bad:?} 应当被拒绝"
            );
        }
    }

    /// 仓库里的示例配置和会生成配置文件的脚本都不写死并发上限：写死的值不会随
    /// 机器内存和 buffer 配置变化，小内存机器上会被内存护栏拒绝启动。
    #[test]
    fn shipped_configs_leave_the_concurrency_limit_automatic() {
        for path in [
            "config.toml.example",
            "config.toml.docker.example",
            "install.sh",
            "scripts/run-binary.sh",
            "scripts/run-docker.sh",
            "scripts/quickstart.sh",
        ] {
            let text = std::fs::read_to_string(path)
                .unwrap_or_else(|e| panic!("failed to read {path}: {e}"));
            for (index, line) in text.lines().enumerate() {
                assert!(
                    !line.trim_start().starts_with("max_concurrent_connections"),
                    "{path}:{} 写死了并发上限：{line}",
                    index + 1
                );
            }
        }
    }

    #[test]
    fn reputation_settings_are_validated() {
        let ok = Config::default();
        assert!(ok.validate().is_ok());

        let mut bad = Config::default();
        bad.reputation.urls = vec!["http://www.google.com/".into()];
        assert!(bad.validate().unwrap_err().contains("[reputation]"));

        let mut bad = Config::default();
        bad.reputation.urls.clear();
        assert!(bad.validate().unwrap_err().contains("urls"));

        let mut bad = Config::default();
        bad.reputation.check_interval = Duration::from_secs(5);
        assert!(bad.validate().unwrap_err().contains("check_interval"));

        let mut bad = Config::default();
        bad.reputation.confirm_checks = 0;
        assert!(bad.validate().unwrap_err().contains("confirm_checks"));

        let mut bad = Config::default();
        bad.reputation.user_agent = "x\r\nX-Injected: 1".into();
        assert!(bad.validate().unwrap_err().contains("user_agent"));

        let mut bad = Config::default();
        bad.reputation.cn_region_give_up_after = 0;
        assert!(bad
            .validate()
            .unwrap_err()
            .contains("cn_region_give_up_after"));

        let mut bad = Config::default();
        bad.reputation.cn_region_pause = Duration::from_secs(60);
        assert!(bad.validate().unwrap_err().contains("cn_region_pause"));

        // 关掉地区检测之后，它的两个参数不再校验。
        let mut off = Config::default();
        off.reputation.detect_cn_region = false;
        off.reputation.cn_region_give_up_after = 0;
        off.reputation.cn_region_pause = Duration::ZERO;
        assert!(off.validate().is_ok());

        // 关掉之后不再校验它的参数。
        let mut off = Config::default();
        off.reputation.enabled = false;
        off.reputation.urls.clear();
        assert!(off.validate().is_ok());
    }

    #[test]
    fn transport_and_canary_settings_are_validated() {
        let mut bad = Config::default();
        bad.warp.netstack_shards = 257;
        assert!(bad.validate().unwrap_err().contains("netstack_shards"));

        let mut bad = Config::default();
        bad.health.canary_hosts = vec!["www.cloudflare.com".into()];
        assert!(bad.validate().unwrap_err().contains("canary_hosts"));

        let mut none = Config::default();
        none.health.canary_hosts.clear();
        assert!(none.validate().is_ok(), "留空金丝雀是允许的");
    }
}

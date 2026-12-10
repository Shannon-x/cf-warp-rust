//! WireGuard tunnel implementation using gotatun.
//!
//! This module wraps gotatun's `Tunn` struct and manages the UDP transport
//! for sending/receiving encrypted WireGuard packets.
//!
//! # 传输与隧道分离（warp-rust fork v0.5.0）
//!
//! 一条 WireGuard 隧道在这里被拆成两层：
//!
//! - [`Transport`]：UDP socket + Noise 会话状态 + 对端地址。它是**可替换**的。
//! - [`WireGuardTunnel`]：隧道内地址、与 netstack 之间的收发队列。它是**稳定**的。
//!
//! 这样「重连」就不必再推倒整条隧道：同一个身份（同一把私钥、同一个隧道内
//! 地址）只需要换一条新的 `Transport` 并重新握手，netstack 以及它上面所有已经
//! 建立的 TCP/UDP 连接原封不动，只是经历几百毫秒到几秒的丢包，由 TCP 重传
//! 自行补齐。见 [`WireGuardTunnel::prepare_transport`] 与
//! [`WireGuardTunnel::activate_transport`]。
//!
//! 旧实现每次重连都新建一整套 `ManagedTunnel`（新 socket + 新 netstack），旧隧道
//! 上的连接只能等 drain 窗口到期后被整体掐断。更糟的是新旧两条隧道用的是
//! **同一把密钥**：对端（Cloudflare）按「最近一个通过认证的报文的源地址」回包，
//! 于是回程流量会在两个 socket 之间来回跳，两边的 netstack 都会收到属于对方
//! 的报文并各自回 RST——drain 窗口里的连接基本活不下来。
//!
//! # 握手确认延后到启用时才发（deferred confirmation）
//!
//! 发起方收到握手响应后要发出第一个数据报文（没有数据时是一个 keepalive），
//! 响应方收到它才把新会话切换为「当前会话」——而且只会切到**更新**的会话，
//! 不会切回旧的。这对「用同一把密钥并行试探多个端点」是个陷阱：两个候选都
//! 握手成功并各自发出确认后，对端的当前会话是**后确认的那个**；如果它恰好是
//! 竞速中被丢弃的输家，胜出的那条传输发出的数据对端照收，回程却一律用输家的
//! 会话加密，我们解不开——隧道刚建好就单向黑洞，直到约 15 秒后 Noise 状态机
//! 因为收不到回包而重新握手。健康探针 8 秒就超时，于是又触发一轮重连，重连
//! 同样并行试探……这是「反复重连、总是超时」的一个真实来源。
//!
//! 所以候选传输握手完成后**不发确认**，只把它存起来（[`StandbyTransport`]）；
//! 只有被选中、切换为生效传输的那一条才把确认发出去。输家的会话对端永远
//! 不会启用。
//!
//! # WARP reserved 字节
//!
//! Cloudflare WARP 的 `client_id`（3 字节）应当写进每个 WireGuard 报文头的
//! reserved 字段（第 1..=3 字节）。标准 WireGuard 要求这 3 字节为 0，所以：
//! 发送时在加密/MAC 完成之后再盖上去，接收时先清零再交给 Noise 状态机。
//! 这与 wireguard-go-reserved、xray、sing-box 的做法一致；部分地区/线路不带
//! reserved 握手成功率很低甚至完全不通。

use bytes::BytesMut;
use gotatun::noise::index_table::IndexTable;
use gotatun::noise::rate_limiter::RateLimiter;
use gotatun::noise::{PresharedKey, Tunn, TunnResult};
use gotatun::packet::Packet;
use gotatun::x25519::{PublicKey, StaticSecret};
use parking_lot::{Mutex, RwLock};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use zerocopy::IntoBytes;

use crate::error::{Error, Result};
use crate::netstack::{BufferBudget, DEFAULT_MTU, DEFAULT_TCP_BUFFER_SIZE};

const UDP_SOCKET_BUFFER_SIZE: usize = 4 * 1024 * 1024;
/// 候选传输握手期间，多久强制重发一次握手请求。
///
/// Noise 状态机自带的重传间隔是 5s（`REKEY_TIMEOUT`），而备用端点的握手时限
/// 也只有 5s——单个握手包丢失就会把整个端点判死。主动补发把它变成几次机会。
const HANDSHAKE_RESEND_INTERVAL: Duration = Duration::from_millis(1500);
/// 一次 `recv_many` 最多取多少个待发送的 IP 包。
const SEND_BATCH: usize = 64;
/// 「从未收到过」的哨兵值。
const NEVER: u64 = u64::MAX;

/// Configuration for the WireGuard tunnel.
#[derive(Clone)]
pub struct WireGuardConfig {
    /// Our private key (32 bytes).
    pub private_key: [u8; 32],
    /// Peer's public key (32 bytes).
    pub peer_public_key: [u8; 32],
    /// Peer's endpoint (IP:port).
    pub peer_endpoint: SocketAddr,
    /// Additional peer endpoints discovered from DNS/API. The active
    /// `peer_endpoint` remains first priority; callers may try these on failure.
    pub peer_endpoint_candidates: Vec<SocketAddr>,
    /// Our IPv4 address inside the tunnel.
    pub tunnel_ip: Ipv4Addr,
    /// Our IPv6 address inside the tunnel (v0.2.0：可选；Cloudflare WARP 双栈下会给）
    pub tunnel_ipv6: Option<Ipv6Addr>,
    /// Optional preshared key for additional security.
    pub preshared_key: Option<[u8; 32]>,
    /// Keepalive interval in seconds (0 = disabled).
    pub keepalive_seconds: Option<u16>,
    /// MTU for the tunnel interface.
    pub mtu: Option<u16>,
    /// Size of each smoltcp TCP socket RX/TX buffer.
    pub tcp_buffer_size: Option<usize>,
    /// WARP `client_id`：写入每个 WireGuard 报文头 reserved 字段的 3 个字节。
    /// `None` 表示保持标准 WireGuard 的全 0。
    pub reserved: Option<[u8; 3]>,
    /// 用户态 netstack 的分片（shard）数量。`None` 或 `Some(0)` 表示按 CPU 核数
    /// 自动选择。见 `netstack` 模块顶部的说明。
    pub netstack_shards: Option<usize>,
    /// 全部 TCP socket 收发缓冲共用的内存预算。`None` 表示不设上限：每条连接的
    /// 缓冲都可以涨到 `tcp_buffer_size`。同一个预算可以交给多条隧道共用（换代时
    /// 新旧两条隧道同时存在）。见 `netstack` 模块顶部「弹性缓冲」一节。
    pub tcp_buffer_budget: Option<BufferBudget>,
}

/// 构造一条 [`Transport`] 所需的密钥材料。与隧道同寿命，原地重连时复用。
#[derive(Clone)]
struct TransportKeys {
    private_key: [u8; 32],
    peer_public_key: [u8; 32],
    preshared_key: Option<[u8; 32]>,
    keepalive_seconds: Option<u16>,
    reserved: Option<[u8; 3]>,
    /// 隧道内 MTU：加密前把 IP 包补零到 16 字节整数倍时的上限。
    mtu: u16,
}

impl TransportKeys {
    fn from_config(config: &WireGuardConfig) -> Self {
        Self {
            private_key: config.private_key,
            peer_public_key: config.peer_public_key,
            preshared_key: config.preshared_key,
            keepalive_seconds: config.keepalive_seconds,
            reserved: config.reserved,
            mtu: config.mtu.unwrap_or(DEFAULT_MTU as u16),
        }
    }
}

/// 把 WARP `client_id` 盖到一个已经编码完成的 WireGuard 报文上。
///
/// 必须在加密与 MAC 计算**之后**做：标准实现按 reserved = 0 计算 MAC1，对端
/// 也是清零之后再校验。
#[inline]
fn stamp_reserved(wire: &mut [u8], reserved: Option<[u8; 3]>) {
    if let Some(reserved) = reserved {
        if wire.len() >= 4 {
            wire[1..4].copy_from_slice(&reserved);
        }
    }
}

/// 把收到的 WireGuard 报文的 reserved 字段清零，使其回到标准格式。
#[inline]
fn clear_reserved(wire: &mut [u8]) {
    if wire.len() >= 4 {
        wire[1] = 0;
        wire[2] = 0;
        wire[3] = 0;
    }
}

/// 每秒至多放行一次的日志闸门。UDP 发送失败、解密失败这类错误在故障期是
/// 「每个包一条」，不限速就是日志洪水。
struct LogGate {
    last_ms: AtomicU64,
    origin: Instant,
}

impl LogGate {
    fn new() -> Self {
        Self {
            last_ms: AtomicU64::new(NEVER),
            origin: Instant::now(),
        }
    }

    fn allow(&self) -> bool {
        let now = self.origin.elapsed().as_millis() as u64;
        let last = self.last_ms.load(Ordering::Relaxed);
        if last != NEVER && now.saturating_sub(last) < 1000 {
            return false;
        }
        self.last_ms
            .compare_exchange(last, now, Ordering::Relaxed, Ordering::Relaxed)
            .is_ok()
    }
}

/// 把解密出的隧道内报文裁到 IP 头声明的长度。
///
/// WireGuard 规范要求发送方在加密前把 IP 包补零到 16 字节的整数倍，补的零属于
/// 密文的一部分，解密后仍然跟在 IP 包后面，由接收方按 IP 头里的长度裁掉。
/// 不是合法的 IPv4 / IPv6 报文、或者实际长度比头里声明的还短时返回 `false`，
/// 调用方应当丢弃。
fn trim_ip_padding(packet: &mut BytesMut) -> bool {
    let declared = match packet.first().map(|byte| byte >> 4) {
        Some(4) if packet.len() >= 20 => {
            let header_len = usize::from(packet[0] & 0x0f) * 4;
            let total_len = usize::from(u16::from_be_bytes([packet[2], packet[3]]));
            if header_len < 20 || total_len < header_len {
                return false;
            }
            total_len
        }
        Some(6) if packet.len() >= 40 => {
            40 + usize::from(u16::from_be_bytes([packet[4], packet[5]]))
        }
        _ => return false,
    };
    if declared > packet.len() {
        return false;
    }
    packet.truncate(declared);
    true
}

/// 一条 WireGuard 传输：UDP socket + Noise 会话 + 对端地址。
struct Transport {
    tunn: Mutex<Tunn>,
    socket: UdpSocket,
    peer: SocketAddr,
    reserved: Option<[u8; 3]>,
    mtu: u16,
    created: Instant,
    /// 最近一次收到**通过认证**的报文（数据或 keepalive）距 `created` 的毫秒数。
    last_rx_ms: AtomicU64,
    /// 握手完成后尚未发出的确认报文。见模块文档「握手确认延后」。
    pending_confirm: Mutex<Vec<BytesMut>>,
}

impl Transport {
    async fn bind(keys: &TransportKeys, peer: SocketAddr) -> Result<Self> {
        let private_key = StaticSecret::from(keys.private_key);
        let peer_public_key = PublicKey::from(keys.peer_public_key);
        let tunn = Tunn::new(
            private_key,
            peer_public_key,
            keys.preshared_key.map(PresharedKey::new),
            keys.keepalive_seconds,
            // 每条传输只有一个对端，各用各的会话索引表即可。
            IndexTable::from_os_rng(),
            Arc::new(RateLimiter::new(&peer_public_key, 0)),
        );

        // Bind a socket matching the peer address family. An IPv4-bound UDP socket
        // cannot send to an IPv6 WARP endpoint on all supported platforms.
        let bind_addr = if peer.is_ipv4() {
            "0.0.0.0:0"
        } else {
            "[::]:0"
        };
        let socket = UdpSocket::bind(bind_addr).await?;

        // Increase socket buffers to avoid packet loss under bursts.
        let sock_ref = socket2::SockRef::from(&socket);
        if let Err(e) = sock_ref.set_recv_buffer_size(UDP_SOCKET_BUFFER_SIZE) {
            log::warn!("Failed to set UDP recv buffer size: {}", e);
        }
        if let Err(e) = sock_ref.set_send_buffer_size(UDP_SOCKET_BUFFER_SIZE) {
            log::warn!("Failed to set UDP send buffer size: {}", e);
        }
        log::debug!(
            "WireGuard UDP socket bound to {:?} (rcvbuf={:?} sndbuf={:?}) for peer {}",
            socket.local_addr().ok(),
            sock_ref.recv_buffer_size().ok(),
            sock_ref.send_buffer_size().ok(),
            peer
        );

        Ok(Self {
            tunn: Mutex::new(tunn),
            socket,
            peer,
            reserved: keys.reserved,
            mtu: keys.mtu,
            created: Instant::now(),
            last_rx_ms: AtomicU64::new(NEVER),
            pending_confirm: Mutex::new(Vec::new()),
        })
    }

    /// 盖上 reserved 后发往对端。
    async fn send_wire(&self, wire: &mut [u8]) -> std::io::Result<()> {
        stamp_reserved(wire, self.reserved);
        self.socket.send_to(wire, self.peer).await.map(|_| ())
    }

    fn time_since_last_handshake(&self) -> Option<Duration> {
        self.tunn.lock().stats().0
    }

    fn time_since_last_rx(&self) -> Option<Duration> {
        let last = self.last_rx_ms.load(Ordering::Relaxed);
        if last == NEVER {
            return None;
        }
        Some(
            self.created
                .elapsed()
                .saturating_sub(Duration::from_millis(last)),
        )
    }

    fn mark_rx(&self) {
        self.last_rx_ms
            .store(self.created.elapsed().as_millis() as u64, Ordering::Relaxed);
    }

    /// 生成握手请求并发出。`force` 为 true 时即使已有握手在进行也重新发起。
    async fn send_handshake_init(&self, force: bool) -> Result<()> {
        let handshake_init = {
            let mut tunn = self.tunn.lock();
            tunn.format_handshake_initiation(force)
        };
        if let Some(packet) = handshake_init {
            let mut wire = BytesMut::from(packet.as_bytes());
            self.send_wire(&mut wire).await?;
            log::debug!(
                "Sent handshake initiation ({} bytes) to {}",
                wire.len(),
                self.peer
            );
        }
        Ok(())
    }

    /// 加密一个 IP 包并发出。会话未建立时由 Noise 状态机排队并触发握手。
    async fn send_ip_packet(&self, packet: BytesMut) -> std::io::Result<()> {
        let encrypted = {
            let mut tunn = self.tunn.lock();
            tunn.handle_outgoing_packet(Packet::from_bytes(packet), || self.mtu)
        };
        if let Some(wg_packet) = encrypted {
            let mut pkt: Packet = wg_packet.into();
            self.send_wire(pkt.buf_mut()).await?;
        }
        Ok(())
    }

    /// 处理一个收到的 UDP 报文（解密）。
    ///
    /// 返回 `(inbound, outbound)`：
    /// - `inbound`：解密出的 IP 包（需 push 进 incoming 通道），`None` 表示无；
    /// - `outbound`：需要回发给 peer 的 WG 包（握手响应 / keepalive / 排队包）。
    ///
    /// 回发包以 owned `BytesMut` 返回、由调用方在锁外顺序 `send_to().await`，
    /// 不在这里 spawn 一次性发送 task。
    fn process_incoming(&self, data: &mut [u8]) -> (Option<BytesMut>, Vec<BytesMut>) {
        clear_reserved(data);
        let packet = Packet::from_bytes(BytesMut::from(&*data));
        let wg_packet = match packet.try_into_wg() {
            Ok(wg) => wg,
            Err(_) => {
                log::debug!("Received non-WireGuard packet from {}", self.peer);
                return (None, Vec::new());
            }
        };

        let mut tunn = self.tunn.lock();
        match tunn.handle_incoming_packet(wg_packet) {
            TunnResult::Done => (None, Vec::new()),
            TunnResult::Err(e) => {
                // 重连后迟到的旧会话报文、乱序重放都会走到这里，属于预期噪声。
                metrics::counter!("warp_rust_wg_rx_rejected_total").increment(1);
                log::debug!("WG rejected inbound packet: {:?}", e);
                (None, Vec::new())
            }
            TunnResult::WriteToNetwork(response) => {
                // 握手响应 / keepalive；握手完成后顺带把排队的数据包一起发出。
                self.mark_rx();
                let pkt: Packet = response.into();
                let mut outbound = vec![BytesMut::from(pkt.as_bytes())];
                for queued in tunn.get_queued_packets(|| self.mtu) {
                    let pkt: Packet = queued.into();
                    outbound.push(BytesMut::from(pkt.as_bytes()));
                }
                (None, outbound)
            }
            TunnResult::WriteToTunnel(decrypted) => {
                self.mark_rx();
                if decrypted.is_empty() {
                    log::trace!("WG: Received keepalive");
                    return (None, Vec::new());
                }
                let mut ip_packet = BytesMut::from(decrypted.as_bytes());
                if !trim_ip_padding(&mut ip_packet) {
                    metrics::counter!("warp_rust_wg_rx_rejected_total").increment(1);
                    log::debug!(
                        "WG: dropped malformed inner packet ({} bytes)",
                        ip_packet.len()
                    );
                    return (None, Vec::new());
                }
                (Some(ip_packet), Vec::new())
            }
        }
    }

    /// 推进 Noise 定时器（keepalive、握手重传、rekey），返回需要发出的报文。
    fn poll_timers(&self) -> Option<BytesMut> {
        let mut tunn = self.tunn.lock();
        match tunn.update_timers() {
            Ok(Some(packet)) => {
                let pkt: Packet = packet.into();
                Some(BytesMut::from(pkt.as_bytes()))
            }
            Ok(None) => None,
            Err(e) => {
                log::trace!("Timer error (may be normal): {:?}", e);
                None
            }
        }
    }

    /// 自包含的握手：发起握手并在本 socket 上等到会话建立或超时。
    ///
    /// 只用于**尚未启用**的传输——启用之后收包由 `run_receive_loop` 负责，
    /// 两处不能同时读同一个 socket。
    ///
    /// 握手完成后的确认报文**不会**在这里发出，而是留在 `pending_confirm` 里，
    /// 由 [`Self::confirm`] 在这条传输被启用时发出。
    async fn handshake(&self, timeout: Duration) -> Result<()> {
        let deadline = tokio::time::Instant::now() + timeout;
        self.send_handshake_init(true).await?;

        let mut buf = vec![0u8; 2048];
        let mut resend = tokio::time::interval_at(
            tokio::time::Instant::now() + HANDSHAKE_RESEND_INTERVAL,
            HANDSHAKE_RESEND_INTERVAL,
        );
        resend.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

        loop {
            if self.time_since_last_handshake().is_some() {
                return Ok(());
            }
            tokio::select! {
                _ = tokio::time::sleep_until(deadline) => {
                    return Err(Error::HandshakeTimeout(timeout));
                }
                _ = resend.tick() => {
                    self.send_handshake_init(true).await?;
                }
                received = self.socket.recv_from(&mut buf) => {
                    let (len, from) = match received {
                        Ok(v) => v,
                        Err(e) => {
                            // 和收包循环同理：一次 ICMP 不可达回灌（Windows 上表现为
                            // WSAECONNRESET）不该直接判这次握手失败，继续等到
                            // 超时为止；重发定时器会再发一次握手请求。
                            log::debug!("UDP receive error during handshake: {}", e);
                            tokio::time::sleep(Duration::from_millis(20)).await;
                            continue;
                        }
                    };
                    if from != self.peer {
                        continue;
                    }
                    // 握手完成前不会有合法的数据包；inbound 直接丢弃。outbound 是
                    // 握手响应触发的确认 keepalive，先存着不发。
                    let (_inbound, outbound) = self.process_incoming(&mut buf[..len]);
                    self.pending_confirm.lock().extend(outbound);
                }
            }
        }
    }

    /// 发出握手确认，让对端把这条传输的会话切换为当前会话。
    ///
    /// 确认丢了也没关系：之后发出的任何数据报文或 keepalive 都有同样的效果。
    async fn confirm(&self) -> std::io::Result<()> {
        let pending = std::mem::take(&mut *self.pending_confirm.lock());
        for mut pkt in pending {
            self.send_wire(&mut pkt).await?;
        }
        Ok(())
    }
}

/// 已完成握手、尚未启用（也尚未向对端确认）的候选传输。
///
/// 可以对多个端点并行准备，只启用最先成功的那个，其余直接丢弃——被丢弃的
/// 候选从未发出确认，对端不会启用它们的会话。
pub struct StandbyTransport {
    inner: Arc<Transport>,
    keys: TransportKeys,
}

impl StandbyTransport {
    /// 按 `config` 的身份对 `endpoint` 完成握手，但不启用、不确认。
    ///
    /// 用于首次建联：对多个端点并行调用，再把胜出的那个交给
    /// [`WireGuardTunnel::from_standby`]。
    pub async fn prepare(
        config: &WireGuardConfig,
        endpoint: SocketAddr,
        timeout: Duration,
    ) -> Result<Self> {
        let keys = TransportKeys::from_config(config);
        let transport = Transport::bind(&keys, endpoint).await?;
        transport.handshake(timeout).await?;
        Ok(Self {
            inner: Arc::new(transport),
            keys,
        })
    }

    /// 这条候选传输握手成功的对端地址。
    pub fn peer_endpoint(&self) -> SocketAddr {
        self.inner.peer
    }
}

/// A WireGuard tunnel that encrypts/decrypts IP packets.
pub struct WireGuardTunnel {
    /// 当前生效的传输。原地重连时整体替换，netstack 不受影响。
    transport: RwLock<Arc<Transport>>,
    /// 传输被替换时唤醒 `run_receive_loop` 换 socket。
    transport_changed: tokio::sync::Notify,
    keys: TransportKeys,
    /// Our tunnel IPv4 address.
    tunnel_ip: Ipv4Addr,
    /// Our tunnel IPv6 address (v0.2.0：双栈）
    tunnel_ipv6: Option<Ipv6Addr>,
    /// MTU for the tunnel interface.
    mtu: u16,
    /// Size of each smoltcp TCP socket RX/TX buffer.
    tcp_buffer_size: usize,
    /// 请求的 netstack shard 数（0 = 自动）。
    netstack_shards: usize,
    /// TCP socket 缓冲的内存预算。
    tcp_buffer_budget: Option<BufferBudget>,
    /// Channel to send received IP packets.
    incoming_tx: mpsc::Sender<BytesMut>,
    /// Channel to receive IP packets to send.
    outgoing_rx: tokio::sync::Mutex<mpsc::Receiver<BytesMut>>,
    /// Channel to receive incoming IP packets.
    incoming_rx: Mutex<Option<mpsc::Receiver<BytesMut>>>,
    /// Channel to send IP packets for encryption.
    outgoing_tx: mpsc::Sender<BytesMut>,
    send_error_log: LogGate,
}

impl WireGuardTunnel {
    /// Create a new WireGuard tunnel with the given configuration.
    ///
    /// 只绑定 socket、不握手。握手由 [`Self::initiate_handshake`] +
    /// [`Self::wait_for_handshake`]（需要 `run_receive_loop` 在跑）或
    /// [`Self::connect`]（自包含）完成。
    pub async fn new(config: WireGuardConfig) -> Result<Arc<Self>> {
        let keys = TransportKeys::from_config(&config);
        let transport = Transport::bind(&keys, config.peer_endpoint).await?;
        Ok(Self::with_transport(&config, keys, Arc::new(transport)))
    }

    /// 绑定 socket 并完成握手后才返回。握手失败时不留下任何后台任务。
    pub async fn connect(
        config: WireGuardConfig,
        handshake_timeout: Duration,
    ) -> Result<Arc<Self>> {
        let standby =
            StandbyTransport::prepare(&config, config.peer_endpoint, handshake_timeout).await?;
        let tunnel = Self::from_standby(&config, standby);
        tunnel.confirm_transport().await;
        Ok(tunnel)
    }

    /// 在一条已经握手完成的候选传输上建立隧道。
    ///
    /// 这里**不发握手确认**：调用方应当先把 `run_receive_loop` 等后台任务跑
    /// 起来，再调用 [`Self::confirm_transport`]，这样对端切到新会话后发来的
    /// 第一个报文就有人接收。
    pub fn from_standby(config: &WireGuardConfig, standby: StandbyTransport) -> Arc<Self> {
        log::info!("WireGuard handshake completed with {}", standby.inner.peer);
        Self::with_transport(config, standby.keys, standby.inner)
    }

    /// 发出当前传输的握手确认（幂等；没有待发确认时什么也不做）。
    pub async fn confirm_transport(&self) {
        if let Err(e) = self.transport().confirm().await {
            self.note_send_error("handshake confirmation", &e);
        }
    }

    fn with_transport(
        config: &WireGuardConfig,
        keys: TransportKeys,
        transport: Arc<Transport>,
    ) -> Arc<Self> {
        // incoming: packets received from the tunnel (decrypted)
        // outgoing: packets to send through the tunnel (to be encrypted)
        // v0.3.0：扩大队列并在 netstack 满队列时回压，避免 TCP 包被直接丢弃重传。
        let (incoming_tx, incoming_rx) = mpsc::channel(8192);
        let (outgoing_tx, outgoing_rx) = mpsc::channel(8192);

        Arc::new(Self {
            transport: RwLock::new(transport),
            transport_changed: tokio::sync::Notify::new(),
            keys,
            tunnel_ip: config.tunnel_ip,
            tunnel_ipv6: config.tunnel_ipv6,
            mtu: config.mtu.unwrap_or(DEFAULT_MTU as u16),
            tcp_buffer_size: config.tcp_buffer_size.unwrap_or(DEFAULT_TCP_BUFFER_SIZE),
            netstack_shards: config.netstack_shards.unwrap_or(0),
            tcp_buffer_budget: config.tcp_buffer_budget.clone(),
            incoming_tx,
            incoming_rx: Mutex::new(Some(incoming_rx)),
            outgoing_tx,
            outgoing_rx: tokio::sync::Mutex::new(outgoing_rx),
            send_error_log: LogGate::new(),
        })
    }

    fn transport(&self) -> Arc<Transport> {
        self.transport.read().clone()
    }

    /// Get our tunnel IPv4 address.
    pub fn tunnel_ip(&self) -> Ipv4Addr {
        self.tunnel_ip
    }

    /// Get our tunnel IPv6 address（v0.2.0：双栈支持）.
    pub fn tunnel_ipv6(&self) -> Option<Ipv6Addr> {
        self.tunnel_ipv6
    }

    /// Get the MTU for the tunnel.
    pub fn mtu(&self) -> u16 {
        self.mtu
    }

    /// Get the TCP socket buffer size for the userspace netstack.
    pub fn tcp_buffer_size(&self) -> usize {
        self.tcp_buffer_size
    }

    /// 请求的 netstack shard 数（0 = 自动）。
    pub fn netstack_shards(&self) -> usize {
        self.netstack_shards
    }

    /// TCP socket 缓冲的内存预算。
    pub fn tcp_buffer_budget(&self) -> Option<BufferBudget> {
        self.tcp_buffer_budget.clone()
    }

    /// 当前生效传输的对端地址。
    pub fn peer_endpoint(&self) -> SocketAddr {
        self.transport().peer
    }

    /// 本隧道是否在报文头里携带 WARP reserved 字节。
    pub fn reserved(&self) -> Option<[u8; 3]> {
        self.keys.reserved
    }

    /// Get the sender for outgoing packets.
    pub fn outgoing_sender(&self) -> mpsc::Sender<BytesMut> {
        self.outgoing_tx.clone()
    }

    #[cfg(test)]
    pub(crate) async fn try_take_outgoing_packet(&self) -> Option<BytesMut> {
        self.outgoing_rx.lock().await.try_recv().ok()
    }

    /// Get the receiver for incoming packets (takes ownership of the receiver).
    pub fn take_incoming_receiver(&self) -> Option<mpsc::Receiver<BytesMut>> {
        self.incoming_rx.lock().take()
    }

    /// Returns the time elapsed since the last successful WireGuard handshake.
    ///
    /// Returns `Some(duration)` if a handshake has completed, or `None` if no
    /// handshake has occurred yet. This is useful for health-checking the tunnel:
    /// WireGuard re-handshakes every ~120s on an active session, so a value
    /// exceeding ~180s typically indicates the tunnel is stale.
    pub fn time_since_last_handshake(&self) -> Option<Duration> {
        self.transport().time_since_last_handshake()
    }

    /// 距最近一次收到通过认证的报文（数据或 keepalive）过了多久。
    ///
    /// 这是比握手时间更直接的存活信号：只要对端还在给我们回包，这个值就很小。
    /// 从未收到过时返回 `None`。
    pub fn time_since_last_rx(&self) -> Option<Duration> {
        self.transport().time_since_last_rx()
    }

    /// 用**同一身份**对 `endpoint` 建立一条新的传输并完成握手，但不切换流量、
    /// 也不向对端确认。
    ///
    /// 握手期间当前生效的传输继续工作：对端在收到确认之前仍然用旧会话给我们
    /// 发包。因此可以对多个端点并发探测，只启用最先成功的那个。（对端可能在
    /// 收到握手请求时就把回程地址切到候选 socket，造成瞬时丢包；生效传输发出
    /// 下一个报文时会切回来，丢的包由 TCP 重传补齐。）
    pub async fn prepare_transport(
        &self,
        endpoint: SocketAddr,
        timeout: Duration,
    ) -> Result<StandbyTransport> {
        let transport = Transport::bind(&self.keys, endpoint).await?;
        transport.handshake(timeout).await?;
        Ok(StandbyTransport {
            inner: Arc::new(transport),
            keys: self.keys.clone(),
        })
    }

    /// 把候选传输切换为生效传输，并向对端确认。旧传输随最后一个引用释放而
    /// 关闭 socket。
    ///
    /// netstack 与其上的全部连接保持不变；切换瞬间在途的报文可能丢失，由 TCP
    /// 重传恢复。
    pub async fn activate_transport(&self, standby: StandbyTransport) {
        let peer = standby.inner.peer;
        // 先换再确认：确认一发出对端就会往新 socket 回包，那时收包循环必须
        // 已经在读它了。
        *self.transport.write() = standby.inner;
        self.transport_changed.notify_waiters();
        self.confirm_transport().await;
        metrics::counter!("warp_rust_wg_transport_swapped_total").increment(1);
        log::info!("WireGuard transport switched in place to {}", peer);
    }

    /// Initiate the WireGuard handshake.
    pub async fn initiate_handshake(&self) -> Result<()> {
        log::info!("Initiating WireGuard handshake...");
        self.transport().send_handshake_init(false).await
    }

    /// Send an IP packet through the tunnel (encrypts and sends via UDP).
    pub async fn send_ip_packet(&self, packet: BytesMut) -> Result<()> {
        self.transport().send_ip_packet(packet).await?;
        Ok(())
    }

    fn note_send_error(&self, what: &str, e: &std::io::Error) {
        metrics::counter!("warp_rust_wg_udp_send_errors_total").increment(1);
        if self.send_error_log.allow() {
            log::warn!("WireGuard UDP send failed ({what}): {e} (rate limited)");
        }
    }

    /// Run the tunnel's receive loop (listens for UDP packets and decrypts them).
    pub async fn run_receive_loop(self: &Arc<Self>) -> Result<()> {
        let mut buf = vec![0u8; 65535];

        loop {
            // 先登记通知再取 transport：切换如果恰好发生在两者之间，通知不会丢。
            let changed = self.transport_changed.notified();
            tokio::pin!(changed);
            changed.as_mut().enable();
            let transport = self.transport();

            loop {
                tokio::select! {
                    biased;
                    _ = &mut changed => break,
                    received = transport.socket.recv_from(&mut buf) => {
                        let (len, from) = match received {
                            Ok(v) => v,
                            Err(e) => {
                                // 瞬态错误（ICMP 不可达回灌、ENOBUFS 等）不能让收包
                                // 循环永久退出——那等于隧道静默死亡。
                                metrics::counter!("warp_rust_wg_udp_recv_errors_total").increment(1);
                                log::debug!("UDP receive error: {}", e);
                                tokio::time::sleep(Duration::from_millis(20)).await;
                                continue;
                            }
                        };
                        if from != transport.peer {
                            log::debug!("Received packet from unknown peer: {}", from);
                            continue;
                        }

                        let (inbound, outbound) = transport.process_incoming(&mut buf[..len]);
                        // 锁外顺序回发握手响应 / keepalive / 排队包。
                        for mut pkt in outbound {
                            if let Err(e) = transport.send_wire(&mut pkt).await {
                                self.note_send_error("response", &e);
                            }
                        }
                        if let Some(ip_packet) = inbound {
                            if self.incoming_tx.send(ip_packet).await.is_err() {
                                log::debug!("Incoming channel closed; receive loop exiting");
                                return Ok(());
                            }
                        }
                    }
                }
            }
        }
    }

    /// Run the tunnel's send loop (encrypts and sends IP packets).
    pub async fn run_send_loop(self: &Arc<Self>) -> Result<()> {
        let mut outgoing_rx = self.outgoing_rx.lock().await;
        let mut batch = Vec::with_capacity(SEND_BATCH);

        loop {
            if outgoing_rx.recv_many(&mut batch, SEND_BATCH).await == 0 {
                return Ok(());
            }
            // 一批内固定用同一条传输：切换只需要在批与批之间生效。
            let transport = self.transport();
            for packet in batch.drain(..) {
                if let Err(e) = transport.send_ip_packet(packet).await {
                    self.note_send_error("data", &e);
                }
            }
        }
    }

    /// Run the tunnel's timer loop (handles keepalives and handshake retries).
    pub async fn run_timer_loop(self: &Arc<Self>) -> Result<()> {
        let mut interval = tokio::time::interval(Duration::from_millis(250));
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        loop {
            interval.tick().await;
            let transport = self.transport();
            if let Some(mut packet) = transport.poll_timers() {
                if let Err(e) = transport.send_wire(&mut packet).await {
                    self.note_send_error("timer", &e);
                }
            }
        }
    }

    /// Wait for the handshake to complete (with timeout).
    pub async fn wait_for_handshake(&self, timeout_duration: Duration) -> Result<()> {
        let start = Instant::now();

        loop {
            if self.time_since_last_handshake().is_some() {
                log::info!("WireGuard handshake completed!");
                return Ok(());
            }
            if start.elapsed() > timeout_duration {
                return Err(Error::HandshakeTimeout(timeout_duration));
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }
}

#[cfg(test)]
pub(crate) mod testutil {
    //! 进程内的假 WireGuard 对端，用来在没有真实 WARP 的环境里验证握手、
    //! reserved 字节与原地重连。

    use super::*;
    use gotatun::x25519::{PublicKey, StaticSecret};

    /// 假对端收到的事件。
    pub(crate) enum PeerEvent {
        /// 一个 UDP 报文到达，携带报文头里的 reserved 三字节。
        Wire([u8; 3]),
        /// 解密出的隧道内 IP 包。
        Ip(SocketAddr, BytesMut),
    }

    pub(crate) struct FakePeer {
        pub(crate) addr: SocketAddr,
        pub(crate) public_key: [u8; 32],
        pub(crate) events: mpsc::UnboundedReceiver<PeerEvent>,
        /// 往这里写的 IP 包会被加密后发回「最近一个通过认证的来源地址」。
        pub(crate) inject: mpsc::UnboundedSender<BytesMut>,
        task: tokio::task::JoinHandle<()>,
    }

    impl Drop for FakePeer {
        fn drop(&mut self) {
            self.task.abort();
        }
    }

    /// 在本机回环上起一个 WireGuard 响应方，接受 `client_public` 的握手。
    ///
    /// `expect_reserved`：对端要求每个报文头携带的 reserved 字节；不匹配的报文
    /// 直接丢弃（模拟 Cloudflare 在受限地区的行为）。回包同样盖上这 3 个字节，
    /// 以验证客户端接收路径会先清零。
    pub(crate) async fn spawn_peer(
        client_public: [u8; 32],
        expect_reserved: Option<[u8; 3]>,
    ) -> FakePeer {
        let peer_secret = StaticSecret::from([0x42u8; 32]);
        let peer_public = PublicKey::from(&peer_secret);
        let client_public = PublicKey::from(client_public);
        let socket = UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("bind fake peer");
        let addr = socket.local_addr().expect("fake peer addr");
        let (event_tx, events) = mpsc::unbounded_channel();
        let (inject, mut inject_rx) = mpsc::unbounded_channel::<BytesMut>();

        let task = tokio::spawn(async move {
            let mut tunn = Tunn::new(
                peer_secret,
                client_public,
                None,
                None,
                IndexTable::from_os_rng(),
                Arc::new(RateLimiter::new(&peer_public, 0)),
            );
            let mut buf = vec![0u8; 65535];
            let mut endpoint: Option<SocketAddr> = None;
            // 和真实对端一样推进 Noise 定时器：会话的新旧是按这个时钟比较的，
            // 不推进的话所有会话「一样新」，测不出会话切换顺序相关的问题。
            let mut tick = tokio::time::interval(Duration::from_millis(10));
            loop {
                tokio::select! {
                    _ = tick.tick() => {
                        let _ = tunn.update_timers();
                    }
                    Some(ip) = inject_rx.recv() => {
                        let Some(to) = endpoint else { continue };
                        if let Some(wg) = tunn.handle_outgoing_packet(Packet::from_bytes(ip), || 1280) {
                            let mut pkt: Packet = wg.into();
                            stamp_reserved(pkt.buf_mut(), expect_reserved);
                            let _ = socket.send_to(pkt.as_bytes(), to).await;
                        }
                    }
                    received = socket.recv_from(&mut buf) => {
                        // 客户端丢弃旧 socket 后，假对端可能还在往旧地址发包；
                        // Windows 会把随之而来的 ICMP 不可达变成一次接收错误。
                        let Ok((len, from)) = received else {
                            tokio::task::yield_now().await;
                            continue;
                        };
                        if len < 4 {
                            continue;
                        }
                        let reserved = [buf[1], buf[2], buf[3]];
                        let _ = event_tx.send(PeerEvent::Wire(reserved));
                        if reserved != expect_reserved.unwrap_or([0, 0, 0]) {
                            continue;
                        }
                        clear_reserved(&mut buf[..len]);
                        let packet = Packet::from_bytes(BytesMut::from(&buf[..len]));
                        let Ok(wg) = packet.try_into_wg() else { continue };
                        match tunn.handle_incoming_packet(wg) {
                            TunnResult::WriteToNetwork(response) => {
                                endpoint = Some(from);
                                let mut pkt: Packet = response.into();
                                stamp_reserved(pkt.buf_mut(), expect_reserved);
                                let _ = socket.send_to(pkt.as_bytes(), from).await;
                            }
                            TunnResult::WriteToTunnel(decrypted) => {
                                endpoint = Some(from);
                                let mut ip = BytesMut::from(decrypted.as_bytes());
                                if !ip.is_empty() && trim_ip_padding(&mut ip) {
                                    let _ = event_tx.send(PeerEvent::Ip(from, ip));
                                }
                            }
                            TunnResult::Done | TunnResult::Err(_) => {}
                        }
                    }
                }
            }
        });

        FakePeer {
            addr,
            public_key: peer_public.to_bytes(),
            events,
            inject,
            task,
        }
    }

    pub(crate) const CLIENT_PRIVATE: [u8; 32] = [0x11u8; 32];

    /// 一个总长 `len` 字节的合法 IPv4 报文。载荷非零且以非零字节结尾，这样
    /// 「补零没裁掉」和「裁多了」都会让逐字节比较失败。
    pub(crate) fn ip_packet(len: usize) -> BytesMut {
        assert!((21..=usize::from(u16::MAX)).contains(&len));
        let mut packet = BytesMut::zeroed(len);
        packet[0] = 0x45;
        packet[2..4].copy_from_slice(&(len as u16).to_be_bytes());
        packet[8] = 64; // TTL
        packet[9] = 17; // UDP
        packet[12..16].copy_from_slice(&[172, 16, 0, 2]);
        packet[16..20].copy_from_slice(&[1, 1, 1, 1]);
        for (offset, byte) in packet[20..].iter_mut().enumerate() {
            *byte = 0x80 | (offset as u8);
        }
        packet
    }

    pub(crate) fn client_public() -> [u8; 32] {
        PublicKey::from(&StaticSecret::from(CLIENT_PRIVATE)).to_bytes()
    }

    pub(crate) fn client_config(peer: &FakePeer, reserved: Option<[u8; 3]>) -> WireGuardConfig {
        WireGuardConfig {
            private_key: CLIENT_PRIVATE,
            peer_public_key: peer.public_key,
            peer_endpoint: peer.addr,
            peer_endpoint_candidates: vec![peer.addr],
            tunnel_ip: Ipv4Addr::new(172, 16, 0, 2),
            tunnel_ipv6: None,
            preshared_key: None,
            keepalive_seconds: None,
            mtu: Some(1280),
            tcp_buffer_size: Some(65_535),
            reserved,
            netstack_shards: Some(2),
            tcp_buffer_budget: None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::testutil::*;
    use super::*;

    const RESERVED: [u8; 3] = [151, 54, 152];

    /// 对端按规范把数据报文补零到 16 字节的整数倍，接收方必须按 IP 头声明的长度
    /// 裁掉；头部不合法或者被截短的报文要丢弃，不能交给 netstack。
    #[test]
    fn inner_packets_are_trimmed_to_their_declared_ip_length() {
        // IPv4：24 字节的报文被补到 32 字节。
        let original = ip_packet(24);
        let mut padded = original.clone();
        padded.resize(32, 0);
        assert!(trim_ip_padding(&mut padded));
        assert_eq!(padded, original);

        // 长度正好的报文原样通过。
        let mut exact = ip_packet(48);
        assert!(trim_ip_padding(&mut exact));
        assert_eq!(exact, ip_packet(48));

        // IPv6：40 字节头 + 5 字节载荷，补到 48 字节。
        let mut v6 = BytesMut::zeroed(45);
        v6[0] = 0x60;
        v6[4..6].copy_from_slice(&5u16.to_be_bytes());
        v6[40..].copy_from_slice(&[1, 2, 3, 4, 5]);
        let expected = v6.clone();
        v6.resize(48, 0);
        assert!(trim_ip_padding(&mut v6));
        assert_eq!(v6, expected);

        // 头里声明的长度比实际收到的还长：报文被截断过，丢弃。
        let mut truncated = ip_packet(40);
        truncated.truncate(32);
        assert!(!trim_ip_padding(&mut truncated));

        // 总长小于头长、头长非法、版本号不对、不足一个头：全部丢弃。
        let mut bad_total = ip_packet(24);
        bad_total[2..4].copy_from_slice(&8u16.to_be_bytes());
        assert!(!trim_ip_padding(&mut bad_total));
        let mut bad_ihl = ip_packet(24);
        bad_ihl[0] = 0x44;
        assert!(!trim_ip_padding(&mut bad_ihl));
        let mut bad_version = ip_packet(24);
        bad_version[0] = 0x75;
        assert!(!trim_ip_padding(&mut bad_version));
        assert!(!trim_ip_padding(&mut BytesMut::from(&[0x45u8; 12][..])));
        assert!(!trim_ip_padding(&mut BytesMut::from(&[0x60u8; 39][..])));
        assert!(!trim_ip_padding(&mut BytesMut::new()));
    }

    #[test]
    fn reserved_bytes_are_stamped_and_cleared() {
        let mut wire = [4u8, 0, 0, 0, 9, 9, 9, 9];
        stamp_reserved(&mut wire, Some(RESERVED));
        assert_eq!(wire, [4, 151, 54, 152, 9, 9, 9, 9]);
        clear_reserved(&mut wire);
        assert_eq!(wire, [4, 0, 0, 0, 9, 9, 9, 9]);

        // 未配置 reserved 时不动报文。
        let mut plain = [1u8, 0, 0, 0];
        stamp_reserved(&mut plain, None);
        assert_eq!(plain, [1, 0, 0, 0]);

        // 过短的报文不能越界。
        let mut short = [1u8, 2];
        stamp_reserved(&mut short, Some(RESERVED));
        clear_reserved(&mut short);
        assert_eq!(short, [1, 2]);
    }

    /// 对端要求 reserved 时，握手请求、握手确认与数据包都必须带上它；对端回包里
    /// 的 reserved 也必须先清零才能通过 Noise 校验。
    #[tokio::test]
    async fn handshake_and_data_carry_reserved_bytes() {
        let mut peer = spawn_peer(client_public(), Some(RESERVED)).await;
        let tunnel =
            WireGuardTunnel::connect(client_config(&peer, Some(RESERVED)), Duration::from_secs(5))
                .await
                .expect("handshake with reserved bytes must succeed");
        assert!(tunnel.time_since_last_handshake().is_some());
        assert!(tunnel.time_since_last_rx().is_some());

        tunnel
            .send_ip_packet(ip_packet(40))
            .await
            .expect("send data");

        let mut saw_data = false;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        while let Ok(Some(event)) = tokio::time::timeout_at(deadline, peer.events.recv()).await {
            match event {
                PeerEvent::Wire(reserved) => {
                    assert_eq!(reserved, RESERVED, "每个报文头都必须携带 reserved");
                }
                PeerEvent::Ip(_, ip) => {
                    assert_eq!(&ip[..], &ip_packet(40)[..]);
                    saw_data = true;
                    break;
                }
            }
        }
        assert!(saw_data, "对端应当解出我们发的 IP 包");
    }

    /// 对端要求 reserved、而客户端不带时握手必须失败——这正是受限地区「怎么
    /// 都连不上」的形态，也证明上面那条测试不是空转。
    #[tokio::test]
    async fn handshake_fails_without_required_reserved_bytes() {
        let peer = spawn_peer(client_public(), Some(RESERVED)).await;
        let result =
            WireGuardTunnel::connect(client_config(&peer, None), Duration::from_millis(600)).await;
        assert!(matches!(result, Err(Error::HandshakeTimeout(_))));
    }

    /// 原地重连：换一条新传输（新 socket、新会话）之后，隧道对象、收发队列都
    /// 不变，数据继续从新地址流动，对端回包也能送达。
    #[tokio::test]
    async fn transport_can_be_replaced_in_place() {
        let mut peer = spawn_peer(client_public(), Some(RESERVED)).await;
        let tunnel =
            WireGuardTunnel::connect(client_config(&peer, Some(RESERVED)), Duration::from_secs(5))
                .await
                .expect("initial handshake");
        let mut incoming = tunnel.take_incoming_receiver().expect("incoming receiver");

        let rx = tunnel.clone();
        let rx_task = tokio::spawn(async move { rx.run_receive_loop().await });
        let tx = tunnel.clone();
        let tx_task = tokio::spawn(async move { tx.run_send_loop().await });

        // 重连前先确认数据面是通的，并记下旧传输的源地址。
        tunnel.outgoing_sender().send(ip_packet(36)).await.unwrap();
        let old_source = loop {
            match tokio::time::timeout(Duration::from_secs(3), peer.events.recv())
                .await
                .expect("peer should see data before reconnect")
                .expect("peer alive")
            {
                PeerEvent::Ip(from, _) => break from,
                PeerEvent::Wire(..) => {}
            }
        };

        let standby = tunnel
            .prepare_transport(peer.addr, Duration::from_secs(5))
            .await
            .expect("standby handshake");
        assert_eq!(standby.peer_endpoint(), peer.addr);
        tunnel.activate_transport(standby).await;

        tunnel.outgoing_sender().send(ip_packet(52)).await.unwrap();
        let new_source = loop {
            match tokio::time::timeout(Duration::from_secs(3), peer.events.recv())
                .await
                .expect("peer should see data after reconnect")
                .expect("peer alive")
            {
                PeerEvent::Ip(from, ip) if ip.len() == 52 => break from,
                _ => {}
            }
        };
        assert_ne!(old_source, new_source, "重连后应当从新的 UDP socket 发出");

        // 对端回包必须经由新传输送达同一个 incoming 队列。
        peer.inject.send(ip_packet(24)).unwrap();
        let delivered = tokio::time::timeout(Duration::from_secs(3), incoming.recv())
            .await
            .expect("inbound packet after reconnect")
            .expect("incoming channel open");
        assert_eq!(&delivered[..], &ip_packet(24)[..]);

        rx_task.abort();
        tx_task.abort();
    }

    /// 并行试探多个端点时，没被选中的候选不能把对端的会话「抢走」。
    ///
    /// 对端只会把当前会话切到**更新**的那个。如果每个候选握手完成后都立刻发
    /// 确认，那么只要输家比赢家晚完成，对端就一直用输家的会话加密回程——赢家
    /// 解不开，隧道单向黑洞到下一次重握手（约 15 秒）。这里让输家后握手、
    /// 然后被丢弃，验证回程数据仍然能被赢家解密。
    #[tokio::test]
    async fn discarded_standby_never_takes_over_the_peer_session() {
        let mut peer = spawn_peer(client_public(), None).await;
        let tunnel = WireGuardTunnel::connect(client_config(&peer, None), Duration::from_secs(5))
            .await
            .expect("initial handshake");
        let mut incoming = tunnel.take_incoming_receiver().expect("incoming receiver");
        let rx = tunnel.clone();
        let rx_task = tokio::spawn(async move { rx.run_receive_loop().await });
        let tx = tunnel.clone();
        let tx_task = tokio::spawn(async move { tx.run_send_loop().await });

        let winner = tunnel
            .prepare_transport(peer.addr, Duration::from_secs(5))
            .await
            .expect("winner handshake");
        // 让输家的会话在对端的时钟上明确比赢家新。
        tokio::time::sleep(Duration::from_millis(80)).await;
        let loser = tunnel
            .prepare_transport(peer.addr, Duration::from_secs(5))
            .await
            .expect("loser handshake");
        tokio::time::sleep(Duration::from_millis(80)).await;

        tunnel.activate_transport(winner).await;
        drop(loser);

        tunnel.outgoing_sender().send(ip_packet(68)).await.unwrap();
        loop {
            match tokio::time::timeout(Duration::from_secs(3), peer.events.recv())
                .await
                .expect("peer should see data from the winner")
                .expect("peer alive")
            {
                PeerEvent::Ip(_, ip) if ip.len() == 68 => break,
                _ => {}
            }
        }

        peer.inject.send(ip_packet(24)).unwrap();
        let delivered = tokio::time::timeout(Duration::from_secs(3), incoming.recv())
            .await
            .expect("return traffic must still be decryptable by the winning transport")
            .expect("incoming channel open");
        assert_eq!(&delivered[..], &ip_packet(24)[..]);

        rx_task.abort();
        tx_task.abort();
    }

    /// 候选端点握手失败不能影响当前生效的传输。
    #[tokio::test]
    async fn failed_standby_leaves_active_transport_untouched() {
        let peer = spawn_peer(client_public(), None).await;
        let tunnel = WireGuardTunnel::connect(client_config(&peer, None), Duration::from_secs(5))
            .await
            .expect("initial handshake");
        let before = tunnel.peer_endpoint();

        // 一个没人监听的端口：握手必然超时。
        let dead = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let dead_addr = dead.local_addr().unwrap();
        let result = tunnel
            .prepare_transport(dead_addr, Duration::from_millis(400))
            .await;
        assert!(result.is_err());
        assert_eq!(tunnel.peer_endpoint(), before);
        assert!(tunnel.time_since_last_handshake().is_some());
    }

    #[test]
    fn log_gate_allows_once_per_second() {
        let gate = LogGate::new();
        assert!(gate.allow());
        assert!(!gate.allow());
    }
}

//! Userspace TCP/IP network stack using smoltcp.
//!
//! This module provides a TCP/IP stack that runs entirely in userspace,
//! routing packets through our WireGuard tunnel.
//!
//! # SHARDING（warp-rust fork v0.5.0）
//!
//! smoltcp 是为嵌入式写的：`Interface::poll` 对**每个入站包**线性扫描整个
//! `SocketSet` 找接收者，对出站则反复整表扫描直到没有 socket 还有包要发。
//! 再加上一把全局锁，单个 netstack 的每包开销随连接数线性增长，所有连接的
//! read / write / poll 又都串行在这一把锁上——这是此前「上万连接就卡死」的
//! 真实天花板，调大 `max_concurrent_connections` 无济于事。
//!
//! 现在一个 [`NetStack`] 由 N 个 [`Shard`] 组成，每个 shard 有独立的
//! `Interface` + `SocketSet` + 锁 + poll loop（各自一个 tokio task，可以跑在
//! 不同的核上）。它们共用**同一条** WireGuard 会话，所以不涉及「单 keypair 多
//! session」的兼容性问题：
//!
//! - TCP 连接按「最空的 shard」分配，本地端口满足 `port % N == shard`；
//! - 入站的未分片 TCP 段按目的端口分流到对应 shard（见 [`shard_for_packet`]）；
//! - UDP socket、ICMP、IP 分片一律落在 shard 0，行为与单 stack 时完全一致；
//! - 各 shard 的出站包汇入同一个 WireGuard 发送队列。
//!
//! N 个 shard 让每包扫描的 socket 数降到 1/N，同时并行度升到 N，容量大致按
//! N² 增长。
//!
//! shard 数不必受核数限制：每个 shard 只是一个 tokio task，多出来的 shard 换来
//! 的是每轮 poll 要扫的 socket 更少。3 万条连接、4 核机器上实测，4 个 shard 时
//! 每个小请求耗 2 ms CPU，64 个 shard 时 0.2 ms，256 个时 0.1 ms。上层按并发
//! 上限决定 shard 数，见 [`shards_for_connections`]。
//!
//! # 弹性缓冲（v0.6.0）
//!
//! TCP socket 的收发缓冲不再在建连时按 `tcp_buffer_size` 一次分配。它们从零
//! 开始，有数据要存时才分配，按 2 的幂增长到 `tcp_buffer_size` 为止；每个 shard
//! 每隔 [`BUFFER_TRIM_INTERVAL`] 把上一轮没用到的部分还回去，空闲连接不占任何
//! 缓冲内存。对端看到的接收窗口仍按 `tcp_buffer_size` 通告。
//!
//! 全部 socket 可以共用一个内存预算（[`BufferBudget`]）。预算用完后缓冲不再
//! 增长：每条连接保底 [`TCP_BUFFER_FLOOR`] 字节，通告的窗口随之收小，存不下的
//! 段被当作丢包、由对端重发。连接变慢，但不会因为内存耗尽被杀。
//!
//! 实现在 `vendor/smoltcp` 的补丁里（`RingBuffer::elastic`）。
//!
//! # LOCK DISCIPLINE
//!
//! 每个 shard 的 `NetStackInner` 被一把 `parking_lot::Mutex` 守着，该 shard 上
//! 每条连接的 read / write / poll / push_rx 都要争这把锁。规则：
//!
//! 1. 锁内**只允许** smoltcp 状态机操作：socket get/get_mut、`interface.poll`、
//!    `interface.context`、`sockets.add/remove`、`rx_queue.push/pop`、
//!    `tx_queue.drain` 等。
//! 2. **不允许在锁内做**：
//!    - 自己发起的 `Vec::new` / `vec![..; N]` 等 heap alloc。唯一的例外是弹性
//!      缓冲：它在 smoltcp 收发数据的路径上增长、在定时回收时缩小，两者都只能
//!      发生在锁内。单次最多分配并拷贝 `tcp_buffer_size` 字节，一条连接一生
//!      增长的次数是对数级的
//!    - IP / TCP packet 解析（`Ipv4Packet::new_checked` 等）—— 这只是日志用
//!    - `format!`、`String::push_str`
//!    - 任何 `.await` / 阻塞调用 / 跨线程 channel send
//! 3. 对小操作（can_send/recv + send/recv + may_send/recv）**优先用
//!    `send_with_state` / `recv_with_state` 等组合 API**，一次拿锁做完
//!    多件事，避免一个 hot path 三次进出锁。
//!
//! # 连接关闭（orphan linger）
//!
//! `TcpConnection` 被 drop 时不再「close → 整表 poll → 立刻 remove」。那样做
//! 有两个问题：每次关闭都在调用方线程上持锁跑一次 O(N) 的 poll；更严重的是
//! 发送缓冲里对端窗口还没放行的数据会随 socket 一起被丢掉（上传尾部被静默
//! 截断），FIN 丢了也不会重传。现在关闭后的 socket 作为「孤儿」留给 poll loop
//! 收尾：数据与 FIN 被对端确认后立即回收，最多停留 [`ORPHAN_LINGER`]，超时则
//! 发 RST 强制回收。

use crate::error::{Error, Result};
use crate::wireguard::WireGuardTunnel;
use bytes::BytesMut;
use parking_lot::Mutex;
use smoltcp::iface::{Config, Interface, PollResult, SocketHandle, SocketSet};
use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::tcp::{Socket as TcpSocket, SocketBuffer, State as TcpState};
use smoltcp::socket::udp::{
    PacketBuffer as UdpPacketBuffer, PacketMetadata as UdpPacketMetadata,
    SendError as UdpSendError, Socket as UdpSocket,
};
use smoltcp::socket::Socket;
pub use smoltcp::storage::BufferBudget;
use smoltcp::time::Instant;
use smoltcp::wire::{
    HardwareAddress, IpAddress, IpCidr, IpEndpoint, IpListenEndpoint, Ipv4Address, Ipv4Packet,
    Ipv6Address, TcpPacket,
};
use std::collections::{HashMap, VecDeque};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::mpsc;
use tokio::sync::mpsc::error::TrySendError;

/// MTU for the virtual interface.
///
/// v0.4.5（warp-rust fork）：默认 1280，覆盖常见 VPS 叠加隧道/PPPoE 路径，
/// 并与主程序、安装器、示例和全部启动脚本保持一致。确认 PMTU 足够时上层仍可
/// 显式配置更大值。
pub const DEFAULT_MTU: usize = 1280;

/// Size of TCP socket buffers.
///
/// 256KiB 在常见 15-50ms RTT 下仍可提供约 40-140Mbps 的单连接窗口，同时把
/// 每连接的固定预分配从 2MiB 降到 512KiB（rx + tx）。需要跑单流超高速时可由
/// 上层配置调大；高并发服务不应默认按 1MiB/方向预分配。
pub const DEFAULT_TCP_BUFFER_SIZE: usize = 256 * 1024;

/// shard 数量上限。每个 shard 有一个常驻 poll task 和一份 `Interface`，再多
/// 收益递减。
pub const MAX_SHARDS: usize = 256;
/// 只按核数自动选择时的 shard 上限。
const AUTO_MAX_SHARDS: usize = 8;
/// 按并发上限选 shard 数时，每个 shard 分到的连接数目标。smoltcp 每轮 poll 都要
/// 把本 shard 的 socket 扫几遍，这个数越小每个包的开销越低。
const TARGET_SOCKETS_PER_SHARD: usize = 256;

/// 每条 TCP 连接每个方向的缓冲保底：内存预算用完后仍然给到这么多，保证连接
/// 还能一个段一个段地往前走（MTU 上限 1420，装得下两到三个满段）。
pub const TCP_BUFFER_FLOOR: usize = 4096;
/// 每个 shard 回收空闲缓冲的间隔。一块缓冲在连续两次回收之间没被用到才会被
/// 收回，所以突发流量之间隔几秒的连接不会反复分配。
const BUFFER_TRIM_INTERVAL: Duration = Duration::from_secs(2);

// 用户态 stack 不与宿主内核端口空间冲突；使用 Linux 常见动态范围
// 32768..=65535，让 16384 并发配合 2 路 Happy Eyeballs 仍有完整容量。
const EPHEMERAL_PORT_START: u16 = 32_768;
const EPHEMERAL_PORT_COUNT: usize = 32_768;
const MAX_DEVICE_QUEUE_PACKETS: usize = 8192;

/// 已关闭的 TCP socket 最多再停留多久，用来把缓冲里的数据和 FIN 可靠送达。
const ORPHAN_LINGER: Duration = Duration::from_secs(5);

/// TCP 重传超时（RTO）的下限，取 Linux 的默认值 200ms。
///
/// smoltcp 默认按 RFC 6298 把 RTO 钳到不低于 1 秒。上传方向一旦出现重复 ACK
/// 救不回来的丢包（一串包的尾巴丢了、重传包自己又丢了），连接就要原地停 1 秒
/// 以上。到 Cloudflare 的往返通常只有几到几十毫秒，1 秒的下限没有意义。设了
/// 下限之后 RTO = SRTT + max(200ms, 4·RTTVAR)，高延迟、抖动大的链路仍然会得到
/// 更长的超时。这个选项来自 `vendor/smoltcp` 的补丁。
const TCP_RTO_FLOOR: smoltcp::time::Duration = smoltcp::time::Duration::from_millis(200);
/// 全部 shard 合计同时收尾的孤儿 socket 上限。隧道失联时没有任何 FIN 会被
/// 确认，不设上限的话孤儿会连同它们的收发缓冲和本地端口一起堆到 linger 到期。
/// 孤儿占着端口，所以这个数要算进端口池的余量里，不能随 shard 数成倍放大。
pub const MAX_ORPHANS_TOTAL: usize = 2048;
/// 单个 shard 的孤儿上限的下限：shard 很多时每个 shard 也至少留这么多。
const MIN_ORPHANS_PER_SHARD: usize = 8;

/// 单个 shard 同时收尾的孤儿 socket 上限。
fn orphans_per_shard(shard_count: usize) -> usize {
    (MAX_ORPHANS_TOTAL / shard_count.max(1)).max(MIN_ORPHANS_PER_SHARD)
}

/// 并发上限为 `max_connections` 时该用多少个 shard：让每个 shard 的连接数不
/// 超过 [`TARGET_SOCKETS_PER_SHARD`]，同时不少于按核数自动选出来的数。
pub fn shards_for_connections(max_connections: usize) -> usize {
    max_connections
        .div_ceil(TARGET_SOCKETS_PER_SHARD)
        .clamp(resolve_shard_count(0), MAX_SHARDS)
}

/// 把请求的 shard 数解析成实际值：0 表示按 CPU 核数自动选择。
pub fn resolve_shard_count(requested: usize) -> usize {
    if requested == 0 {
        std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(1)
            .clamp(1, AUTO_MAX_SHARDS)
    } else {
        requested.clamp(1, MAX_SHARDS)
    }
}

/// 入站 IP 包应当交给哪个 shard。
///
/// 只有**未分片的 TCP 段**按目的端口分流；其余一律交给 shard 0：
/// - UDP：全部 UDP socket 都建在 shard 0；
/// - IP 分片：非首片不带传输层头，必须和首片落在同一个 Interface 才能重组；
/// - ICMP 以及带扩展头的 IPv6：smoltcp 不会把它们派发给 TCP socket。
///
/// 与 [`EphemeralPortAllocator`] 的约定是同一条：`port % shards == shard`。
pub(crate) fn shard_for_packet(packet: &[u8], shards: usize) -> usize {
    const TCP: u8 = 6;
    if shards <= 1 || packet.is_empty() {
        return 0;
    }
    match packet[0] >> 4 {
        4 => {
            if packet.len() < 20 || packet[9] != TCP {
                return 0;
            }
            let header_len = usize::from(packet[0] & 0x0f) * 4;
            // 低 14 位 = MF 标志 + 13 位分片偏移；任一非零即为分片。
            let fragment = u16::from_be_bytes([packet[6], packet[7]]) & 0x3fff;
            if fragment != 0 || header_len < 20 || packet.len() < header_len + 4 {
                return 0;
            }
            let port = u16::from_be_bytes([packet[header_len + 2], packet[header_len + 3]]);
            usize::from(port) % shards
        }
        6 => {
            if packet.len() < 44 || packet[6] != TCP {
                return 0;
            }
            let port = u16::from_be_bytes([packet[42], packet[43]]);
            usize::from(port) % shards
        }
        _ => 0,
    }
}

/// 固定大小的临时端口分配器。旧实现每次随机抽一个端口，在大量连接到同一目标时
/// 很快发生生日碰撞，生成相同四元组；smoltcp 随后会把回包交给错误的 socket。
/// 位图保证端口在释放前绝不复用。
///
/// 每个 shard 只分配满足 `port % stride == residue` 的端口，入站包据此就能
/// 仅凭目的端口算出所属 shard，无需任何共享的连接表。
struct EphemeralPortAllocator {
    used: Box<[u64]>,
    /// 本分配器拥有的端口个数。
    slots: usize,
    next: usize,
    /// 范围内第一个属于本分配器的端口。
    first: usize,
    stride: usize,
}

impl EphemeralPortAllocator {
    fn new(residue: usize, stride: usize) -> Self {
        let stride = stride.max(1);
        let start = usize::from(EPHEMERAL_PORT_START);
        let end = start + EPHEMERAL_PORT_COUNT;
        let first = start + (residue % stride + stride - start % stride) % stride;
        let slots = if first >= end {
            0
        } else {
            (end - first).div_ceil(stride)
        };
        Self {
            used: vec![0u64; slots.div_ceil(64)].into_boxed_slice(),
            slots,
            next: (rand::random::<u16>() as usize) % slots.max(1),
            first,
            stride,
        }
    }

    fn capacity(&self) -> usize {
        self.slots
    }

    fn allocate(&mut self) -> Option<u16> {
        for offset in 0..self.slots {
            let idx = (self.next + offset) % self.slots;
            let word = idx / 64;
            let bit = 1u64 << (idx % 64);
            if self.used[word] & bit == 0 {
                self.used[word] |= bit;
                self.next = (idx + 1) % self.slots;
                return Some((self.first + idx * self.stride) as u16);
            }
        }
        None
    }

    fn release(&mut self, port: u16) {
        let port = usize::from(port);
        if port < self.first || !(port - self.first).is_multiple_of(self.stride) {
            return;
        }
        let idx = (port - self.first) / self.stride;
        if idx >= self.slots {
            return;
        }
        self.used[idx / 64] &= !(1u64 << (idx % 64));
    }
}

/// A virtual network device that sends/receives through the WireGuard tunnel.
struct VirtualDevice {
    /// Packets ready to be received by smoltcp (from WireGuard).
    rx_queue: VecDeque<BytesMut>,
    /// Packets ready to be sent (to WireGuard).
    tx_queue: VecDeque<BytesMut>,
    /// MTU for this device.
    mtu: usize,
}

impl VirtualDevice {
    fn new(mtu: usize) -> Self {
        Self {
            rx_queue: VecDeque::new(),
            tx_queue: VecDeque::new(),
            mtu,
        }
    }

    /// Add a packet to the receive queue (from WireGuard).
    fn push_rx(&mut self, packet: BytesMut) -> bool {
        if self.rx_queue.len() >= MAX_DEVICE_QUEUE_PACKETS {
            return false;
        }
        self.rx_queue.push_back(packet);
        true
    }

    /// Take all packets from the transmit queue (to send via WireGuard).
    fn drain_tx(&mut self) -> Vec<BytesMut> {
        self.tx_queue.drain(..).collect()
    }

    fn prepend_tx(&mut self, mut packets: VecDeque<BytesMut>) {
        while let Some(packet) = packets.pop_back() {
            self.tx_queue.push_front(packet);
        }
    }

    fn has_pending_tx(&self) -> bool {
        !self.tx_queue.is_empty()
    }
}

/// RxToken for smoltcp.
struct VirtualRxToken {
    buffer: BytesMut,
}

impl RxToken for VirtualRxToken {
    fn consume<R, F>(self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        f(&self.buffer)
    }
}

/// TxToken for smoltcp.
struct VirtualTxToken<'a> {
    tx_queue: &'a mut VecDeque<BytesMut>,
}

impl<'a> TxToken for VirtualTxToken<'a> {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut buffer = BytesMut::zeroed(len);
        let result = f(&mut buffer);
        self.tx_queue.push_back(buffer);
        result
    }

    fn set_meta(&mut self, _meta: smoltcp::phy::PacketMeta) {
        // No metadata handling needed for virtual device
    }
}

impl Device for VirtualDevice {
    type RxToken<'a> = VirtualRxToken;
    type TxToken<'a> = VirtualTxToken<'a>;

    fn receive(&mut self, _timestamp: Instant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        if self.tx_queue.len() >= MAX_DEVICE_QUEUE_PACKETS {
            return None;
        }
        if let Some(buffer) = self.rx_queue.pop_front() {
            Some((
                VirtualRxToken { buffer },
                VirtualTxToken {
                    tx_queue: &mut self.tx_queue,
                },
            ))
        } else {
            None
        }
    }

    fn transmit(&mut self, _timestamp: Instant) -> Option<Self::TxToken<'_>> {
        (self.tx_queue.len() < MAX_DEVICE_QUEUE_PACKETS).then_some(VirtualTxToken {
            tx_queue: &mut self.tx_queue,
        })
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = self.mtu;
        caps
    }
}

/// 只唤醒状态真正就绪的对应 socket，避免全局 `notify_waiters` 导致 N 条连接在
/// 每个包上同时抢一把 NetStack 锁（惊群）。
///
/// 任何在锁内推进过 `Interface::poll` 的地方都必须调用它——`NetStack::poll` 只在
/// 自己那次 poll 返回非 `None` 时唤醒，如果别处已经把 ingress 消化掉了，poll loop
/// 随后会拿到 `PollResult::None` 而静默跳过唤醒，读者要等到下一个包或 1 秒兜底
/// 才会醒。
fn notify_ready_sockets(
    sockets: &SocketSet<'static>,
    signals: &HashMap<SocketHandle, Arc<SocketSignals>>,
) {
    for (handle, socket) in sockets.iter() {
        let Some(signal) = signals.get(&handle) else {
            continue;
        };
        match socket {
            Socket::Tcp(socket) => {
                let state = socket.state();
                if matches!(
                    state,
                    TcpState::Established | TcpState::Closed | TcpState::TimeWait
                ) {
                    signal.connect.notify_waiters();
                }
                if socket.can_recv() || !socket.may_recv() {
                    signal.read.notify_waiters();
                }
                if socket.can_send() || !socket.may_send() {
                    signal.write.notify_waiters();
                }
            }
            Socket::Udp(socket) => {
                if socket.can_recv() {
                    signal.udp_read.notify_waiters();
                }
                if socket.can_send() {
                    signal.udp_write.notify_waiters();
                }
            }
            #[allow(unreachable_patterns)]
            _ => {}
        }
    }
}

/// Shared state for the network stack.
struct NetStackInner {
    interface: Interface,
    device: VirtualDevice,
    sockets: SocketSet<'static>,
    signals: HashMap<SocketHandle, Arc<SocketSignals>>,
    /// 已被上层关闭、等待 poll loop 收尾回收的 TCP socket。见模块顶部说明。
    orphans: VecDeque<Orphan>,
}

/// 一个正在收尾的 TCP socket。
struct Orphan {
    handle: SocketHandle,
    local_port: u16,
    /// 超过这个时刻仍未收尾完毕就 abort（发 RST）。
    deadline: std::time::Instant,
}

#[derive(Default)]
struct SocketSignals {
    connect: tokio::sync::Notify,
    read: tokio::sync::Notify,
    write: tokio::sync::Notify,
    udp_read: tokio::sync::Notify,
    udp_write: tokio::sync::Notify,
}

/// 一个 shard：独立的 smoltcp Interface + SocketSet + 锁 + poll loop。
///
/// 见模块顶部 SHARDING 一节。
pub(crate) struct Shard {
    index: usize,
    inner: Mutex<NetStackInner>,
    wg_tunnel: Arc<WireGuardTunnel>,
    /// Sender to queue packets for transmission through WireGuard.
    wg_tx: mpsc::Sender<BytesMut>,
    tcp_buffer_size: usize,
    /// 全部 TCP socket 缓冲共用的内存预算，见模块顶部「弹性缓冲」一节。
    tcp_buffer_budget: Option<BufferBudget>,
    /// 本 shard 同时收尾的孤儿 socket 上限。
    max_orphans: usize,
    /// 本 shard 在全部 shard 里的位置，用来把各 shard 的定时回收错开。
    shard_count: usize,
    /// PERF-2（warp-rust fork）：事件驱动 poll —— rx/read/write 路径唤醒 poll loop
    poll_notify: tokio::sync::Notify,
    /// 本 shard 拥有的 TCP 临时端口（`port % shard_count == index`）。
    tcp_ports: Mutex<EphemeralPortAllocator>,
    /// UDP 端口空间。全部 UDP socket 都建在 shard 0 上，其余 shard 的这个分配器不会被用到。
    udp_ports: Mutex<EphemeralPortAllocator>,
    /// 本 shard 上活跃的 TCP socket 数（含正在收尾的孤儿），用于新连接挑选最空的 shard。
    tcp_sockets: AtomicUsize,
}

impl Shard {
    /// 创建第 `index` 个 shard（共 `shard_count` 个）。
    fn new(
        wg_tunnel: Arc<WireGuardTunnel>,
        index: usize,
        shard_count: usize,
        max_orphans: usize,
    ) -> Arc<Self> {
        let tunnel_ip = wg_tunnel.tunnel_ip();
        let tunnel_ipv6 = wg_tunnel.tunnel_ipv6();
        let mtu = wg_tunnel.mtu() as usize;
        let tcp_buffer_size = wg_tunnel.tcp_buffer_size();
        let tcp_buffer_budget = wg_tunnel.tcp_buffer_budget();
        let wg_tx = wg_tunnel.outgoing_sender();

        // Create the virtual device with the configured MTU
        let mut device = VirtualDevice::new(mtu);

        // Create the interface configuration
        let config = Config::new(HardwareAddress::Ip);

        // Create the interface
        let mut interface = Interface::new(config, &mut device, Instant::now());

        // v0.2.0：同时配置 v4 与 v6 地址（双栈）
        interface.update_ip_addrs(|addrs| {
            let v4_octets = tunnel_ip.octets();
            addrs
                .push(IpCidr::new(
                    IpAddress::v4(v4_octets[0], v4_octets[1], v4_octets[2], v4_octets[3]),
                    32,
                ))
                .expect("push tunnel v4 cidr");

            if let Some(v6) = tunnel_ipv6 {
                let seg = v6.segments();
                addrs
                    .push(IpCidr::new(
                        IpAddress::Ipv6(Ipv6Address::new(
                            seg[0], seg[1], seg[2], seg[3], seg[4], seg[5], seg[6], seg[7],
                        )),
                        128,
                    ))
                    .expect("push tunnel v6 cidr");
                log::debug!(
                    "netstack shard {index} 配置双栈：v4={} v6={}",
                    tunnel_ip,
                    v6
                );
            }
        });

        // 双栈默认路由：v4 走 0.0.0.0，v6 走 ::（WireGuard 隧道这一侧全部丢给对端）
        interface
            .routes_mut()
            .add_default_ipv4_route(Ipv4Address::new(0, 0, 0, 0))
            .expect("v4 default route");
        if tunnel_ipv6.is_some() {
            interface
                .routes_mut()
                .add_default_ipv6_route(Ipv6Address::UNSPECIFIED)
                .expect("v6 default route");
        }

        // Create socket set
        let sockets = SocketSet::new(vec![]);

        let inner = NetStackInner {
            interface,
            device,
            sockets,
            signals: HashMap::new(),
            orphans: VecDeque::new(),
        };

        Arc::new(Self {
            index,
            inner: Mutex::new(inner),
            wg_tunnel,
            wg_tx,
            tcp_buffer_size,
            tcp_buffer_budget,
            max_orphans,
            shard_count,
            poll_notify: tokio::sync::Notify::new(),
            tcp_ports: Mutex::new(EphemeralPortAllocator::new(index, shard_count)),
            udp_ports: Mutex::new(EphemeralPortAllocator::new(0, 1)),
            tcp_sockets: AtomicUsize::new(0),
        })
    }

    /// 唤醒 poll loop（rx 路径 / read 路径 / write 路径都可以叫）。
    #[inline]
    pub fn kick(&self) {
        self.poll_notify.notify_one();
    }

    fn allocate_tcp_port(&self) -> Result<u16> {
        match self.tcp_ports.lock().allocate() {
            Some(port) => Ok(port),
            None => {
                // 这是单实例的架构天花板，不是配置能调大的东西：端口池固定
                // 32768 个，按 shard 均分。新连接总是落在最空的 shard 上，所以
                // 撞上它说明并发 TCP 连接已接近总上限，唯一的出路是横向拆分
                // （多实例 + 上游负载均衡），错误信息必须说清楚。
                metrics::counter!(
                    "warp_rust_ephemeral_port_exhausted_total",
                    "proto" => "tcp"
                )
                .increment(1);
                Err(Error::TcpConnectGeneric(format!(
                    "TCP ephemeral port range exhausted ({EPHEMERAL_PORT_COUNT} ports); \
                     this is the per-instance architectural ceiling — run multiple \
                     instances behind a load balancer instead of raising limits"
                )))
            }
        }
    }

    fn release_tcp_port(&self, port: u16) {
        self.tcp_ports.lock().release(port);
    }

    fn allocate_udp_port(&self) -> Result<u16> {
        self.udp_ports
            .lock()
            .allocate()
            .ok_or_else(|| Error::TcpConnectGeneric("UDP ephemeral port range exhausted".into()))
    }

    fn release_udp_port(&self, port: u16) {
        self.udp_ports.lock().release(port);
    }

    /// Create a new TCP socket and return its handle.
    ///
    /// 收发缓冲是弹性的：这里不分配任何内存，容量上限是 `tcp_buffer_size`，
    /// 见模块顶部「弹性缓冲」一节。socket 的构造和配置在锁外完成，锁内只剩
    /// `sockets.add(socket)` 一次 O(1) slab 插入。
    pub fn create_tcp_socket(&self) -> SocketHandle {
        // ---- 锁外：构造 socket ----
        let buffer = || {
            SocketBuffer::elastic(
                self.tcp_buffer_size,
                TCP_BUFFER_FLOOR,
                self.tcp_buffer_budget.clone(),
            )
        };
        let mut socket = TcpSocket::new(buffer(), buffer());
        socket.set_nagle_enabled(false);
        socket.set_ack_delay(None);
        // 丢包恢复的两个选项都来自 `vendor/smoltcp` 的补丁，取舍和实测数据见
        // 该目录的 README。
        socket.set_rto_floor(Some(TCP_RTO_FLOOR));
        // 本 socket 不启用拥塞控制，对端的 SACK 信息 smoltcp 也不用于重传。
        // 进入丢包恢复时把未确认的数据整体重发一遍，一个往返就能补上所有的洞；
        // 只重传第一段的话，随机丢包的链路上每个往返只能补一个洞。
        socket.set_fast_retransmit_flight(true);

        // ---- 锁内：仅做 slab 插入 ----
        let signals = Arc::new(SocketSignals::default());
        let handle = {
            let mut inner = self.inner.lock();
            let handle = inner.sockets.add(socket);
            inner.signals.insert(handle, signals);
            handle
        };
        // 可观测性：活跃 socket 数。create_tcp_socket / create_udp_socket_with 的每次
        // 分配都 +1，remove_socket 每次 -1，严格配对。若活跃连接数平稳而此 gauge 仍
        // 单调上升，即为 socket 泄漏的直接信号。
        metrics::gauge!("warp_rust_netstack_sockets_active").increment(1.0);
        self.tcp_sockets.fetch_add(1, Ordering::Relaxed);
        handle
    }

    /// Connect a TCP socket to the given address. v0.2.0：v4 与 v6 都支持。
    pub fn connect(&self, handle: SocketHandle, addr: SocketAddr) -> Result<u16> {
        let local_port = self.allocate_tcp_port()?;

        let endpoints = match addr {
            SocketAddr::V4(v4) => {
                let oct = v4.ip().octets();
                let remote_ep =
                    IpEndpoint::new(IpAddress::v4(oct[0], oct[1], oct[2], oct[3]), v4.port());
                let local_v4 = self.wg_tunnel.tunnel_ip();
                let local_oct = local_v4.octets();
                let local_ep = IpEndpoint::new(
                    IpAddress::v4(local_oct[0], local_oct[1], local_oct[2], local_oct[3]),
                    local_port,
                );
                (remote_ep, local_ep, format!("{}:{}", local_v4, local_port))
            }
            SocketAddr::V6(v6) => {
                // 需要 tunnel_ipv6 才能拨 v6
                let local_v6 = self.wg_tunnel.tunnel_ipv6().ok_or(Error::Ipv6NotSupported);
                let local_v6 = match local_v6 {
                    Ok(ip) => ip,
                    Err(e) => {
                        self.release_tcp_port(local_port);
                        return Err(e);
                    }
                };
                let seg = v6.ip().segments();
                let remote_ep = IpEndpoint::new(
                    IpAddress::Ipv6(Ipv6Address::new(
                        seg[0], seg[1], seg[2], seg[3], seg[4], seg[5], seg[6], seg[7],
                    )),
                    v6.port(),
                );
                let local_seg = local_v6.segments();
                let local_ep = IpEndpoint::new(
                    IpAddress::Ipv6(Ipv6Address::new(
                        local_seg[0],
                        local_seg[1],
                        local_seg[2],
                        local_seg[3],
                        local_seg[4],
                        local_seg[5],
                        local_seg[6],
                        local_seg[7],
                    )),
                    local_port,
                );
                (
                    remote_ep,
                    local_ep,
                    format!("[{}]:{}", local_v6, local_port),
                )
            }
        };
        let (remote, local, log_local) = endpoints;

        let mut inner = self.inner.lock();

        let NetStackInner {
            ref mut interface,
            ref mut sockets,
            ..
        } = *inner;
        let cx = interface.context();
        let socket = sockets.get_mut::<TcpSocket>(handle);
        if let Err(e) = socket.connect(cx, remote, local) {
            drop(inner);
            self.release_tcp_port(local_port);
            return Err(Error::TcpConnectGeneric(format!(
                "TCP connect failed: {}",
                e
            )));
        }

        log::debug!("TCP socket connecting to {} from {}", addr, log_local);

        // 避免 unused：仅用于 SocketAddrV6 import 抑制
        let _ = std::marker::PhantomData::<SocketAddrV6>;

        Ok(local_port)
    }

    /// Check if a TCP socket may send data (connection in progress or established).
    pub fn may_send(&self, handle: SocketHandle) -> bool {
        let inner = self.inner.lock();
        let socket = inner.sockets.get::<TcpSocket>(handle);
        socket.may_send()
    }

    /// Check if a TCP socket may receive data.
    pub fn may_recv(&self, handle: SocketHandle) -> bool {
        let inner = self.inner.lock();
        let socket = inner.sockets.get::<TcpSocket>(handle);
        socket.may_recv()
    }

    /// Get the TCP socket state.
    pub fn socket_state(&self, handle: SocketHandle) -> TcpState {
        let inner = self.inner.lock();
        let socket = inner.sockets.get::<TcpSocket>(handle);
        socket.state()
    }

    /// 现在读会不会立刻有结果：有数据可读，或者对端已经关闭（读到 EOF）。
    pub fn recv_ready(&self, handle: SocketHandle) -> bool {
        let inner = self.inner.lock();
        let socket = inner.sockets.get::<TcpSocket>(handle);
        socket.can_recv() || !socket.may_recv()
    }

    /// 把本 shard 全部 TCP socket 里上一轮没用到的缓冲还回去，返回释放的字节数。
    /// 由 poll loop 每隔 [`BUFFER_TRIM_INTERVAL`] 调一次。
    pub fn trim_tcp_buffers(&self) -> usize {
        let mut inner = self.inner.lock();
        let mut freed = 0;
        for (_, socket) in inner.sockets.iter_mut() {
            if let Socket::Tcp(socket) = socket {
                freed += socket.trim_buffers();
            }
        }
        freed
    }

    /// 本 shard 全部 TCP socket 的收发缓冲当前实际占用的字节数（测试与观测用）。
    pub fn tcp_buffer_bytes(&self) -> usize {
        let inner = self.inner.lock();
        inner
            .sockets
            .iter()
            .map(|(_, socket)| match socket {
                Socket::Tcp(socket) => socket.buffer_allocated(),
                #[allow(unreachable_patterns)]
                _ => 0,
            })
            .sum()
    }

    /// PERF（warp-rust fork v0.3.1，Bug #5 (A)）：组合 recv —— 单次取锁完成
    /// `can_recv` → `recv_slice` → `may_recv` 三件事，给热路径的
    /// `TcpConnection::read` 用。
    ///
    /// 返回 `(n, may_recv)`：
    /// - `n > 0`：成功读到数据
    /// - `n == 0, may_recv == true`：socket 还活着但暂无数据，调用方应等
    ///   状态通知后重试
    /// - `n == 0, may_recv == false`：对端已 FIN / RST，调用方应返回 EOF
    pub fn recv_with_state(&self, handle: SocketHandle, buf: &mut [u8]) -> Result<(usize, bool)> {
        let mut inner = self.inner.lock();
        let socket = inner.sockets.get_mut::<TcpSocket>(handle);
        let n = if socket.can_recv() {
            socket
                .recv_slice(buf)
                .map_err(|e| Error::TcpRecv(e.to_string()))?
        } else {
            0
        };
        let may = socket.may_recv();
        Ok((n, may))
    }

    /// PERF（warp-rust fork v0.3.1，Bug #5 (A)）：组合 send —— 单次取锁完成
    /// `can_send` → `send_slice` → `may_send`。
    ///
    /// 返回 `(written, may_send)`：
    /// - `written > 0`：放进 tx_buffer 的字节数（调用方应紧接着 `kick()`
    ///   叫醒 poll loop 把包发出去）
    /// - `written == 0, may_send == true`：tx_buffer 满，调用方等通知重试
    /// - `written == 0, may_send == false`：连接已关闭
    pub fn send_with_state(&self, handle: SocketHandle, data: &[u8]) -> Result<(usize, bool)> {
        let mut inner = self.inner.lock();
        let socket = inner.sockets.get_mut::<TcpSocket>(handle);
        let n = if socket.can_send() {
            socket
                .send_slice(data)
                .map_err(|e| Error::TcpSend(e.to_string()))?
        } else {
            0
        };
        let may = socket.may_send();
        Ok((n, may))
    }

    /// Close a TCP socket.
    pub fn close(&self, handle: SocketHandle) {
        let mut inner = self.inner.lock();
        let socket = inner.sockets.get_mut::<TcpSocket>(handle);
        socket.close();
    }

    /// Abort a TCP socket：状态立刻变为 Closed，下一轮 poll 发出一个 RST。
    pub fn abort(&self, handle: SocketHandle) {
        let mut inner = self.inner.lock();
        let socket = inner.sockets.get_mut::<TcpSocket>(handle);
        socket.abort();
    }

    /// Remove a socket from the socket set.
    pub fn remove_socket(&self, handle: SocketHandle) {
        {
            let mut inner = self.inner.lock();
            inner.sockets.remove(handle);
            inner.signals.remove(&handle);
        }
        // 与 create_*_socket 的 increment 配对，见 `warp_rust_netstack_sockets_active`。
        metrics::gauge!("warp_rust_netstack_sockets_active").decrement(1.0);
    }

    /// 立即移除一个 TCP socket 并归还它的端口（不发 FIN/RST）。只用于还没建立
    /// 起来的连接（SynSent）以及孤儿队列满时的兜底。
    fn remove_tcp_socket(&self, handle: SocketHandle, local_port: Option<u16>) {
        self.remove_socket(handle);
        self.tcp_sockets.fetch_sub(1, Ordering::Relaxed);
        if let Some(port) = local_port {
            self.release_tcp_port(port);
        }
    }

    /// 上层放弃一条已建立的 TCP 连接：发起关闭，并把 socket 交给 poll loop 收尾。
    ///
    /// 这里**不**在调用方线程上 poll。发送缓冲里的数据与 FIN 由 poll loop 负责
    /// 送达与重传，对端确认后在 [`Self::reap_orphans`] 里回收。
    ///
    /// 已经是 `Closed` 的 socket（对端 RST，或上层刚调过 `abort()`）同样走孤儿
    /// 队列而不是就地移除：`abort()` 的 RST 要等下一轮 `Interface::poll` 才会
    /// 发出，就地移除会把它吞掉。这类 socket 在下一轮 poll 之后立即被回收。
    fn release_tcp(&self, handle: SocketHandle, local_port: u16) {
        let evicted = {
            let mut inner = self.inner.lock();
            inner.sockets.get_mut::<TcpSocket>(handle).close();
            // 队列满时挤掉最老的那个——它已经得到过最长的收尾时间。
            let evicted = if inner.orphans.len() >= self.max_orphans {
                inner.orphans.pop_front()
            } else {
                None
            };
            inner.orphans.push_back(Orphan {
                handle,
                local_port,
                deadline: std::time::Instant::now() + ORPHAN_LINGER,
            });
            evicted
        };
        if let Some(orphan) = evicted {
            metrics::counter!("warp_rust_netstack_orphans_evicted_total").increment(1);
            self.remove_tcp_socket(orphan.handle, Some(orphan.local_port));
        }
        self.kick();
    }

    /// 回收已经收尾完毕（或超时）的孤儿 socket。必须在持有 `inner` 锁、且刚跑完
    /// 一次 `Interface::poll` 之后调用；返回被释放的本地端口，由调用方在锁外归还。
    fn reap_orphans(inner: &mut NetStackInner, freed_ports: &mut Vec<u16>) {
        if inner.orphans.is_empty() {
            return;
        }
        let now = std::time::Instant::now();
        let NetStackInner {
            sockets,
            signals,
            orphans,
            ..
        } = inner;
        orphans.retain(|orphan| {
            let socket = sockets.get_mut::<TcpSocket>(orphan.handle);
            let done = match socket.state() {
                // Closed：正常四次挥手走完、对端 RST，或者 abort 的 RST 已经在刚才
                // 那次 poll 里发出。FinWait2 / TimeWait：我们的数据和 FIN 都已被
                // 对端确认，没有任何东西还需要重传。
                TcpState::Closed | TcpState::FinWait2 | TcpState::TimeWait => true,
                _ if now >= orphan.deadline => {
                    // 超时仍未送达：abort 把状态置为 Closed，并让 smoltcp 在下一轮
                    // poll 发一个 RST，告诉对端这条连接是被中止的而不是正常结束；
                    // 下一轮 reap 看到 Closed 再回收。
                    socket.abort();
                    false
                }
                _ => false,
            };
            if done {
                sockets.remove(orphan.handle);
                signals.remove(&orphan.handle);
                freed_ports.push(orphan.local_port);
            }
            !done
        });
    }

    /// 正在收尾的孤儿 socket 数量（测试与观测用）。
    pub fn orphan_count(&self) -> usize {
        self.inner.lock().orphans.len()
    }

    /// 当前 SocketSet 中的 socket 数量（TCP + UDP）。用于观测与泄漏回归测试：
    /// 稳态下应等于活跃连接数；若持续高于活跃连接数即为孤儿 socket 累积。
    pub fn socket_count(&self) -> usize {
        self.inner.lock().sockets.iter().count()
    }

    fn socket_signals(&self, handle: SocketHandle) -> Arc<SocketSignals> {
        self.inner
            .lock()
            .signals
            .get(&handle)
            .cloned()
            .expect("socket signals must exist while socket is registered")
    }

    /// Poll the network stack, processing packets and updating socket states.
    /// Returns true if there was any activity.
    pub fn poll(&self) -> bool {
        // v0.3.1（Bug #5 (A)）：锁内**只做** smoltcp 状态机推进 +
        // device queue 操作。所有 trace 日志移到锁外（length 已经预先取出）。
        let mut freed_ports = Vec::new();
        let (processed, tx_packets, rx_queue_len) = {
            let mut inner = self.inner.lock();
            let timestamp = Instant::now();

            let (processed, rx_queue_len) = {
                // Destructure to allow split borrows
                let NetStackInner {
                    ref mut interface,
                    ref mut device,
                    ref mut sockets,
                    ref signals,
                    ..
                } = *inner;

                let rx_queue_len = device.rx_queue.len();

                // Poll the interface
                let poll_result = interface.poll(timestamp, device, sockets);
                let processed = poll_result != PollResult::None;

                if processed {
                    notify_ready_sockets(sockets, signals);
                }
                (processed, rx_queue_len)
            };

            Self::reap_orphans(&mut inner, &mut freed_ports);

            // Drain transmitted packets and send through WireGuard
            let tx_packets = inner.device.drain_tx();
            (processed, tx_packets, rx_queue_len)
        }; // <- lock released here

        if !freed_ports.is_empty() {
            let freed = freed_ports.len();
            {
                let mut ports = self.tcp_ports.lock();
                for port in freed_ports {
                    ports.release(port);
                }
            }
            self.tcp_sockets.fetch_sub(freed, Ordering::Relaxed);
            metrics::gauge!("warp_rust_netstack_sockets_active").decrement(freed as f64);
        }

        if rx_queue_len > 0 {
            log::trace!("NetStack poll: {} packets in rx_queue", rx_queue_len);
        }
        if processed {
            log::trace!("NetStack poll processed packets");
        }

        let tx_count = tx_packets.len();

        if tx_count > 0 {
            log::trace!("NetStack poll sending {} packets", tx_count);
        }

        let mut iter = tx_packets.into_iter();
        while let Some(packet) = iter.next() {
            // Log outgoing TCP packets at debug level
            if log::log_enabled!(log::Level::Debug) {
                if let Ok(ip_packet) = Ipv4Packet::new_checked(&packet) {
                    let protocol = ip_packet.next_header();
                    if protocol == smoltcp::wire::IpProtocol::Tcp {
                        if let Ok(tcp_packet) = TcpPacket::new_checked(ip_packet.payload()) {
                            let dst_port = tcp_packet.dst_port();
                            let payload_len = tcp_packet.payload().len();

                            let mut flags = String::new();
                            if tcp_packet.syn() {
                                flags.push_str("SYN ");
                            }
                            if tcp_packet.ack() {
                                flags.push_str("ACK ");
                            }
                            if tcp_packet.fin() {
                                flags.push_str("FIN ");
                            }
                            if tcp_packet.rst() {
                                flags.push_str("RST ");
                            }
                            if tcp_packet.psh() {
                                flags.push_str("PSH ");
                            }

                            log::debug!(
                                "TX: {}:{} [{}] {} bytes",
                                ip_packet.dst_addr(),
                                dst_port,
                                flags.trim(),
                                payload_len
                            );
                        }
                    }
                }
            }

            match self.wg_tx.try_send(packet) {
                Ok(()) => {}
                Err(TrySendError::Full(packet)) => {
                    metrics::counter!("warp_rust_wg_tx_backpressure_total").increment(1);
                    let mut unsent = VecDeque::new();
                    unsent.push_back(packet);
                    unsent.extend(iter);
                    let mut inner = self.inner.lock();
                    inner.device.prepend_tx(unsent);
                    break;
                }
                Err(TrySendError::Closed(_packet)) => {
                    metrics::counter!("warp_rust_wg_tx_dropped_total").increment(1);
                    log::trace!("WG outgoing queue closed, dropping packet");
                    break;
                }
            }
        }

        processed
    }

    /// Push a received packet (from WireGuard) into the network stack.
    pub fn push_rx_packet(&self, packet: BytesMut) {
        // Parse and log TCP packet details for debugging
        if log::log_enabled!(log::Level::Debug) {
            if let Ok(ip_packet) = Ipv4Packet::new_checked(&packet) {
                let protocol = ip_packet.next_header();
                if protocol == smoltcp::wire::IpProtocol::Tcp {
                    if let Ok(tcp_packet) = TcpPacket::new_checked(ip_packet.payload()) {
                        let src_port = tcp_packet.src_port();
                        let payload_len = tcp_packet.payload().len();

                        let mut flags = String::new();
                        if tcp_packet.syn() {
                            flags.push_str("SYN ");
                        }
                        if tcp_packet.ack() {
                            flags.push_str("ACK ");
                        }
                        if tcp_packet.fin() {
                            flags.push_str("FIN ");
                        }
                        if tcp_packet.rst() {
                            flags.push_str("RST ");
                        }
                        if tcp_packet.psh() {
                            flags.push_str("PSH ");
                        }

                        log::debug!(
                            "RX: {}:{} [{}] {} bytes",
                            ip_packet.src_addr(),
                            src_port,
                            flags.trim(),
                            payload_len
                        );
                    }
                }
            }
        }

        let accepted = {
            let mut inner = self.inner.lock();
            inner.device.push_rx(packet)
        };
        if !accepted {
            metrics::counter!("warp_rust_netstack_rx_queue_dropped_total").increment(1);
            log::debug!("netstack RX queue full; dropping packet");
        }
    }

    /// 一次取锁把一批入站包塞进 device 队列，然后唤醒 poll loop。
    fn push_rx_batch(&self, packets: &mut Vec<BytesMut>) {
        if packets.is_empty() {
            return;
        }
        let mut dropped = 0u64;
        {
            let mut inner = self.inner.lock();
            for packet in packets.drain(..) {
                if !inner.device.push_rx(packet) {
                    dropped += 1;
                }
            }
        }
        if dropped > 0 {
            metrics::counter!("warp_rust_netstack_rx_queue_dropped_total").increment(dropped);
        }
        self.kick();
    }

    /// PERF-2 v2（warp-rust fork v0.2.2）：基于 smoltcp `poll_at` 自适应的
    /// 事件驱动 poll loop。
    ///
    /// 之前的实现用 100µs 兜底 tick——idle 时反而比上游 1ms 多 10×（每秒 10k
    /// 次锁竞争）。现在改成：
    /// - 用 `Interface::poll_at(now, sockets)` 问 smoltcp「下次什么时候需要 poll」
    ///   * `Some(t)` → sleep 到 t（重传定时器等）
    ///   * `None`    → 1 秒兜底（理论上可以更长，但留窗口让 kick() 介入）
    /// - rx/read/write 路径 `kick()` 仍能立即唤醒
    ///
    /// 实测：idle 时几乎不耗 CPU；500Mbps 时立即响应（kick 唤醒）。
    pub async fn run_poll_loop(self: &Arc<Self>) -> Result<()> {
        // 各 shard 的缓冲回收错开，不在同一时刻一起扫。
        let stagger = BUFFER_TRIM_INTERVAL.mul_f64(self.index as f64 / self.shard_count as f64);
        let mut next_trim = tokio::time::Instant::now() + BUFFER_TRIM_INTERVAL + stagger;
        loop {
            let sleep_dur = {
                let mut inner = self.inner.lock();
                // 必须与 `poll()` / Interface::new 使用同一时钟域。旧代码从本
                // poll loop 启动时重新以 0 计时，而 `poll()` 用 Instant::now()，
                // 导致 poll_at 计算出的 TCP 重传 deadline 被错误拉长到 1s 兜底。
                let now = Instant::now();
                let NetStackInner {
                    ref mut interface,
                    ref device,
                    ref sockets,
                    ..
                } = *inner;
                if device.has_pending_tx() {
                    Duration::from_millis(1)
                } else {
                    match interface.poll_at(now, sockets) {
                        Some(at) if at > now => {
                            // `at > now` 已经保证差值为正，无需再 max(0)。
                            let ms = (at - now).total_millis();
                            // 限制最长 1 秒，让 kick() 能定期把控制权拿回来
                            Duration::from_millis(ms.min(1000))
                        }
                        Some(_) => Duration::ZERO,
                        None => Duration::from_secs(1),
                    }
                }
            };

            tokio::select! {
                _ = self.poll_notify.notified() => {}
                _ = tokio::time::sleep(sleep_dur) => {}
            }
            self.poll();

            // 上面最长睡 1 秒，所以回收间隔实际落在 2 到 3 秒之间。
            let now = tokio::time::Instant::now();
            if now >= next_trim {
                next_trim = now + BUFFER_TRIM_INTERVAL;
                self.trim_tcp_buffers();
                if self.index == 0 {
                    if let Some(budget) = &self.tcp_buffer_budget {
                        metrics::gauge!("warp_rust_buffer_memory_bytes").set(budget.used() as f64);
                        metrics::counter!("warp_rust_buffer_memory_denied_total")
                            .absolute(budget.denied() as u64);
                    }
                }
            }
        }
    }
}

/// A userspace TCP/IP network stack.
///
/// 由若干 [`Shard`] 组成，见模块顶部 SHARDING 一节。对外 API 与单 stack 时相同。
pub struct NetStack {
    shards: Box<[Arc<Shard>]>,
    wg_tunnel: Arc<WireGuardTunnel>,
}

impl NetStack {
    /// Create a new network stack backed by a WireGuard tunnel.
    pub fn new(wg_tunnel: Arc<WireGuardTunnel>) -> Arc<Self> {
        let count = resolve_shard_count(wg_tunnel.netstack_shards());
        Self::with_orphan_cap(wg_tunnel, orphans_per_shard(count))
    }

    /// 同 [`Self::new`]，但直接指定每个 shard 的孤儿上限。
    fn with_orphan_cap(wg_tunnel: Arc<WireGuardTunnel>, max_orphans: usize) -> Arc<Self> {
        let count = resolve_shard_count(wg_tunnel.netstack_shards());
        let shards: Vec<Arc<Shard>> = (0..count)
            .map(|index| Shard::new(wg_tunnel.clone(), index, count, max_orphans))
            .collect();
        metrics::gauge!("warp_rust_netstack_shards").set(count as f64);
        log::info!(
            "netstack ready: {} shard(s), {} TCP ports per shard, v4={} v6={:?}",
            count,
            shards[0].tcp_ports.lock().capacity(),
            wg_tunnel.tunnel_ip(),
            wg_tunnel.tunnel_ipv6()
        );
        Arc::new(Self {
            shards: shards.into_boxed_slice(),
            wg_tunnel,
        })
    }

    /// shard 数量。
    pub fn shard_count(&self) -> usize {
        self.shards.len()
    }

    /// 唤醒全部 shard 的 poll loop。
    pub fn kick(&self) {
        for shard in self.shards.iter() {
            shard.kick();
        }
    }

    /// 新 TCP 连接落在当前 TCP socket 最少的 shard 上。
    fn pick_tcp_shard(&self) -> Arc<Shard> {
        self.shards
            .iter()
            .min_by_key(|shard| shard.tcp_sockets.load(Ordering::Relaxed))
            .expect("netstack always has at least one shard")
            .clone()
    }

    /// 全部 UDP socket 所在的 shard。
    fn udp_shard(&self) -> &Arc<Shard> {
        &self.shards[0]
    }

    /// 当前全部 shard 的 socket 数量之和（TCP + UDP，含正在收尾的孤儿）。
    pub fn socket_count(&self) -> usize {
        self.shards.iter().map(|shard| shard.socket_count()).sum()
    }

    /// 已被上层关闭、仍在收尾的 TCP socket 数量。
    pub fn orphan_count(&self) -> usize {
        self.shards.iter().map(|shard| shard.orphan_count()).sum()
    }

    /// 全部 TCP socket 的收发缓冲当前实际占用的字节数（测试与观测用）。
    pub fn tcp_buffer_bytes(&self) -> usize {
        self.shards
            .iter()
            .map(|shard| shard.tcp_buffer_bytes())
            .sum()
    }

    /// 立刻做一轮缓冲回收，返回释放的字节数。常规路径由各 shard 的 poll loop
    /// 定时做；这个入口留给测试和没有后台任务的调用方。
    pub fn trim_tcp_buffers(&self) -> usize {
        self.shards
            .iter()
            .map(|shard| shard.trim_tcp_buffers())
            .sum()
    }

    /// 推进全部 shard 一轮。返回是否有任何 shard 处理了报文。
    ///
    /// 常规路径由每个 shard 自己的 poll loop 驱动；这个入口留给测试和没有后台
    /// 任务的调用方。
    pub fn poll(&self) -> bool {
        let mut processed = false;
        for shard in self.shards.iter() {
            processed |= shard.poll();
        }
        processed
    }

    /// Push a received packet (from WireGuard) into the network stack.
    pub fn push_rx_packet(&self, packet: BytesMut) {
        let shard = shard_for_packet(&packet, self.shards.len());
        self.shards[shard].push_rx_packet(packet);
    }

    /// 运行全部 shard 的 poll loop，每个 shard 一个独立 task，可并行跑在不同核上。
    /// 本 future 被 drop / abort 时，`JoinSet` 会连带 abort 全部 shard task。
    pub async fn run_poll_loop(self: &Arc<Self>) -> Result<()> {
        let mut tasks = tokio::task::JoinSet::new();
        for shard in self.shards.iter() {
            let shard = Arc::clone(shard);
            tasks.spawn(async move { shard.run_poll_loop().await });
        }
        while let Some(joined) = tasks.join_next().await {
            match joined {
                Ok(Ok(())) => {}
                Ok(Err(e)) => return Err(e),
                Err(e) => {
                    return Err(Error::TunnelCreation(format!(
                        "netstack shard poll loop failed: {e}"
                    )))
                }
            }
        }
        Ok(())
    }

    /// Run the receive loop that takes packets from WireGuard and feeds them to the stack.
    ///
    /// 成批取包、按 shard 分桶，每个 shard 每批只取一次锁；随后唤醒对应的
    /// poll loop。不在这里直接 poll，让每个 shard 的状态机只被它自己的 loop 推进。
    pub async fn run_rx_loop(self: &Arc<Self>, mut rx: mpsc::Receiver<BytesMut>) -> Result<()> {
        const RX_BATCH: usize = 256;
        let shard_count = self.shards.len();
        let mut batch: Vec<BytesMut> = Vec::with_capacity(RX_BATCH);
        let mut buckets: Vec<Vec<BytesMut>> = (0..shard_count).map(|_| Vec::new()).collect();

        loop {
            if rx.recv_many(&mut batch, RX_BATCH).await == 0 {
                return Ok(());
            }
            for packet in batch.drain(..) {
                buckets[shard_for_packet(&packet, shard_count)].push(packet);
            }
            for (shard, bucket) in self.shards.iter().zip(buckets.iter_mut()) {
                shard.push_rx_batch(bucket);
            }
        }
    }
}

/// A TCP connection through our network stack.
pub struct TcpConnection {
    /// 这条连接所在的 shard。
    shard: Arc<Shard>,
    /// The socket handle for this connection.
    handle: SocketHandle,
    local_port: u16,
    signals: Arc<SocketSignals>,
}

impl TcpConnection {
    /// Create a new TCP connection.
    ///
    /// 取消安全（warp-rust fork：修复「connect 中途失败/取消泄漏 2×tcp_buffer_size
    /// socket buffer」）：`create_tcp_socket()` 会**立即**把携带 rx+tx buffer 的
    /// socket 加入 `SocketSet`。在连接进入 `Established`、`Ok(Self)` 构造成功**之前**
    /// 的任何出口都会留下孤儿 socket：
    ///   - `netstack.connect(handle, addr)?` 提前返回 `Err`（如无 v6 隧道时的
    ///     `Ipv6NotSupported`，或 smoltcp 的 `InvalidState`/`Unaddressable`）；
    ///   - 循环里 `Closed`/`TimeWait`/30s 超时的 `Err` 返回；
    ///   - 等待 socket signal 时被上层取消——happy-eyeballs 败者 future 被
    ///     `select!` drop、健康探针 `timeout()` 到期 drop 等。
    ///
    /// `TcpConnection::Drop` 只在对象构造成功后才存在，救不了上述路径。
    ///
    /// 用一个栈上 RAII guard 兜底：未 disarm 时其 `Drop` 调 `remove_socket`。guard
    /// 是本 future 的局部变量，future 在任意 `.await` 点被 drop 时它必然运行，故对
    /// 所有取消点都安全。仅在返回 `Ok(Self)` 前 disarm，把 socket 所有权交还给
    /// `TcpConnection::Drop`。取消时 socket 处于 `SynSent`（本端 client + ephemeral
    /// 端口），直接 remove 即可，无需 close()+poll() 发 FIN（远端自行清理半开连接）。
    pub async fn connect(netstack: Arc<NetStack>, addr: SocketAddr) -> Result<Self> {
        // connect 成功前兜底回收 socket 的 RAII guard（见上方文档）。
        struct SocketGuard {
            shard: Arc<Shard>,
            handle: SocketHandle,
            local_port: Option<u16>,
            armed: bool,
        }
        impl Drop for SocketGuard {
            fn drop(&mut self) {
                if self.armed {
                    self.shard.remove_tcp_socket(self.handle, self.local_port);
                }
            }
        }

        // 新连接落在最空的 shard 上；此后它的全部读写只争这个 shard 的锁。
        let shard = netstack.pick_tcp_shard();
        let handle = shard.create_tcp_socket();
        let signals = shard.socket_signals(handle);
        let mut guard = SocketGuard {
            shard: Arc::clone(&shard),
            handle,
            local_port: None,
            armed: true,
        };

        let local_port = shard.connect(handle, addr)?; // Err → guard.drop → remove
        guard.local_port = Some(local_port);
        // 立即叫 poll loop 把 SYN 发出去
        shard.kick();

        let deadline = tokio::time::Instant::now() + Duration::from_secs(30);

        loop {
            // 先把 waiter 注册进 Notify 队列，再检查 socket 状态，消除
            // check→wait 之间的丢通知窗口；无需旧版每 1ms 忙轮询兜底。
            let notified = signals.connect.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            let state = shard.socket_state(handle);
            if state == TcpState::Established {
                guard.armed = false; // 交棒给 TcpConnection::Drop
                log::debug!("TCP connection established to {}", addr);
                return Ok(Self {
                    shard: Arc::clone(&shard),
                    handle,
                    local_port,
                    signals: Arc::clone(&signals),
                });
            }
            if state == TcpState::Closed || state == TcpState::TimeWait {
                // guard.drop → remove
                return Err(Error::TcpConnect {
                    addr,
                    message: format!("Connection failed (state: {:?})", state),
                });
            }
            if tokio::time::Instant::now() >= deadline {
                return Err(Error::TcpTimeout); // guard.drop → remove
            }
            tokio::select! {
                _ = notified.as_mut() => {}
                _ = tokio::time::sleep_until(deadline) => {
                    return Err(Error::TcpTimeout); // guard.drop → remove
                }
            }
        }
    }

    /// Read data from the connection.
    pub async fn read(&self, buf: &mut [u8]) -> Result<usize> {
        // v0.3.0：无硬超时（由上层 idle_timeout 控制），并用 poll loop 的
        // state_notify 唤醒，避免每条连接 100µs 忙轮询抢同一把 netstack 锁。
        //
        // v0.3.1（Bug #5 (A)）：用 `recv_with_state` 把 can_recv + recv +
        // may_recv 合成单次取锁。原版每轮要进出锁 2-3 次，对高并发场景
        // 是显著的争用。
        loop {
            let notified = self.signals.read.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            let (n, may_recv) = self.shard.recv_with_state(self.handle, buf)?;
            if n > 0 {
                return Ok(n);
            }
            if !may_recv {
                return Ok(0); // 对端关闭
            }
            notified.await;
        }
    }

    /// 等到 [`Self::try_recv`] 会立刻有结果：有数据可读，或者对端已经关闭。
    ///
    /// 配合 `try_recv` 使用，调用方可以等到真有数据时才去准备读缓冲，空闲连接
    /// 不必一直占着一块。
    pub async fn readable(&self) {
        loop {
            let notified = self.signals.read.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.shard.recv_ready(self.handle) {
                return;
            }
            notified.await;
        }
    }

    /// Write data to the connection.
    pub async fn write(&self, data: &[u8]) -> Result<usize> {
        let mut written = 0;

        // v0.3.1（Bug #5 (A)）：`send_with_state` 把 can_send + send +
        // may_send 合成单次取锁；写出非零字节后再叫一次 `kick()`（在锁外）
        // 让 poll loop 立即把包发出去。
        while written < data.len() {
            let notified = self.signals.write.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            let (n, may_send) = self.shard.send_with_state(self.handle, &data[written..])?;
            if n > 0 {
                written += n;
                self.shard.kick();
                continue;
            }
            if !may_send {
                return Err(Error::ConnectionClosed);
            }
            // tx_buffer 满或暂时不可发送：等状态通知
            notified.await;
        }
        Ok(written)
    }

    /// Write all data to the connection.
    pub async fn write_all(&self, data: &[u8]) -> Result<()> {
        let n = self.write(data).await?;
        if n != data.len() {
            return Err(Error::ShortWrite {
                written: n,
                expected: data.len(),
            });
        }
        Ok(())
    }

    /// Shutdown the connection (half-close: 发 FIN，仍可继续接收).
    pub fn shutdown(&self) {
        self.shard.close(self.handle);
        self.shard.kick();
    }

    /// 立即中止连接：丢弃未发送的数据并向对端发 RST。
    ///
    /// 用于「这条连接已经没救」的场景（隧道代际被强制退休、relay 出错）。
    /// drop 一条被 abort 的连接不会进入 linger。
    pub fn abort(&self) {
        self.shard.abort(self.handle);
        self.shard.kick();
    }

    /// Get the socket handle.
    pub fn handle(&self) -> SocketHandle {
        self.handle
    }

    /// 本地临时端口。
    pub fn local_port(&self) -> u16 {
        self.local_port
    }

    /// 这条连接所在 shard 的编号。
    pub fn shard_index(&self) -> usize {
        self.shard.index
    }

    /// 手动推进这条连接所在的 shard 一轮（没有后台 poll loop 的调用方使用）。
    pub fn poll_stack(&self) -> bool {
        self.shard.poll()
    }

    /// 非阻塞读：没有数据时返回 `Ok(0)`，需结合 [`Self::may_recv`] 判断是否 EOF。
    pub fn try_recv(&self, buf: &mut [u8]) -> Result<usize> {
        self.shard.recv_with_state(self.handle, buf).map(|(n, _)| n)
    }

    /// 非阻塞写：返回实际写入发送缓冲的字节数（缓冲满时为 0）。
    pub fn try_send(&self, data: &[u8]) -> Result<usize> {
        self.shard
            .send_with_state(self.handle, data)
            .map(|(n, _)| n)
    }

    /// 对端是否还可能发来数据。
    pub fn may_recv(&self) -> bool {
        self.shard.may_recv(self.handle)
    }

    /// 本端是否还能发送数据。
    pub fn may_send(&self) -> bool {
        self.shard.may_send(self.handle)
    }
}

impl Drop for TcpConnection {
    fn drop(&mut self) {
        // 发起关闭并把 socket 交给 poll loop 收尾（见模块顶部「连接关闭」一节）。
        // 历史上这里是 close() → 整表 poll() → 立刻 remove_socket()：既在调用方
        // 线程上持锁跑 O(N) 的 poll，又会把对端窗口尚未放行的数据随 socket 丢掉。
        self.shard.release_tcp(self.handle, self.local_port);
    }
}

// =============================================================================
// UDP 支持 —— 由 warp-rust fork 追加。
// =============================================================================
//
// `UdpHandle` 是 netstack 内的一个用户态 UDP socket。它绑定到 tunnel IP 上
// 由调用方指定的本地端口（传 0 表示 ephemeral），可以向任意 IPv4 目标收发
// 数据报。

/// 每个 UDP socket 的缓冲容量：32 个槽 × 1500 字节，足够支撑交互式
/// DNS/QUIC 流量同时不会让内存膨胀
const UDP_PKT_SLOTS: usize = 32;
const UDP_PAYLOAD_BYTES: usize = 1500 * UDP_PKT_SLOTS;
/// 单个 association 等待 smoltcp UDP TX buffer 腾出空间的总时限。
///
/// 正常 poll loop 会在一次事件循环内排空 socket；200ms 给突发流量足够的回压
/// 窗口，同时避免坏隧道让单个 SOCKS5 UDP association 无限卡住。
const UDP_SEND_WAIT_TIMEOUT: Duration = Duration::from_millis(200);
const IPV4_HEADER_BYTES: usize = 20;
const IPV6_HEADER_BYTES: usize = 40;
const UDP_HEADER_BYTES: usize = 8;
/// 一个需要分片的报文最多允许占用多少轮 `Interface::poll` 把分片推完。
///
/// 8164 字节的上限在 MTU 1280 下最多 7 片，一次 `poll()` 通常能吐 2 片，32 轮
/// 留了充足余量。真正跑满只可能是 device queue 被 WireGuard 侧长期打满。
const MAX_FRAGMENT_FLUSH_ROUNDS: usize = 32;

/// 把一个刚入队的、需要 IP 分片的报文的**全部**分片推进 device queue。
///
/// 必须在 `NetStackInner` 的同一个临界区内完成：smoltcp 的 `Fragmenter` 是每个
/// `Interface` **唯一一份**（`iface::fragmentation::Fragmenter`），而 `dispatch_ip`
/// 在开始一个新的分片序列时会无条件覆写 `packet_len / sent_bytes / buffer`，
/// 没有任何 in-flight 保护。一旦在分片途中释放锁，另一个大报文就能通过
/// `socket_egress` 抢先进入 `dispatch_ip` 并把前一个报文的剩余分片彻底冲掉——
/// 线路上只留下没有末片的半截数据，对端占着重组槽直到超时，而两次
/// `send_slice` 都返回了 `Ok(())`。
///
/// 收敛判据用「末片出现」（`more_frags == 0 && frag_offset > 0`）；这是精确的，
/// 不受其它 socket 的出站包干扰。`poll_at` 兜住「实际没触发分片」的边界情况：
/// 它在 fragmenter 非空时优先返回 `Instant::from_millis(0)`，所以只要它不再
/// 返回 0，fragmenter 一定是空的。
///
/// 降级行为：真的跑满 `MAX_FRAGMENT_FLUSH_ROUNDS`（意味着 device queue 被
/// WireGuard 出口长期打满）时返回错误让调用方计数并丢弃。此时已经吐出的前几片
/// 仍会随 poll loop 发出去，对端会因重组超时把它们丢掉——这里刻意不去
/// `truncate` tx_queue，因为那几轮 poll 里同时可能产生其它 socket 的正常报文，
/// 误删它们的代价比让对端超时更高。
fn flush_pending_fragments(
    interface: &mut Interface,
    device: &mut VirtualDevice,
    sockets: &mut SocketSet<'static>,
    signals: &HashMap<SocketHandle, Arc<SocketSignals>>,
) -> Result<()> {
    let start = device.tx_queue.len();
    for _ in 0..MAX_FRAGMENT_FLUSH_ROUNDS {
        let timestamp = Instant::now();
        if interface.poll(timestamp, device, sockets) != PollResult::None {
            // 这几轮 poll 也会消化 ingress；不在这里唤醒的话，poll loop 之后会
            // 拿到 PollResult::None 而跳过唤醒，读者被无谓地拖到下一次事件。
            notify_ready_sockets(sockets, signals);
        }

        let flushed = device.tx_queue.iter().skip(start).any(|bytes| {
            Ipv4Packet::new_checked(bytes.as_ref())
                .map(|packet| !packet.more_frags() && packet.frag_offset() > 0)
                .unwrap_or(false)
        });
        if flushed {
            return Ok(());
        }
        // 报文最终没有触发分片（例如长度恰好等于单片容量）时不会有末片，
        // 此时 fragmenter 本来就是空的，poll_at 会给出确定的收敛信号。
        if interface.poll_at(timestamp, sockets) != Some(Instant::from_millis(0)) {
            return Ok(());
        }
    }
    Err(Error::UdpFragmentFlush(MAX_FRAGMENT_FLUSH_ROUNDS))
}

impl Shard {
    /// 创建一个绑定到 `(tunnel_ip, local_port)` 的 UDP socket。传 `0` 让实现
    /// 从 ephemeral 范围（49152-65535）随机分配一个端口。
    /// v0.2.0：`prefer_v6 = true` 时优先绑 IPv6 tunnel address（如果可用）。
    fn create_udp_socket(self: &Arc<Self>, local_port: u16) -> Result<UdpHandle> {
        self.create_udp_socket_with(local_port, false)
    }

    /// v0.2.0：可指定 v4 / v6 binding。
    fn create_udp_socket_with(
        self: &Arc<Self>,
        local_port: u16,
        prefer_v6: bool,
    ) -> Result<UdpHandle> {
        let (port, allocated_port) = if local_port == 0 {
            (self.allocate_udp_port()?, true)
        } else {
            (local_port, false)
        };

        // PERF（warp-rust fork v0.3.1，Bug #5 (A)）：buffer alloc 留在锁外，
        // 锁内只做 `bind` + `sockets.add` 这两个 smoltcp state machine 操作。
        // UDP payload buffer 是 1500 × 32 = 48KB × 2，比 TCP 的 1MB×2 小得多，
        // 但同一规则照旧 —— 不在锁内做任何 alloc。
        let rx_buffer = UdpPacketBuffer::new(
            vec![UdpPacketMetadata::EMPTY; UDP_PKT_SLOTS],
            vec![0u8; UDP_PAYLOAD_BYTES],
        );
        let tx_buffer = UdpPacketBuffer::new(
            vec![UdpPacketMetadata::EMPTY; UDP_PKT_SLOTS],
            vec![0u8; UDP_PAYLOAD_BYTES],
        );
        let mut socket = UdpSocket::new(rx_buffer, tx_buffer);

        let (addr, log_str) = if prefer_v6 {
            if let Some(v6) = self.wg_tunnel.tunnel_ipv6() {
                let seg = v6.segments();
                (
                    IpAddress::Ipv6(Ipv6Address::new(
                        seg[0], seg[1], seg[2], seg[3], seg[4], seg[5], seg[6], seg[7],
                    )),
                    format!("[{}]", v6),
                )
            } else {
                let v4 = self.wg_tunnel.tunnel_ip();
                let oct = v4.octets();
                (
                    IpAddress::v4(oct[0], oct[1], oct[2], oct[3]),
                    v4.to_string(),
                )
            }
        } else {
            let v4 = self.wg_tunnel.tunnel_ip();
            let oct = v4.octets();
            (
                IpAddress::v4(oct[0], oct[1], oct[2], oct[3]),
                v4.to_string(),
            )
        };

        let listen = IpListenEndpoint {
            addr: Some(addr),
            port,
        };

        // bind 只改 socket 自身状态，无需 SocketSet，可以在锁外做。
        if let Err(e) = socket.bind(listen) {
            if allocated_port {
                self.release_udp_port(port);
            }
            return Err(Error::TcpConnectGeneric(format!("UDP bind failed: {}", e)));
        }

        // 锁内：仅做 slab 插入。
        let signals = Arc::new(SocketSignals::default());
        let handle = {
            let mut inner = self.inner.lock();
            let handle = inner.sockets.add(socket);
            inner.signals.insert(handle, signals.clone());
            handle
        };
        // 与 remove_socket 的 decrement 配对，见 `warp_rust_netstack_sockets_active`。
        metrics::gauge!("warp_rust_netstack_sockets_active").increment(1.0);
        log::debug!("UDP socket bound to {}:{}", log_str, port);

        Ok(UdpHandle {
            shard: Arc::clone(self),
            handle,
            local_port: port,
            allocated_port,
            signals,
        })
    }

    /// 通过 `handle` 向 `dest` 发送一个 UDP 数据报。Ok 表示 smoltcp 已经接收
    /// 净荷；后续由 netstack 的 poll 循环把它真正发出去。
    /// v0.2.0：支持 v4 与 v6 目标。
    pub fn udp_send_to(
        &self,
        handle: SocketHandle,
        payload: &[u8],
        dest: SocketAddr,
    ) -> Result<()> {
        let endpoint = match dest {
            SocketAddr::V4(v4) => {
                let oct = v4.ip().octets();
                IpEndpoint::new(IpAddress::v4(oct[0], oct[1], oct[2], oct[3]), v4.port())
            }
            SocketAddr::V6(v6) => {
                let seg = v6.ip().segments();
                IpEndpoint::new(
                    IpAddress::Ipv6(Ipv6Address::new(
                        seg[0], seg[1], seg[2], seg[3], seg[4], seg[5], seg[6], seg[7],
                    )),
                    v6.port(),
                )
            }
        };
        // smoltcp 只对 IPv4 做出站分片；判据与 `dispatch_ip` 里的
        // `total_ip_len > mtu` 保持一致。
        let needs_fragmentation = dest.is_ipv4()
            && payload.len() + IPV4_HEADER_BYTES + UDP_HEADER_BYTES > self.wg_tunnel.mtu() as usize;

        let mut inner = self.inner.lock();
        let NetStackInner {
            ref mut interface,
            ref mut device,
            ref mut sockets,
            ref signals,
            ..
        } = *inner;
        let socket = sockets.get_mut::<UdpSocket>(handle);
        match socket.send_slice(payload, endpoint) {
            Ok(()) => {}
            Err(UdpSendError::BufferFull) => return Err(Error::UdpSendBufferFull),
            Err(UdpSendError::Unaddressable) => {
                return Err(Error::UdpSend(format!("unaddressable destination {dest}")))
            }
        }

        if needs_fragmentation {
            flush_pending_fragments(interface, device, sockets, signals)?;
        }
        Ok(())
    }

    /// 尝试从 `handle` 取出一个数据报。当前没有数据时返回 `Ok(None)`，
    /// 调用方需要稍后重试。v0.2.0：返回的源地址支持 v4/v6。
    pub fn udp_try_recv(
        &self,
        handle: SocketHandle,
        buf: &mut [u8],
    ) -> Result<Option<(usize, SocketAddr)>> {
        let mut inner = self.inner.lock();
        let socket = inner.sockets.get_mut::<UdpSocket>(handle);
        if !socket.can_recv() {
            return Ok(None);
        }
        let (n, meta) = socket
            .recv_slice(buf)
            .map_err(|e| Error::UdpRecv(e.to_string()))?;
        let src = match meta.endpoint.addr {
            IpAddress::Ipv4(a) => SocketAddr::V4(SocketAddrV4::new(
                Ipv4Addr::new(a.octets()[0], a.octets()[1], a.octets()[2], a.octets()[3]),
                meta.endpoint.port,
            )),
            IpAddress::Ipv6(a) => {
                let oct = a.octets();
                let v6 = Ipv6Addr::new(
                    u16::from_be_bytes([oct[0], oct[1]]),
                    u16::from_be_bytes([oct[2], oct[3]]),
                    u16::from_be_bytes([oct[4], oct[5]]),
                    u16::from_be_bytes([oct[6], oct[7]]),
                    u16::from_be_bytes([oct[8], oct[9]]),
                    u16::from_be_bytes([oct[10], oct[11]]),
                    u16::from_be_bytes([oct[12], oct[13]]),
                    u16::from_be_bytes([oct[14], oct[15]]),
                );
                SocketAddr::V6(SocketAddrV6::new(v6, meta.endpoint.port, 0, 0))
            }
        };
        Ok(Some((n, src)))
    }
}

/// 一个跑在 netstack 内部的用户态 UDP socket。Drop 时释放底层的 smoltcp socket。
pub struct UdpHandle {
    shard: Arc<Shard>,
    handle: SocketHandle,
    local_port: u16,
    allocated_port: bool,
    signals: Arc<SocketSignals>,
}

impl UdpHandle {
    /// 当前 socket 绑定在 tunnel 接口上的本地端口
    pub fn local_port(&self) -> u16 {
        self.local_port
    }

    fn max_payload_for(&self, dest: SocketAddr) -> usize {
        let mtu = self.shard.wg_tunnel.mtu() as usize;
        match dest {
            // IPv4 可由 smoltcp 分片；显式受 8KiB fragmenter 限制，避免超限时
            // smoltcp 只写 debug 后静默返回 Ok。
            SocketAddr::V4(_) => smoltcp::config::FRAGMENTATION_BUFFER_SIZE
                .saturating_sub(IPV4_HEADER_BYTES + UDP_HEADER_BYTES),
            // smoltcp 0.14 不做 IPv6 出站分片，因此必须限制为一枚内层 IPv6 包。
            SocketAddr::V6(_) => mtu.saturating_sub(IPV6_HEADER_BYTES + UDP_HEADER_BYTES),
        }
    }

    /// 发送一个数据报。TX buffer 满时等待本 socket 的可写通知并有限重试；
    /// 只有总 deadline 到期才向调用方报告丢包。
    pub async fn send_to(&self, payload: &[u8], dest: SocketAddr) -> Result<()> {
        let max = self.max_payload_for(dest);
        if payload.len() > max {
            metrics::counter!(
                "warp_rust_udp_tx_dropped_total",
                "reason" => "packet_too_large"
            )
            .increment(1);
            return Err(Error::UdpPacketTooLarge {
                family: if dest.is_ipv4() { "ipv4" } else { "ipv6" },
                size: payload.len(),
                max,
            });
        }

        let deadline = tokio::time::Instant::now() + UDP_SEND_WAIT_TIMEOUT;
        let mut was_full = false;
        loop {
            // 先注册通知再检查状态，避免 poll loop 恰好在 BufferFull 判断和
            // await 之间腾出空间而产生 lost wakeup。
            let notified = self.signals.udp_write.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();

            match self.shard.udp_send_to(self.handle, payload, dest) {
                Ok(()) => {
                    self.shard.kick();
                    if was_full {
                        metrics::counter!("warp_rust_udp_tx_recovered_total").increment(1);
                    }
                    return Ok(());
                }
                Err(Error::UdpSendBufferFull) => {
                    // 每个**报文**只记一次，而不是每次重试都记：recovered 和
                    // dropped 都是按报文计数的，三者同量纲后
                    // `recovered / buffer_full` 才是可用的恢复率 SLI。
                    if !was_full {
                        was_full = true;
                        metrics::counter!("warp_rust_udp_tx_buffer_full_total").increment(1);
                    }
                    self.shard.kick();
                }
                Err(e) => {
                    // 分片 flush 失败单独归因：它意味着 WireGuard 出口长期打满，
                    // 与「目标不可寻址」这类 send_error 是完全不同的运维信号。
                    let reason = if matches!(e, Error::UdpFragmentFlush(_)) {
                        "fragment_flush"
                    } else {
                        "send_error"
                    };
                    metrics::counter!("warp_rust_udp_tx_dropped_total", "reason" => reason)
                        .increment(1);
                    return Err(e);
                }
            }

            let now = tokio::time::Instant::now();
            if now >= deadline {
                metrics::counter!(
                    "warp_rust_udp_tx_dropped_total",
                    "reason" => "buffer_timeout"
                )
                .increment(1);
                return Err(Error::UdpSendTimeout(UDP_SEND_WAIT_TIMEOUT));
            }
            tokio::select! {
                _ = &mut notified => {}
                _ = tokio::time::sleep_until(deadline) => {
                    // 下一轮再尝试一次；若空间已经腾出则成功，否则按 deadline 丢弃。
                }
            }
        }
    }

    /// 接收一个数据报。最多等待 `timeout`；超时返回 `Err(ReadTimeout)`。
    /// v0.3.x：与 TCP read 对齐 —— 不再 1ms 忙轮询，也不在 hot path 主动
    /// `poll()`（会跟 poll loop 抢 inner 锁）。改成先 try_recv，无数据时挂
    /// 在本 UDP socket 的 signal 上等 poll loop 唤醒；用一个总 deadline 控制超时。
    /// v0.2.0：返回 SocketAddr（v4/v6）。
    pub async fn recv_from(
        &self,
        buf: &mut [u8],
        timeout: Duration,
    ) -> Result<(usize, SocketAddr)> {
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            let notified = self.signals.udp_read.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if let Some(got) = self.shard.udp_try_recv(self.handle, buf)? {
                return Ok(got);
            }
            let now = tokio::time::Instant::now();
            if now >= deadline {
                return Err(Error::ReadTimeout);
            }
            // 等到 poll loop 处理过该 socket 的 rx，或到 deadline 为止。
            tokio::select! {
                _ = &mut notified => {}
                _ = tokio::time::sleep_until(deadline) => {
                    // 让出后下一轮 try_recv + 再判 deadline，避免 sleep 与
                    // 通知 race 时直接 ReadTimeout 漏一次数据。
                }
            }
        }
    }
}

impl Drop for UdpHandle {
    fn drop(&mut self) {
        self.shard.remove_socket(self.handle);
        if self.allocated_port {
            self.shard.release_udp_port(self.local_port);
        }
        self.shard.kick();
    }
}

impl NetStack {
    /// 创建一个绑定到 `(tunnel_ip, local_port)` 的 UDP socket。传 `0` 让实现
    /// 从 ephemeral 范围分配一个端口。
    pub fn create_udp_socket(self: &Arc<Self>, local_port: u16) -> Result<UdpHandle> {
        self.udp_shard().create_udp_socket(local_port)
    }

    /// v0.2.0：`prefer_v6 = true` 时优先绑 IPv6 tunnel address（如果可用）。
    pub fn create_udp_socket_with(
        self: &Arc<Self>,
        local_port: u16,
        prefer_v6: bool,
    ) -> Result<UdpHandle> {
        self.udp_shard()
            .create_udp_socket_with(local_port, prefer_v6)
    }

    /// 隧道内地址等信息来自这条 WireGuard 隧道。
    pub fn wg_tunnel(&self) -> &Arc<WireGuardTunnel> {
        &self.wg_tunnel
    }
}

#[cfg(test)]
mod connect_leak_tests {
    //! 回归测试：`TcpConnection::connect` 在「成功 Established 之前」的失败/取消
    //! 路径上必须把已分配的 socket 从 SocketSet 移除，否则每次泄漏
    //! `2 × tcp_buffer_size`。这些测试无需真实 WARP peer：只构造 tunnel + netstack
    //! （不跑后台 poll loop），让 connect 卡在 SynSent / 早退，再用 `socket_count()`
    //! 断言无残留。
    use super::*;
    use crate::wireguard::{WireGuardConfig, WireGuardTunnel};
    use smoltcp::wire::Ipv6Packet;
    use std::net::{Ipv4Addr, Ipv6Addr};

    async fn test_netstack_and_tunnel(
        tunnel_ipv6: Option<Ipv6Addr>,
    ) -> (Arc<NetStack>, Arc<WireGuardTunnel>) {
        test_netstack_with_shards(tunnel_ipv6, 2).await
    }

    async fn test_netstack_with_shards(
        tunnel_ipv6: Option<Ipv6Addr>,
        shards: usize,
    ) -> (Arc<NetStack>, Arc<WireGuardTunnel>) {
        // 测试用小 buffer
        test_netstack_with_buffers(tunnel_ipv6, shards, 4096, None).await
    }

    async fn test_netstack_with_buffers(
        tunnel_ipv6: Option<Ipv6Addr>,
        shards: usize,
        tcp_buffer_size: usize,
        tcp_buffer_budget: Option<BufferBudget>,
    ) -> (Arc<NetStack>, Arc<WireGuardTunnel>) {
        let config = WireGuardConfig {
            private_key: [7u8; 32],
            peer_public_key: [9u8; 32],
            peer_endpoint: "127.0.0.1:51820".parse().unwrap(),
            peer_endpoint_candidates: vec!["127.0.0.1:51820".parse().unwrap()],
            tunnel_ip: Ipv4Addr::new(10, 0, 0, 2),
            tunnel_ipv6,
            preshared_key: None,
            keepalive_seconds: None,
            mtu: Some(1280),
            tcp_buffer_size: Some(tcp_buffer_size),
            reserved: None,
            netstack_shards: Some(shards),
            tcp_buffer_budget,
        };
        let wg = WireGuardTunnel::new(config)
            .await
            .expect("construct wg tunnel for test");
        (NetStack::new(wg.clone()), wg)
    }

    async fn test_netstack_with_v6(tunnel_ipv6: Option<Ipv6Addr>) -> Arc<NetStack> {
        test_netstack_and_tunnel(tunnel_ipv6).await.0
    }

    async fn test_netstack() -> Arc<NetStack> {
        test_netstack_with_v6(None).await
    }

    /// 路径 A：向无 v6 隧道拨 v6 目标 → `netstack.connect` 经 `?` 返回
    /// `Ipv6NotSupported`；guard 必须移除已 create 的 socket。
    #[tokio::test]
    async fn connect_ipv6_without_tunnel_v6_does_not_leak_socket() {
        let ns = test_netstack().await;
        assert_eq!(ns.socket_count(), 0);

        let v6: SocketAddr = "[2606:4700:4700::1111]:443".parse().unwrap();
        let r = TcpConnection::connect(ns.clone(), v6).await;
        assert!(r.is_err(), "v6 dial on v4-only tunnel must fail");
        assert_eq!(
            ns.socket_count(),
            0,
            "guard 必须在 `?` 早退路径(A)上移除 socket"
        );
    }

    /// 路径 B：connect future 在 `wait_for_activity().await` 处被取消（模拟
    /// happy-eyeballs 败者 / 探针 timeout 被 drop）→ guard 必须移除 socket。
    #[tokio::test]
    async fn connect_cancellation_does_not_leak_socket() {
        let ns = test_netstack().await;
        assert_eq!(ns.socket_count(), 0);

        let ns2 = ns.clone();
        let task = tokio::spawn(async move {
            // 无 peer + 无 poll loop → 永停在 SynSent，connect 卡在 wait_for_activity
            let v4: SocketAddr = "10.0.0.1:80".parse().unwrap();
            let _ = TcpConnection::connect(ns2, v4).await;
        });

        // 给它时间分配 socket 并 park
        tokio::time::sleep(Duration::from_millis(80)).await;
        assert_eq!(ns.socket_count(), 1, "connect 进行中应已分配 socket");

        // 取消（drop future）→ guard.drop 必须 remove_socket
        task.abort();
        let _ = task.await;
        assert_eq!(ns.socket_count(), 0, "guard 必须在取消路径(B)上移除 socket");
    }

    /// 正常成功路径不受影响：guard disarm 后由 `TcpConnection::Drop` 接管，
    /// 且不会 double-remove（重复 remove 会 panic）。这里只能验证早退/取消，
    /// Established 需真实 peer，故用 UdpHandle 的对称路径间接覆盖 remove 计数正确。
    #[tokio::test]
    async fn udp_handle_drop_removes_socket() {
        let ns = test_netstack().await;
        assert_eq!(ns.socket_count(), 0);
        {
            let _udp = ns.create_udp_socket(0).expect("bind udp");
            assert_eq!(ns.socket_count(), 1);
        }
        assert_eq!(ns.socket_count(), 0, "UdpHandle::Drop 必须移除 socket");
    }

    #[tokio::test]
    async fn udp_payload_boundaries_are_explicit_for_ipv4_and_ipv6() {
        let (ns, wg) = test_netstack_and_tunnel(Some("fd00::2".parse().unwrap())).await;
        let v4 = ns.create_udp_socket(0).expect("bind v4 udp");
        let v6 = ns.create_udp_socket_with(0, true).expect("bind v6 udp");
        let dst_v4 = SocketAddr::new("1.1.1.1".parse().unwrap(), v4.local_port());
        let dst_v6: SocketAddr = "[2606:4700:4700::1111]:53".parse().unwrap();

        assert_eq!(v4.max_payload_for(dst_v4), 8192 - 20 - 8);
        assert_eq!(v6.max_payload_for(dst_v6), 1280 - 40 - 8);

        for size in [1232usize, 1252, 1500, 4096] {
            v4.send_to(&vec![0u8; size], dst_v4)
                .await
                .unwrap_or_else(|e| panic!("IPv4 payload {size} should be accepted: {e}"));
            // 推进 interface 并直接检查送入 WireGuard 的内层 IP 包：大包必须
            // 真正产出连续 fragments，而不是 send_to 返回成功后静默消失。
            for _ in 0..8 {
                ns.poll();
            }
            let mut emitted = Vec::new();
            while let Some(packet) = wg.try_take_outgoing_packet().await {
                emitted.push(packet);
            }
            assert!(!emitted.is_empty(), "IPv4 payload {size} was silently lost");
            assert_eq!(
                emitted.len() > 1,
                size > 1252,
                "unexpected fragmentation count for payload {size}: {}",
                emitted.len()
            );
            let mut next_offset = 0usize;
            for (index, bytes) in emitted.iter().enumerate() {
                let packet = Ipv4Packet::new_checked(bytes.as_ref()).expect("valid IPv4 fragment");
                assert_eq!(packet.frag_offset() as usize, next_offset);
                next_offset += packet.payload().len();
                assert_eq!(
                    packet.more_frags(),
                    index + 1 < emitted.len(),
                    "invalid more-fragments flag for payload {size}"
                );
            }
            assert_eq!(next_offset, size + UDP_HEADER_BYTES);

            // 把 fragments 的 IP 方向反转后喂回同一 netstack，验证重组后的
            // UDP payload 长度与内容完整。两端 UDP port 相同、IP 地址仅互换，
            // 因此原 UDP pseudo-header checksum 仍然有效。
            for bytes in &mut emitted {
                let mut packet =
                    Ipv4Packet::new_checked(bytes.as_mut()).expect("mutable IPv4 fragment");
                packet.set_src_addr(Ipv4Address::new(1, 1, 1, 1));
                packet.set_dst_addr(Ipv4Address::new(10, 0, 0, 2));
                packet.fill_checksum();
            }
            for bytes in emitted {
                ns.push_rx_packet(bytes);
            }
            for _ in 0..8 {
                ns.poll();
            }
            let mut received = vec![0xff; size + 32];
            let (received_len, source) = v4
                .recv_from(&mut received, Duration::from_millis(20))
                .await
                .unwrap_or_else(|e| panic!("IPv4 payload {size} did not reassemble: {e}"));
            assert_eq!(received_len, size);
            assert_eq!(source.ip(), dst_v4.ip());
            assert_eq!(&received[..received_len], vec![0u8; size]);
        }

        v6.send_to(&vec![0u8; 1232], dst_v6)
            .await
            .expect("IPv6 payload at MTU boundary should be accepted");
        ns.poll();
        let emitted_v6 = wg
            .try_take_outgoing_packet()
            .await
            .expect("IPv6 payload at MTU boundary must reach WireGuard");
        let emitted_v6 =
            Ipv6Packet::new_checked(emitted_v6.as_ref()).expect("valid emitted IPv6 packet");
        assert_eq!(emitted_v6.payload_len(), 1232 + UDP_HEADER_BYTES as u16);
        assert_eq!(emitted_v6.total_len(), 1280);
        assert!(wg.try_take_outgoing_packet().await.is_none());

        let err = v6
            .send_to(&vec![0u8; 1252], dst_v6)
            .await
            .expect_err("oversized IPv6 UDP must be rejected explicitly");
        assert!(matches!(
            err,
            Error::UdpPacketTooLarge {
                family: "ipv6",
                size: 1252,
                max: 1232
            }
        ));
    }

    #[tokio::test]
    async fn udp_buffer_full_waits_and_recovers_after_poll() {
        let ns = test_netstack().await;
        let udp = Arc::new(ns.create_udp_socket(0).expect("bind udp"));
        let dst: SocketAddr = "1.1.1.1:53".parse().unwrap();

        // 不启动 poll loop，先占满 32 个 metadata slot。
        for _ in 0..UDP_PKT_SLOTS {
            udp.send_to(&[1u8], dst).await.expect("fill UDP TX queue");
        }

        let pending = {
            let udp = udp.clone();
            tokio::spawn(async move { udp.send_to(&[2u8], dst).await })
        };
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(
            !pending.is_finished(),
            "full queue should apply backpressure"
        );

        ns.poll();
        pending
            .await
            .expect("send task join")
            .expect("send should recover after writable notification");
    }

    #[tokio::test]
    async fn udp_buffer_full_reports_udp_timeout_not_tcp_error() {
        let ns = test_netstack().await;
        let udp = ns.create_udp_socket(0).expect("bind udp");
        let dst: SocketAddr = "1.1.1.1:53".parse().unwrap();

        for _ in 0..UDP_PKT_SLOTS {
            udp.send_to(&[1u8], dst).await.expect("fill UDP TX queue");
        }
        let err = udp
            .send_to(&[2u8], dst)
            .await
            .expect_err("queue without poll must time out");
        assert!(matches!(err, Error::UdpSendTimeout(d) if d == UDP_SEND_WAIT_TIMEOUT));
        assert!(!err.to_string().contains("TCP send failed"));
    }

    /// 把 WireGuard 侧收到的全部出站包按 IPv4 ident 聚合成
    /// `ident -> (payload 字节总数, 是否见到 more_frags=false 的末片)`。
    async fn collect_ipv4_datagrams(
        wg: &WireGuardTunnel,
    ) -> std::collections::BTreeMap<u16, (usize, bool)> {
        let mut out: std::collections::BTreeMap<u16, (usize, bool)> = Default::default();
        while let Some(bytes) = wg.try_take_outgoing_packet().await {
            let Ok(packet) = Ipv4Packet::new_checked(bytes.as_ref()) else {
                continue;
            };
            let entry = out.entry(packet.ident()).or_insert((0, false));
            entry.0 += packet.payload().len();
            if !packet.more_frags() {
                entry.1 = true;
            }
        }
        out
    }

    /// 回归（v0.4.5）：smoltcp 的 `Fragmenter` 是每个 `Interface` **唯一一份**，
    /// 且 `dispatch_ip` 在进入分片分支时无条件覆写 `packet_len / sent_bytes /
    /// buffer`，没有任何 in-flight 保护。只要第二个待分片报文在前一个报文的
    /// 分片还没吐完时进入 egress，前一个报文就会在线路上被永久截断——末片
    /// 永远不出现，对端占着重组槽直到超时，而 `send_to` 两次都返回 `Ok(())`。
    ///
    /// 这里同时覆盖两条触发路径：不同 socket 并发、以及同一个 socket 背靠背
    /// 连发。修复前两条都会失败。
    #[tokio::test]
    async fn concurrent_large_udp_datagrams_are_never_truncated() {
        const PAYLOAD: usize = 4096;
        let expected = PAYLOAD + UDP_HEADER_BYTES;
        let dst: SocketAddr = "1.1.1.1:53".parse().unwrap();

        // 路径 A：两个不同的 UDP socket 各发一个需要分片的报文。
        {
            let (ns, wg) = test_netstack_and_tunnel(None).await;
            let a = ns.create_udp_socket(0).expect("bind udp a");
            let b = ns.create_udp_socket(0).expect("bind udp b");
            a.send_to(&vec![0xa1; PAYLOAD], dst).await.expect("send a");
            b.send_to(&vec![0xb2; PAYLOAD], dst).await.expect("send b");
            for _ in 0..64 {
                ns.poll();
            }
            let grouped = collect_ipv4_datagrams(&wg).await;
            assert_eq!(
                grouped.len(),
                2,
                "两个 datagram 应各有独立 ident: {grouped:?}"
            );
            for (ident, (bytes, saw_last)) in &grouped {
                assert_eq!(*bytes, expected, "ident={ident} 的分片被截断: {grouped:?}");
                assert!(saw_last, "ident={ident} 从未发出末片: {grouped:?}");
            }
        }

        // 路径 B：同一个 socket 背靠背连发两个需要分片的报文。
        {
            let (ns, wg) = test_netstack_and_tunnel(None).await;
            let udp = ns.create_udp_socket(0).expect("bind udp");
            udp.send_to(&vec![0xc3; PAYLOAD], dst)
                .await
                .expect("send first");
            udp.send_to(&vec![0xd4; PAYLOAD], dst)
                .await
                .expect("send second");
            for _ in 0..64 {
                ns.poll();
            }
            let grouped = collect_ipv4_datagrams(&wg).await;
            assert_eq!(
                grouped.len(),
                2,
                "背靠背的两个 datagram 应各有独立 ident: {grouped:?}"
            );
            for (ident, (bytes, saw_last)) in &grouped {
                assert_eq!(*bytes, expected, "ident={ident} 的分片被截断: {grouped:?}");
                assert!(saw_last, "ident={ident} 从未发出末片: {grouped:?}");
            }
        }
    }

    // -------------------------------------------------------------------------
    // 分片 / 关闭路径回归（v0.5.0）
    // -------------------------------------------------------------------------

    use smoltcp::phy::ChecksumCapabilities;
    use smoltcp::wire::{Ipv4Repr, TcpControl, TcpRepr, TcpSeqNumber};

    /// 我们发出的一个 TCP 段里测试关心的字段。
    #[derive(Debug, Clone)]
    struct Seg {
        src: Ipv4Address,
        dst: Ipv4Address,
        sport: u16,
        dport: u16,
        seq: TcpSeqNumber,
        syn: bool,
        fin: bool,
        rst: bool,
        payload: Vec<u8>,
    }

    impl Seg {
        /// 这个段占用的序列号空间末尾（下一个期望的 seq）。
        fn end(&self) -> TcpSeqNumber {
            self.seq + self.payload.len() + usize::from(self.syn) + usize::from(self.fin)
        }
    }

    fn parse_segment(bytes: &[u8]) -> Option<Seg> {
        let ip = Ipv4Packet::new_checked(bytes).ok()?;
        if ip.next_header() != smoltcp::wire::IpProtocol::Tcp {
            return None;
        }
        let tcp = TcpPacket::new_checked(ip.payload()).ok()?;
        Some(Seg {
            src: ip.src_addr(),
            dst: ip.dst_addr(),
            sport: tcp.src_port(),
            dport: tcp.dst_port(),
            seq: tcp.seq_number(),
            syn: tcp.syn(),
            fin: tcp.fin(),
            rst: tcp.rst(),
            payload: tcp.payload().to_vec(),
        })
    }

    /// 伪造对端对 `to` 的一个回应段。
    fn peer_segment(to: &Seg, control: TcpControl, seq: TcpSeqNumber) -> BytesMut {
        peer_segment_with(to, control, seq, &[])
    }

    /// 同 [`peer_segment`]，但携带数据。
    fn peer_segment_with(
        to: &Seg,
        control: TcpControl,
        seq: TcpSeqNumber,
        payload: &[u8],
    ) -> BytesMut {
        let tcp = TcpRepr {
            src_port: to.dport,
            dst_port: to.sport,
            control,
            seq_number: seq,
            ack_number: Some(to.end()),
            window_len: 65_535,
            window_scale: None,
            max_seg_size: (control == TcpControl::Syn).then_some(1200),
            sack_permitted: false,
            sack_ranges: [None; 3],
            timestamp: None,
            payload,
        };
        let ip = Ipv4Repr {
            src_addr: to.dst,
            dst_addr: to.src,
            next_header: smoltcp::wire::IpProtocol::Tcp,
            payload_len: tcp.buffer_len(),
            hop_limit: 64,
        };
        let caps = ChecksumCapabilities::default();
        let mut buf = BytesMut::zeroed(ip.buffer_len() + tcp.buffer_len());
        let mut ip_packet = Ipv4Packet::new_unchecked(&mut buf[..]);
        ip.emit(&mut ip_packet, &caps);
        let mut tcp_packet = TcpPacket::new_unchecked(ip_packet.payload_mut());
        tcp.emit(
            &mut tcp_packet,
            &IpAddress::Ipv4(to.dst),
            &IpAddress::Ipv4(to.src),
            &caps,
        );
        buf
    }

    /// 推进 netstack 并取走它发出的全部 TCP 段。
    async fn drain_segments(ns: &NetStack, wg: &WireGuardTunnel) -> Vec<Seg> {
        let mut out = Vec::new();
        for _ in 0..4 {
            ns.poll();
            while let Some(bytes) = wg.try_take_outgoing_packet().await {
                if let Some(seg) = parse_segment(&bytes) {
                    out.push(seg);
                }
            }
        }
        out
    }

    /// 对端的初始序列号；SYN-ACK 占掉一个，之后对端的 seq 恒为 `PEER_ISN + 1`。
    const PEER_ISN: TcpSeqNumber = TcpSeqNumber(7_000);
    const PEER_SEQ: TcpSeqNumber = TcpSeqNumber(7_001);

    /// 不依赖真实 peer 把一条连接推到 Established：截获 SYN，手工回 SYN-ACK。
    async fn establish(
        ns: &Arc<NetStack>,
        wg: &WireGuardTunnel,
        addr: SocketAddr,
    ) -> TcpConnection {
        let task = {
            let ns = ns.clone();
            tokio::spawn(async move { TcpConnection::connect(ns, addr).await })
        };
        let syn = loop {
            tokio::task::yield_now().await;
            let found = drain_segments(ns, wg).await.into_iter().find(|s| s.syn);
            if let Some(syn) = found {
                break syn;
            }
        };
        assert_eq!(syn.dport, addr.port());
        ns.push_rx_packet(peer_segment(&syn, TcpControl::Syn, PEER_ISN));
        // 这一轮 poll 处理 SYN-ACK、发出 ACK，并唤醒 connect。
        drain_segments(ns, wg).await;
        task.await.expect("connect task join").expect("connect")
    }

    fn tcp_socket_counter(ns: &NetStack) -> usize {
        ns.shards
            .iter()
            .map(|shard| shard.tcp_sockets.load(Ordering::Relaxed))
            .sum()
    }

    // -------------------------------------------------------------------------
    // 弹性缓冲（v0.6.0）
    // -------------------------------------------------------------------------

    /// 建好但没有数据的连接不占任何缓冲内存；用过之后空闲下来，两轮回收内全部
    /// 还回去，之后连接照常可用。
    #[tokio::test]
    async fn idle_connection_holds_no_buffer_memory() {
        let budget = BufferBudget::new(1 << 20);
        let (ns, wg) = test_netstack_with_buffers(None, 2, 65_536, Some(budget.clone())).await;
        let addr: SocketAddr = "93.184.216.34:80".parse().unwrap();
        let conn = establish(&ns, &wg, addr).await;
        assert_eq!(ns.tcp_buffer_bytes(), 0, "建连本身不应分配缓冲");
        assert_eq!(budget.used(), 0);

        // 发一点数据：发送缓冲从最小的一档开始。
        assert_eq!(conn.try_send(b"hello").unwrap(), 5);
        assert_eq!(ns.tcp_buffer_bytes(), 4096);
        let data = drain_segments(&ns, &wg)
            .await
            .into_iter()
            .find(|seg| !seg.payload.is_empty())
            .expect("data segment");
        assert_eq!(data.payload, b"hello");

        // 对端确认并回了 9000 字节（分段送达）：接收缓冲按需涨到 16 KiB。
        let reply: Vec<u8> = (0..9000u32).map(|i| (i % 251) as u8).collect();
        for (i, chunk) in reply.chunks(1000).enumerate() {
            ns.push_rx_packet(peer_segment_with(
                &data,
                TcpControl::None,
                PEER_SEQ + i * 1000,
                chunk,
            ));
        }
        drain_segments(&ns, &wg).await;
        assert_eq!(ns.tcp_buffer_bytes(), 4096 + 16_384);
        assert_eq!(budget.used(), 4096 + 16_384);

        let mut buf = vec![0u8; 16_384];
        assert_eq!(conn.try_recv(&mut buf).unwrap(), 9000);
        assert_eq!(&buf[..9000], &reply[..]);

        // 刚用过：第一轮回收不动它。之后一直空闲：第二轮全部归还。
        assert_eq!(ns.trim_tcp_buffers(), 0);
        assert_eq!(ns.trim_tcp_buffers(), 4096 + 16_384);
        assert_eq!(ns.tcp_buffer_bytes(), 0);
        assert_eq!(budget.used(), 0);

        // 归还之后连接照常收发。
        ns.push_rx_packet(peer_segment_with(
            &data,
            TcpControl::Psh,
            PEER_SEQ + 9000,
            b"more",
        ));
        drain_segments(&ns, &wg).await;
        assert_eq!(conn.try_recv(&mut buf).unwrap(), 4);
        assert_eq!(&buf[..4], b"more");
        assert_eq!(conn.try_send(b"again").unwrap(), 5);
        assert_eq!(ns.tcp_buffer_bytes(), 2 * 4096);
    }

    /// 内存预算用完之后，连接只拿得到保底的那一块：写得进去的变少，但不会失败，
    /// 也不会越过预算去分配。
    #[tokio::test]
    async fn spent_budget_keeps_connections_at_their_floor() {
        let budget = BufferBudget::new(0);
        let (ns, wg) = test_netstack_with_buffers(None, 1, 65_536, Some(budget.clone())).await;
        let addr: SocketAddr = "93.184.216.34:80".parse().unwrap();
        let conn = establish(&ns, &wg, addr).await;

        let big = vec![0x5a_u8; 20_000];
        assert_eq!(conn.try_send(&big).unwrap(), TCP_BUFFER_FLOOR);
        assert_eq!(conn.try_send(&big).unwrap(), 0, "保底用完之后暂时写不进去");
        assert!(conn.may_send());
        assert_eq!(ns.tcp_buffer_bytes(), TCP_BUFFER_FLOOR);
        assert_eq!(budget.used(), TCP_BUFFER_FLOOR);
        assert!(budget.denied() >= 1);

        // 对端确认之后腾出空间，继续写。
        let sent = drain_segments(&ns, &wg).await;
        let last = sent
            .iter()
            .filter(|seg| !seg.payload.is_empty())
            .max_by_key(|seg| seg.end().0)
            .expect("data segments");
        ns.push_rx_packet(peer_segment(last, TcpControl::None, PEER_SEQ));
        drain_segments(&ns, &wg).await;
        assert!(conn.try_send(&big).unwrap() > 0);
        assert_eq!(ns.tcp_buffer_bytes(), TCP_BUFFER_FLOOR);
    }

    /// `readable` 在有数据到达时返回，在对端关闭时也返回（随后读到 EOF）。
    #[tokio::test]
    async fn readable_resolves_on_data_and_on_close() {
        let (ns, wg) = test_netstack_and_tunnel(None).await;
        let addr: SocketAddr = "93.184.216.34:80".parse().unwrap();
        let conn = Arc::new(establish(&ns, &wg, addr).await);
        // 让对端的 ACK 号对得上：先发一个字节拿到我们这边的序列号。
        assert_eq!(conn.try_send(b"x").unwrap(), 1);
        let data = drain_segments(&ns, &wg)
            .await
            .into_iter()
            .find(|seg| !seg.payload.is_empty())
            .expect("data segment");

        let waiting = {
            let conn = conn.clone();
            tokio::spawn(async move { conn.readable().await })
        };
        tokio::task::yield_now().await;
        assert!(!waiting.is_finished(), "没有数据时 readable 不应返回");

        ns.push_rx_packet(peer_segment_with(&data, TcpControl::Psh, PEER_SEQ, b"hi"));
        drain_segments(&ns, &wg).await;
        tokio::time::timeout(Duration::from_secs(5), waiting)
            .await
            .expect("readable must resolve once data arrived")
            .unwrap();
        let mut buf = [0u8; 16];
        assert_eq!(conn.try_recv(&mut buf).unwrap(), 2);

        let waiting = {
            let conn = conn.clone();
            tokio::spawn(async move { conn.readable().await })
        };
        tokio::task::yield_now().await;
        assert!(!waiting.is_finished());
        ns.push_rx_packet(peer_segment(&data, TcpControl::Fin, PEER_SEQ + 2));
        drain_segments(&ns, &wg).await;
        tokio::time::timeout(Duration::from_secs(5), waiting)
            .await
            .expect("readable must resolve once the peer closed")
            .unwrap();
        assert_eq!(conn.try_recv(&mut buf).unwrap(), 0);
        assert!(!conn.may_recv());
    }

    /// 上传方向的丢包恢复依赖这两个 socket 选项（来自 `vendor/smoltcp` 的补丁）。
    /// 少了任何一个，丢包后的上传都会明显变慢：没有 RTO 下限时每次超时至少停
    /// 1 秒；不整体重发时随机丢包的链路上每个往返只能补一个洞。
    #[tokio::test]
    async fn tcp_sockets_are_created_with_the_loss_recovery_options() {
        let ns = test_netstack().await;
        let shard = &ns.shards[0];
        let handle = shard.create_tcp_socket();
        let inner = shard.inner.lock();
        let socket = inner.sockets.get::<TcpSocket>(handle);
        assert_eq!(
            socket.rto_floor(),
            Some(smoltcp::time::Duration::from_millis(200))
        );
        assert!(socket.fast_retransmit_flight());
        assert!(!socket.nagle_enabled());
    }

    #[tokio::test]
    async fn tcp_connections_spread_across_shards_and_replies_find_their_shard() {
        let (ns, wg) = test_netstack_with_shards(None, 2).await;
        assert_eq!(ns.shard_count(), 2);
        let addr: SocketAddr = "93.184.216.34:443".parse().unwrap();

        let mut conns = Vec::new();
        for _ in 0..6 {
            // establish() 成功本身就证明 SYN-ACK 被分流到了正确的 shard：
            // 落错 shard 的话那边没有对应 socket，连接永远停在 SynSent。
            conns.push(establish(&ns, &wg, addr).await);
        }
        let mut per_shard = [0usize; 2];
        for conn in &conns {
            assert_eq!(
                usize::from(conn.local_port()) % 2,
                conn.shard_index(),
                "本地端口必须编码所属 shard"
            );
            per_shard[conn.shard_index()] += 1;
        }
        assert_eq!(per_shard, [3, 3], "新连接应当落在最空的 shard 上");
        assert_eq!(ns.socket_count(), 6);
        assert_eq!(tcp_socket_counter(&ns), 6);
    }

    /// drop 一条连接不能丢掉还没发出去的数据：数据和 FIN 由 poll loop 送达，
    /// 对端确认之后 socket 与端口才被回收。
    #[tokio::test]
    async fn dropped_connection_flushes_data_and_fin_before_being_reaped() {
        let (ns, wg) = test_netstack_with_shards(None, 2).await;
        let conn = establish(&ns, &wg, "93.184.216.34:80".parse().unwrap()).await;
        let local_port = conn.local_port();

        conn.write_all(b"tail of an upload").await.expect("write");
        drop(conn);
        assert_eq!(
            ns.orphan_count(),
            1,
            "关闭后的 socket 应留给 poll loop 收尾"
        );
        assert_eq!(ns.socket_count(), 1);

        let segments = drain_segments(&ns, &wg).await;
        let payload: Vec<u8> = segments
            .iter()
            .flat_map(|s| s.payload.iter().copied())
            .collect();
        assert_eq!(payload, b"tail of an upload", "drop 不能截断发送缓冲");
        let fin = segments
            .iter()
            .find(|s| s.fin)
            .expect("drop 之后必须发出 FIN");
        assert_eq!(fin.sport, local_port);
        assert_eq!(ns.orphan_count(), 1, "FIN 未被确认前不能回收");

        // 对端确认数据与 FIN → FinWait2 → 回收。
        ns.push_rx_packet(peer_segment(fin, TcpControl::None, PEER_SEQ));
        let after = drain_segments(&ns, &wg).await;
        assert!(after.iter().all(|s| !s.rst), "正常关闭不应出现 RST");
        assert_eq!(ns.orphan_count(), 0);
        assert_eq!(ns.socket_count(), 0);
        assert_eq!(tcp_socket_counter(&ns), 0);
    }

    /// 对端一直不确认（隧道失联）时，孤儿在 linger 到期后被 RST 并回收，
    /// 不会无限期占着缓冲与端口。
    #[tokio::test]
    async fn unacked_orphan_is_reset_after_linger() {
        let (ns, wg) = test_netstack_with_shards(None, 1).await;
        let conn = establish(&ns, &wg, "93.184.216.34:80".parse().unwrap()).await;
        drop(conn);
        let first = drain_segments(&ns, &wg).await;
        assert!(first.iter().any(|s| s.fin));
        assert_eq!(ns.orphan_count(), 1);

        // 把 linger 截止时间拨到现在，避免测试真的等 ORPHAN_LINGER。
        for orphan in ns.shards[0].inner.lock().orphans.iter_mut() {
            orphan.deadline = std::time::Instant::now();
        }
        let segments = drain_segments(&ns, &wg).await;
        assert!(
            segments.iter().any(|s| s.rst),
            "linger 到期必须用 RST 告知对端: {segments:?}"
        );
        assert_eq!(ns.orphan_count(), 0);
        assert_eq!(ns.socket_count(), 0);
        assert_eq!(tcp_socket_counter(&ns), 0);
    }

    /// `abort()` 之后立刻 drop：RST 仍然要发出去，然后 socket 被回收。
    #[tokio::test]
    async fn aborted_connection_sends_rst_even_if_dropped_immediately() {
        let (ns, wg) = test_netstack_with_shards(None, 1).await;
        let conn = establish(&ns, &wg, "93.184.216.34:80".parse().unwrap()).await;
        conn.abort();
        drop(conn);
        let segments = drain_segments(&ns, &wg).await;
        assert!(segments.iter().any(|s| s.rst), "abort 必须发出 RST");
        assert!(segments.iter().all(|s| !s.fin));
        assert_eq!(ns.orphan_count(), 0);
        assert_eq!(ns.socket_count(), 0);
    }

    /// 端到端：一条经真实 WireGuard 会话建立的 TCP 连接，在原地重连（换 UDP
    /// socket + 换会话）之后继续可读可写。这是「重连不再切断现有连接」的核心
    /// 保证——此前每次重连都会换掉整个 netstack，连接只能等着被掐断。
    #[tokio::test]
    async fn established_tcp_connection_survives_in_place_transport_swap() {
        use crate::wireguard::testutil::{
            client_config, client_public, spawn_peer, FakePeer, PeerEvent,
        };

        /// 等到客户端经隧道发出一个满足条件的 TCP 段，返回它的 UDP 源地址。
        async fn next_segment(
            peer: &mut FakePeer,
            want: impl Fn(&Seg) -> bool,
        ) -> (SocketAddr, Seg) {
            loop {
                let event = tokio::time::timeout(Duration::from_secs(5), peer.events.recv())
                    .await
                    .expect("expected a TCP segment from the client")
                    .expect("fake peer alive");
                if let PeerEvent::Ip(from, bytes) = event {
                    if let Some(seg) = parse_segment(&bytes).filter(|seg| want(seg)) {
                        return (from, seg);
                    }
                }
            }
        }

        const RESERVED: [u8; 3] = [0xa1, 0xb2, 0xc3];
        let mut peer = spawn_peer(client_public(), Some(RESERVED)).await;
        let tunnel = crate::tunnel::ManagedTunnel::connect(client_config(&peer, Some(RESERVED)))
            .await
            .expect("tunnel up");
        let ns = tunnel.netstack();

        let addr: SocketAddr = "93.184.216.34:80".parse().unwrap();
        let connecting = {
            let ns = ns.clone();
            tokio::spawn(async move { TcpConnection::connect(ns, addr).await })
        };
        let (old_source, syn) = next_segment(&mut peer, |seg| seg.syn).await;
        peer.inject
            .send(peer_segment(&syn, TcpControl::Syn, PEER_ISN))
            .unwrap();
        let conn = connecting
            .await
            .expect("connect task join")
            .expect("TCP established through the tunnel");

        conn.write_all(b"before swap").await.expect("write before");
        let (_, data) = next_segment(&mut peer, |seg| seg.payload.ends_with(b"before swap")).await;
        peer.inject
            .send(peer_segment(&data, TcpControl::None, PEER_SEQ))
            .unwrap();

        // 原地重连：新 socket、新会话，netstack 不动。
        let wg = tunnel.wg_tunnel();
        let standby = wg
            .prepare_transport(peer.addr, Duration::from_secs(5))
            .await
            .expect("standby handshake");
        wg.activate_transport(standby).await;

        // 同一条连接继续可写，报文改从新的 UDP 源地址发出。
        conn.write_all(b"after swap").await.expect("write after");
        let (new_source, data) =
            next_segment(&mut peer, |seg| seg.payload.ends_with(b"after swap")).await;
        assert_ne!(old_source, new_source, "重连后应当换了 UDP socket");
        assert_eq!(data.sport, conn.local_port(), "仍然是同一条 TCP 连接");

        // 对端的数据经新传输送达同一条连接。
        peer.inject
            .send(peer_segment_with(
                &data,
                TcpControl::Psh,
                PEER_SEQ,
                b"reply after swap",
            ))
            .unwrap();
        let mut buf = [0u8; 64];
        let n = tokio::time::timeout(Duration::from_secs(5), conn.read(&mut buf))
            .await
            .expect("read after swap must not hang")
            .expect("read after swap");
        assert_eq!(&buf[..n], b"reply after swap");
        assert_eq!(ns.socket_count(), 1);

        drop(conn);
        tunnel.shutdown().await;
    }

    /// 孤儿队列有上限：超过上限时最老的被直接移除，内存占用有界。
    #[tokio::test]
    async fn orphan_queue_is_bounded() {
        let (_, wg) = test_netstack_with_shards(None, 1).await;
        let cap = 32;
        let ns = NetStack::with_orphan_cap(wg.clone(), cap);
        let addr: SocketAddr = "93.184.216.34:80".parse().unwrap();
        let mut conns = Vec::new();
        for _ in 0..cap + 8 {
            conns.push(establish(&ns, &wg, addr).await);
        }
        // 不 poll：没有任何 FIN 会被发出或确认，等价于隧道失联。
        drop(conns);
        assert_eq!(ns.orphan_count(), cap);
        assert_eq!(ns.socket_count(), cap);
        assert_eq!(tcp_socket_counter(&ns), cap);
    }

    /// 孤儿占着本地端口，合计上限不随 shard 数放大。
    #[test]
    fn orphan_cap_is_shared_between_shards() {
        assert_eq!(orphans_per_shard(1), MAX_ORPHANS_TOTAL);
        assert_eq!(orphans_per_shard(8), MAX_ORPHANS_TOTAL / 8);
        assert_eq!(orphans_per_shard(64), MAX_ORPHANS_TOTAL / 64);
        assert_eq!(orphans_per_shard(MAX_SHARDS), MIN_ORPHANS_PER_SHARD);
        for shards in 1..=MAX_SHARDS {
            assert!(
                orphans_per_shard(shards) * shards
                    <= MAX_ORPHANS_TOTAL.max(shards * MIN_ORPHANS_PER_SHARD)
            );
        }
    }
}

#[cfg(test)]
mod shard_unit_tests {
    use super::*;

    fn ipv4_packet(protocol: u8, frag: u16, dst_port: u16) -> Vec<u8> {
        let mut p = vec![0u8; 40];
        p[0] = 0x45;
        p[6..8].copy_from_slice(&frag.to_be_bytes());
        p[9] = protocol;
        p[22..24].copy_from_slice(&dst_port.to_be_bytes());
        p
    }

    fn ipv6_packet(next_header: u8, dst_port: u16) -> Vec<u8> {
        let mut p = vec![0u8; 60];
        p[0] = 0x60;
        p[6] = next_header;
        p[42..44].copy_from_slice(&dst_port.to_be_bytes());
        p
    }

    #[test]
    fn tcp_segments_are_demuxed_by_destination_port() {
        for port in [32_768u16, 32_769, 40_001, 65_535] {
            for shards in [2usize, 3, 8] {
                let expected = usize::from(port) % shards;
                assert_eq!(shard_for_packet(&ipv4_packet(6, 0, port), shards), expected);
                assert_eq!(shard_for_packet(&ipv6_packet(6, port), shards), expected);
            }
        }
        // IPv4 选项会把 TCP 头往后推，端口位置跟着变。
        let mut with_options = ipv4_packet(6, 0, 0);
        with_options[0] = 0x46;
        with_options[26..28].copy_from_slice(&40_003u16.to_be_bytes());
        assert_eq!(shard_for_packet(&with_options, 4), 40_003 % 4);
        // DF 标志不是分片。
        assert_eq!(shard_for_packet(&ipv4_packet(6, 0x4000, 40_001), 2), 1);
    }

    #[test]
    fn everything_that_is_not_plain_tcp_goes_to_shard_zero() {
        // UDP / ICMP
        assert_eq!(shard_for_packet(&ipv4_packet(17, 0, 40_001), 4), 0);
        assert_eq!(shard_for_packet(&ipv4_packet(1, 0, 40_001), 4), 0);
        assert_eq!(shard_for_packet(&ipv6_packet(17, 40_001), 4), 0);
        // IPv4 分片：MF 置位的首片，以及只有偏移的后续片。
        assert_eq!(shard_for_packet(&ipv4_packet(6, 0x2000, 40_001), 4), 0);
        assert_eq!(shard_for_packet(&ipv4_packet(6, 0x00b9, 40_001), 4), 0);
        // IPv6 扩展头（分片头 = 44）
        assert_eq!(shard_for_packet(&ipv6_packet(44, 40_001), 4), 0);
        // 截断 / 空包 / 未知版本
        assert_eq!(shard_for_packet(&[], 4), 0);
        assert_eq!(shard_for_packet(&[0x45, 0, 0], 4), 0);
        assert_eq!(shard_for_packet(&ipv6_packet(6, 40_001)[..43], 4), 0);
        assert_eq!(shard_for_packet(&[0x10; 64], 4), 0);
        // 单 shard 时恒为 0。
        assert_eq!(shard_for_packet(&ipv4_packet(6, 0, 40_001), 1), 0);
    }

    #[test]
    fn shard_count_is_clamped() {
        assert_eq!(resolve_shard_count(1), 1);
        assert_eq!(resolve_shard_count(5), 5);
        assert_eq!(resolve_shard_count(1_000), MAX_SHARDS);

        // 按并发上限选：每个 shard 不超过 256 条，不少于按核数选出来的数。
        let auto = resolve_shard_count(0);
        assert_eq!(shards_for_connections(0), auto);
        assert_eq!(shards_for_connections(1024), auto.max(4));
        assert_eq!(shards_for_connections(4096), auto.max(16));
        assert_eq!(shards_for_connections(30_000), 118);
        assert_eq!(shards_for_connections(1_000_000), MAX_SHARDS);
        let auto = resolve_shard_count(0);
        assert!((1..=AUTO_MAX_SHARDS).contains(&auto));
    }

    #[test]
    fn ephemeral_allocator_is_collision_free_and_reuses_released_ports() {
        let mut ports = EphemeralPortAllocator::new(0, 1);
        assert_eq!(ports.capacity(), EPHEMERAL_PORT_COUNT);
        let mut allocated = std::collections::HashSet::new();
        for _ in 0..EPHEMERAL_PORT_COUNT {
            let port = ports.allocate().expect("range should have a free port");
            assert!(
                allocated.insert(port),
                "allocator returned duplicate {port}"
            );
        }
        assert!(
            ports.allocate().is_none(),
            "full range must report exhaustion"
        );

        let released: Vec<_> = allocated.iter().copied().take(256).collect();
        for port in &released {
            ports.release(*port);
        }
        let mut reused = std::collections::HashSet::new();
        for _ in 0..released.len() {
            reused.insert(ports.allocate().expect("released port should be reusable"));
        }
        assert_eq!(reused.len(), released.len());
    }

    #[test]
    fn striped_allocators_partition_the_port_range() {
        for stride in [2usize, 3, 7, 16] {
            let mut seen = std::collections::HashSet::new();
            let mut total = 0usize;
            for residue in 0..stride {
                let mut ports = EphemeralPortAllocator::new(residue, stride);
                total += ports.capacity();
                while let Some(port) = ports.allocate() {
                    assert!(port >= EPHEMERAL_PORT_START);
                    assert_eq!(usize::from(port) % stride, residue);
                    assert!(seen.insert(port), "port {port} handed out twice");
                }
            }
            assert_eq!(total, EPHEMERAL_PORT_COUNT);
            assert_eq!(seen.len(), EPHEMERAL_PORT_COUNT);
        }
    }

    #[test]
    fn releasing_a_foreign_port_is_a_no_op() {
        let mut ports = EphemeralPortAllocator::new(1, 4);
        let port = ports.allocate().expect("allocate");
        // 属于别的 shard 的端口、范围外的端口都不能影响本分配器的位图。
        ports.release(port + 1);
        ports.release(80);
        let mut remaining = 0usize;
        while ports.allocate().is_some() {
            remaining += 1;
        }
        assert_eq!(remaining, ports.capacity() - 1);
        ports.release(port);
        assert_eq!(ports.allocate(), Some(port));
    }
}

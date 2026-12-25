//! SOCKS5 UDP ASSOCIATE 实现。
//!
//! 客户端 UDP 报文封装格式（RFC 1928 §7）：
//! ```text
//! +----+------+------+----------+----------+----------+
//! |RSV | RSV  | FRAG |   ATYP   | DST.ADDR | DST.PORT |  DATA
//! +----+------+------+----------+----------+----------+
//! ```
//! 仅支持 `FRAG == 0x00`。ATYP：0x01=v4 / 0x03=Domain / 0x04=v6。
//!
//! v0.2.2 起：
//! - 双隧道 UDP socket：tunnel_v4（必有）+ tunnel_v6（可选，双栈时才有）。
//!   按目标地址族选 socket 发包；之前的实现只用一个 v4 socket，发到 v6 dest
//!   会因为 source/dest family 不匹配失败。
//! - Domain ATYP 用 Resolver::resolve_dual 双栈解析，v6 优先（若隧道有 v6
//!   socket），否则回落 v4。
//!
//! v0.5.3 起：目标地址还要过一遍出口地址族的选择（`crate::family`），和 TCP
//! 用的是同一个筛选函数。选定只用某一族时，域名目标解析出的另一族地址不会被
//! 使用。

use crate::dns::{Resolved, Resolver};
use crate::error::{Error, Result};
use crate::family::FamilySelector;
use crate::metrics::{M_IDLE_TIMEOUT, M_UDP_CLIENT_RX_DROPPED};
use crate::proxy::tcp::dial_plan;
use crate::tunnel::{Tunnel, TunnelUdpHandle};
use metrics::counter;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::sync::Arc;
use std::time::Duration;
use tokio::net::UdpSocket;
use tokio::sync::mpsc::error::TrySendError;
use tokio::sync::{Mutex, Notify};
use tokio_util::sync::CancellationToken;
use tokio_util::task::AbortOnDropHandle;
use tracing::{debug, trace, warn};

/// 双栈 tunnel-side UDP socket 套装
struct TunnelUdpPair {
    v4: Arc<TunnelUdpHandle>,
    v6: Option<Arc<TunnelUdpHandle>>,
}

impl TunnelUdpPair {
    fn new(tunnel: &Tunnel) -> Result<Self> {
        let v4 = Arc::new(tunnel.bind_udp()?);
        let v6 = tunnel.bind_udp_v6()?.map(Arc::new);
        if v6.is_some() {
            debug!("UDP relay 双栈 tunnel socket 就绪（v4+v6）");
        } else {
            debug!("UDP relay 仅 v4 tunnel socket（隧道未提供 IPv6 地址）");
        }
        Ok(Self { v4, v6 })
    }

    /// 选 socket 给 dest 发包
    async fn send_to(&self, payload: &[u8], dest: SocketAddr) -> Result<()> {
        let socket = match dest {
            SocketAddr::V4(_) => &self.v4,
            SocketAddr::V6(_) => self
                .v6
                .as_ref()
                .ok_or_else(|| Error::other("tunnel 无 IPv6 地址；无法向 v6 目标发包"))?,
        };
        socket.send_to(payload, dest).await?;
        Ok(())
    }
}

/// client→tunnel 转发队列深度。
///
/// 转发一个报文可能 await 很久：域名 ATYP 要走 DNS 解析，隧道 TX buffer 满时
/// 还有最长 200ms 的有界回压等待。这段时间如果 recv 循环停下来，客户端报文就
/// 堆在**内核** socket buffer 里被静默丢弃——没有指标、没有日志。把 recv 和
/// forward 拆开之后，recv 永不阻塞，溢出发生在这个队列上并被计数。
///
/// 64 个槽在典型 UDP 报文（<1.5KiB）下约占 100KiB；配合 [`C2T_MAX_DATAGRAM`]
/// 的入队上限，最坏驻留也被压在 ~512KiB，足以吸收突发又不至于让回压失去意义。
const C2T_QUEUE_DEPTH: usize = 64;

/// 入队前的报文长度上限（含 SOCKS5 UDP 头）。
///
/// netstack 侧的硬上限是 `UdpHandle::max_payload_for`：IPv4 受 smoltcp 出站
/// fragmenter 缓冲限制为 8164 字节，IPv6 为 `MTU - 48`。超过它的报文在转发侧
/// **必然**被 `UdpPacketTooLarge` 拒掉——如果放进队列，就是拿最多 64 × 64KiB
/// ≈ 4.2MiB 的驻留内存去搬运一堆注定送不出去的数据，还会把真正能发的报文挤掉。
/// 在入队处直接挡住，队列的最坏内存也因此从 ~4.2MiB 降到 ~512KiB。
///
/// 8KiB + 22（IPv6 ATYP 的最大 SOCKS5 头）向上取整，宁可略宽让转发侧给出精确的
/// 家族相关错误，也不要在这里比 netstack 更严。
const C2T_MAX_DATAGRAM: usize = 8 * 1024 + 64;

pub async fn run_relay(
    relay_bind: UdpSocket,
    tunnel: Arc<Tunnel>,
    resolver: Arc<Resolver>,
    families: Arc<FamilySelector>,
    allowed_client_ip: IpAddr,
    idle_timeout: Duration,
    parent: CancellationToken,
) -> Result<()> {
    let pair = Arc::new(TunnelUdpPair::new(&tunnel)?);
    let client_addr: Arc<Mutex<Option<SocketAddr>>> = Arc::new(Mutex::new(None));
    let relay_bind = Arc::new(relay_bind);
    let activity = Arc::new(Notify::new());
    let (c2t_tx, mut c2t_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(C2T_QUEUE_DEPTH);

    // client → tunnel（收取侧）：只做来源校验和入队，绝不 await 转发。
    let mut c2t = AbortOnDropHandle::new({
        let relay_bind = relay_bind.clone();
        let client_addr = client_addr.clone();
        let parent = parent.clone();
        tokio::spawn(async move {
            let mut buf = vec![0u8; 65_535];
            loop {
                tokio::select! {
                    biased;
                    _ = parent.cancelled() => break,
                    recv = relay_bind.recv_from(&mut buf) => {
                        let (n, src) = match recv {
                            Ok(v) => v,
                            Err(e) => { warn!(error = %e, "client udp recv error"); break; }
                        };
                        if src.ip() != allowed_client_ip {
                            warn!(%src, %allowed_client_ip, "dropping UDP packet from outside this association");
                            continue;
                        }
                        let mut known_client = client_addr.lock().await;
                        if known_client.is_some_and(|known| known != src) {
                            warn!(%src, known = ?*known_client, "dropping UDP packet from a different source port");
                            continue;
                        }
                        *known_client = Some(src);
                        drop(known_client);
                        // 超过 netstack 硬上限的报文在转发侧必然被拒，放进队列
                        // 只会白占内存并挤掉能发的报文——在这里就挡掉。
                        if n > C2T_MAX_DATAGRAM {
                            counter!(M_UDP_CLIENT_RX_DROPPED, "reason" => "oversized")
                                .increment(1);
                            warn!(
                                size = n,
                                max = C2T_MAX_DATAGRAM,
                                "dropping oversized SOCKS5 UDP datagram; tunnel cannot carry it"
                            );
                            continue;
                        }
                        match c2t_tx.try_send(buf[..n].to_vec()) {
                            Ok(()) => {}
                            // 过载时这里会高频命中，日志留在 debug 避免刷屏；
                            // 上面的 counter 才是给运维看的信号。oversized 相反：
                            // 它是客户端/配置问题，不该被 counter 淹没，所以用 warn。
                            Err(TrySendError::Full(_)) => {
                                counter!(M_UDP_CLIENT_RX_DROPPED, "reason" => "queue_full")
                                    .increment(1);
                                debug!(
                                    depth = C2T_QUEUE_DEPTH,
                                    "client→tunnel queue full; dropping datagram"
                                );
                            }
                            Err(TrySendError::Closed(_)) => break,
                        }
                    }
                }
            }
        })
    });

    // client → tunnel（转发侧）：DNS 解析与隧道回压等待都发生在这里，与收取
    // 侧解耦，因此再慢也不会让内核吞掉客户端报文。
    let mut c2t_fwd = AbortOnDropHandle::new({
        let pair = pair.clone();
        let resolver = resolver.clone();
        let activity = activity.clone();
        let parent = parent.clone();
        tokio::spawn(async move {
            let mut noted = false;
            loop {
                tokio::select! {
                    biased;
                    _ = parent.cancelled() => break,
                    packet = c2t_rx.recv() => {
                        let Some(packet) = packet else { break };
                        // 一个 UDP ASSOCIATE 算一个请求，看它的第一个报文。
                        if !std::mem::replace(&mut noted, true) {
                            families.note_request(targets_ipv4_literal(&packet));
                        }
                        match forward_client_to_tunnel(&packet, &pair, &resolver, &families).await {
                            Ok(()) => activity.notify_one(),
                            // strict_family 要求的拒绝：每个报文都会来一次，不值得 warn。
                            Err(e @ Error::FamilyNotAllowed(_)) => {
                                debug!(error = %e, "client→tunnel datagram rejected by strict_family")
                            }
                            Err(e) => warn!(error = %e, "client→tunnel forward failed"),
                        }
                    }
                }
            }
        })
    });

    // tunnel → client：v4 + v6 socket 并行 recv
    let mut t2c = AbortOnDropHandle::new({
        let relay_bind = relay_bind.clone();
        let pair = pair.clone();
        let client_addr = client_addr.clone();
        let activity = activity.clone();
        let parent = parent.clone();
        tokio::spawn(async move {
            let v4 = pair.v4.clone();
            let v6 = pair.v6.clone();
            // Bug #6：buffer 提到 loop 外复用，避免每轮 65KiB 分配。
            // select! 同时拿 v4/v6 时两个 future 需要互不重叠的可变借用，
            // 所以保留两块独立 buffer。
            // 纯 v4 associate（v6 为 None）下 buf_v6 完全用不到——延迟到有 v6 时再分配，
            // 省掉一块 64KiB 常驻。
            let mut buf_v4 = vec![0u8; 65_535];
            let mut buf_v6 = if v6.is_some() {
                vec![0u8; 65_535]
            } else {
                Vec::new()
            };
            // 回包 framing buffer 复用，避免每个 UDP 数据报都新建 Vec。
            let mut framed = Vec::new();
            enum Pick {
                V4(usize, SocketAddr),
                V6(usize, SocketAddr),
                Timeout,
                Error(String),
            }
            loop {
                if parent.is_cancelled() {
                    break;
                }

                // 同时等 v4 / v6，谁先有谁先发。无 v6 时仅 v4。
                // 用 enum 标记来源，避免把 buffer 移出 select! arm。
                let pick: Pick = if let Some(v6h) = &v6 {
                    let fut_v4 = v4.recv_from(&mut buf_v4, Duration::from_millis(200));
                    let fut_v6 = v6h.recv_from(&mut buf_v6, Duration::from_millis(200));
                    tokio::select! {
                        r = fut_v4 => match r {
                            Ok((n, sa)) => Pick::V4(n, sa),
                            Err(wireguard_netstack::Error::ReadTimeout) => Pick::Timeout,
                            Err(e) => Pick::Error(e.to_string()),
                        },
                        r = fut_v6 => match r {
                            Ok((n, sa)) => Pick::V6(n, sa),
                            Err(wireguard_netstack::Error::ReadTimeout) => Pick::Timeout,
                            Err(e) => Pick::Error(e.to_string()),
                        },
                    }
                } else {
                    match v4.recv_from(&mut buf_v4, Duration::from_millis(200)).await {
                        Ok((n, sa)) => Pick::V4(n, sa),
                        Err(wireguard_netstack::Error::ReadTimeout) => Pick::Timeout,
                        Err(e) => Pick::Error(e.to_string()),
                    }
                };

                let (n, src, buf): (usize, SocketAddr, &[u8]) = match pick {
                    Pick::V4(n, sa) => (n, sa, &buf_v4[..n]),
                    Pick::V6(n, sa) => (n, sa, &buf_v6[..n]),
                    Pick::Timeout => continue, // 两边都 timeout，循环检查 cancel
                    Pick::Error(e) => {
                        warn!(error = %e, "tunnel UDP receive failed");
                        break;
                    }
                };

                let dst = match *client_addr.lock().await {
                    Some(a) => a,
                    None => {
                        trace!("dropping tunnel udp reply, no client address yet");
                        continue;
                    }
                };
                wrap_socks5_udp(&mut framed, src, buf);
                let _ = n; // n 已经反映在 buf 切片长度里
                if let Err(e) = relay_bind.send_to(&framed, dst).await {
                    warn!(error = %e, "tunnel→client send failed");
                    break;
                }
                activity.notify_one();
            }
        })
    });

    let idle = tokio::time::sleep(idle_timeout);
    tokio::pin!(idle);
    let completed = loop {
        tokio::select! {
            biased;
            _ = parent.cancelled() => break 0u8,
            result = &mut c2t => {
                if let Err(e) = result {
                    warn!(error = ?e, "client→tunnel UDP task failed");
                }
                parent.cancel();
                break 1;
            }
            result = &mut t2c => {
                if let Err(e) = result {
                    warn!(error = ?e, "tunnel→client UDP task failed");
                }
                parent.cancel();
                break 2;
            }
            result = &mut c2t_fwd => {
                if let Err(e) = result {
                    warn!(error = ?e, "client→tunnel forward task failed");
                }
                parent.cancel();
                break 3;
            }
            _ = activity.notified() => {
                idle.as_mut().reset(tokio::time::Instant::now() + idle_timeout);
            }
            _ = &mut idle => {
                debug!(?idle_timeout, "SOCKS5 UDP association idle timeout");
                counter!(M_IDLE_TIMEOUT).increment(1);
                parent.cancel();
                break 0;
            }
        }
    };
    debug!("SOCKS5 UDP relay shutting down");
    if completed != 1 {
        c2t.abort();
        let _ = c2t.await;
    }
    if completed != 2 {
        t2c.abort();
        let _ = t2c.await;
    }
    if completed != 3 {
        c2t_fwd.abort();
        let _ = c2t_fwd.await;
    }
    Ok(())
}

/// 这个报文的目标是不是客户端直接给的 IPv4 地址。
fn targets_ipv4_literal(packet: &[u8]) -> bool {
    parse_socks5_udp_header(packet).is_ok_and(|parsed| matches!(parsed.target, UdpTarget::V4(_)))
}

async fn forward_client_to_tunnel(
    packet: &[u8],
    pair: &TunnelUdpPair,
    resolver: &Resolver,
    families: &FamilySelector,
) -> Result<()> {
    let parsed = parse_socks5_udp_header(packet)?;
    let candidates = match parsed.target {
        UdpTarget::V4(sa) => Resolved::known(vec![SocketAddr::V4(sa)]),
        UdpTarget::V6(sa) => Resolved::known(vec![SocketAddr::V6(sa)]),
        // 双栈解析 → 候选列表 v6 优先
        UdpTarget::Domain(host, port) => resolver.resolve(&host, port).await?,
    };
    let dest = udp_destination(candidates, pair.v6.is_some(), families)?;
    pair.send_to(parsed.payload, dest).await
}

/// UDP 无握手，没法像 TCP 那样逐个候选去试：按隧道支持的地址族和出口地址族的
/// 选择筛过之后，取第一个。
fn udp_destination(
    candidates: Resolved,
    tunnel_has_ipv6: bool,
    families: &FamilySelector,
) -> Result<SocketAddr> {
    dial_plan(candidates, tunnel_has_ipv6, families, 1)?
        .first
        .into_iter()
        .next()
        .ok_or_else(|| Error::other("no usable address family for UDP target"))
}

enum UdpTarget {
    V4(SocketAddrV4),
    V6(SocketAddrV6),
    Domain(String, u16),
}

struct ParsedUdp<'a> {
    target: UdpTarget,
    payload: &'a [u8],
}

fn parse_socks5_udp_header(buf: &[u8]) -> Result<ParsedUdp<'_>> {
    if buf.len() < 4 {
        return Err(Error::other("SOCKS5 UDP packet too short"));
    }
    if buf[0] != 0 || buf[1] != 0 {
        return Err(Error::other("SOCKS5 UDP reserved bytes must be zero"));
    }
    if buf[2] != 0x00 {
        return Err(Error::other("SOCKS5 UDP fragmentation not supported"));
    }
    let atyp = buf[3];
    let rest = &buf[4..];
    match atyp {
        0x01 => {
            if rest.len() < 6 {
                return Err(Error::other("SOCKS5 UDP v4 header truncated"));
            }
            let ip = Ipv4Addr::new(rest[0], rest[1], rest[2], rest[3]);
            let port = u16::from_be_bytes([rest[4], rest[5]]);
            if port == 0 {
                return Err(Error::other("SOCKS5 UDP destination port must be non-zero"));
            }
            Ok(ParsedUdp {
                target: UdpTarget::V4(SocketAddrV4::new(ip, port)),
                payload: &rest[6..],
            })
        }
        0x03 => {
            if rest.is_empty() {
                return Err(Error::other("SOCKS5 UDP domain header truncated"));
            }
            let dlen = rest[0] as usize;
            if dlen == 0 {
                return Err(Error::other("SOCKS5 UDP domain must be non-empty"));
            }
            if rest.len() < 1 + dlen + 2 {
                return Err(Error::other("SOCKS5 UDP domain header truncated"));
            }
            let host = std::str::from_utf8(&rest[1..1 + dlen])
                .map_err(|_| Error::other("SOCKS5 UDP domain not utf8"))?
                .to_owned();
            let port = u16::from_be_bytes([rest[1 + dlen], rest[1 + dlen + 1]]);
            if port == 0 {
                return Err(Error::other("SOCKS5 UDP destination port must be non-zero"));
            }
            Ok(ParsedUdp {
                target: UdpTarget::Domain(host, port),
                payload: &rest[1 + dlen + 2..],
            })
        }
        0x04 => {
            if rest.len() < 18 {
                return Err(Error::other("SOCKS5 UDP v6 header truncated"));
            }
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&rest[..16]);
            let ip = std::net::Ipv6Addr::from(octets);
            let port = u16::from_be_bytes([rest[16], rest[17]]);
            if port == 0 {
                return Err(Error::other("SOCKS5 UDP destination port must be non-zero"));
            }
            Ok(ParsedUdp {
                target: UdpTarget::V6(SocketAddrV6::new(ip, port, 0, 0)),
                payload: &rest[18..],
            })
        }
        other => Err(Error::other(format!("unknown ATYP 0x{other:02x}"))),
    }
}

/// 双栈版 wrap：按 src family 选 ATYP=0x01 (v4) 或 0x04 (v6)
fn wrap_socks5_udp(out: &mut Vec<u8>, src: SocketAddr, payload: &[u8]) {
    out.clear();
    match src {
        SocketAddr::V4(sa) => {
            out.reserve(10 + payload.len());
            out.extend_from_slice(&[0x00, 0x00, 0x00, 0x01]);
            out.extend_from_slice(&sa.ip().octets());
            out.extend_from_slice(&sa.port().to_be_bytes());
            out.extend_from_slice(payload);
        }
        SocketAddr::V6(sa) => {
            out.reserve(22 + payload.len());
            out.extend_from_slice(&[0x00, 0x00, 0x00, 0x04]);
            out.extend_from_slice(&sa.ip().octets());
            out.extend_from_slice(&sa.port().to_be_bytes());
            out.extend_from_slice(payload);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{EgressConfig, FamilyMode};

    fn families(family: FamilyMode, strict_family: bool) -> FamilySelector {
        FamilySelector::new(
            &EgressConfig {
                family,
                strict_family,
                ..EgressConfig::default()
            },
            true,
        )
    }

    fn addrs(list: &[&str]) -> Vec<SocketAddr> {
        list.iter().map(|addr| addr.parse().unwrap()).collect()
    }

    const V4: &str = "192.0.2.1:443";
    const V6: &str = "[2001:db8::1]:443";

    /// 域名目标：解析结果 v6 在前。两族都用时取 v6（隧道有 v6 的话），和以前一样。
    #[test]
    fn domain_targets_prefer_ipv6_when_both_families_are_used() {
        let dual = families(FamilyMode::Dual, false);
        let v6: SocketAddr = V6.parse().unwrap();
        let v4: SocketAddr = V4.parse().unwrap();
        assert_eq!(
            udp_destination(Resolved::known(addrs(&[V6, V4])), true, &dual).unwrap(),
            v6
        );
        assert_eq!(
            udp_destination(Resolved::known(addrs(&[V6, V4])), false, &dual).unwrap(),
            v4
        );
        assert!(udp_destination(Resolved::known(addrs(&[V6])), false, &dual).is_err());
    }

    #[test]
    fn domain_targets_follow_the_chosen_family() {
        let v6: SocketAddr = V6.parse().unwrap();
        let v4: SocketAddr = V4.parse().unwrap();
        let ipv4 = families(FamilyMode::Ipv4, false);
        assert_eq!(
            udp_destination(Resolved::known(addrs(&[V6, V4])), true, &ipv4).unwrap(),
            v4
        );
        let ipv6 = families(FamilyMode::Ipv6, false);
        assert_eq!(
            udp_destination(Resolved::known(addrs(&[V6, V4])), true, &ipv6).unwrap(),
            v6
        );
    }

    /// 客户端直接给 IP 的目标没得选：默认照发，严格模式才拒绝另一族。
    #[test]
    fn literal_targets_of_the_other_family() {
        let v4: SocketAddr = V4.parse().unwrap();
        let lenient = families(FamilyMode::Ipv6, false);
        assert_eq!(
            udp_destination(Resolved::known(vec![v4]), true, &lenient).unwrap(),
            v4
        );
        let strict = families(FamilyMode::Ipv6, true);
        assert!(matches!(
            udp_destination(Resolved::known(vec![v4]), true, &strict),
            Err(Error::FamilyNotAllowed("IPv6"))
        ));
    }
}

//! SOCKS5 服务端：握手 → CONNECT → 通过 Tunnel 拨号 → 双向 relay。
//!
//! v0.1.1 起加入 DoS 防护：
//! - 全局并发上限（Semaphore）
//! - 握手 + read_command 超时
//! - 鉴权失败后强制延迟（防暴破）
//! - relay 双向 idle 超时
//!
//! DNS 通过 `Arc<Resolver>` 统一解析，可在 `[dns]` 配置里切到「隧道内解析」。
//!
//! v0.7.0 起每个请求先由 [`TunnelPool`] 分到一条隧道，之后的地址族选择、拨号、
//! 转发都在那一条隧道上；连接建好之后不换隧道。

use crate::config::{AuthConfig, LimitsConfig, ServerConfig};
use crate::dns::{Resolved, Resolver};
use crate::error::{Error, Result};
use crate::family::{DialOutcome, DialPlan, Family, FamilySelector};
use crate::metrics::{
    M_AUTH_FAIL, M_CONNS_REJECTED, M_CONNS_REJECTED_DIAL_PRESSURE, M_CONNS_REJECTED_FAMILY,
    M_CONNS_REJECTED_LOG_SUPPRESSED, M_CONNS_REJECTED_UNHEALTHY, M_HANDSHAKE_TIMEOUT,
    M_IDLE_TIMEOUT, M_UDP_ASSOCIATES_ACTIVE,
};
use crate::pool::{TunnelPool, TunnelSlot};
use crate::proxy::relay_buf::{RelayBuffer, RelayBufferPool};
use crate::proxy::udp;
use crate::tunnel::TunnelTcpConnection;
use fast_socks5::server::Socks5ServerProtocol;
use fast_socks5::util::target_addr::TargetAddr;
use fast_socks5::{ReplyError, Socks5Command};
use metrics::{counter, gauge};
use parking_lot::Mutex as ParkingMutex;
use std::collections::VecDeque;
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};
use subtle::ConstantTimeEq;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{Notify, Semaphore};
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;
use tokio_util::task::AbortOnDropHandle;
use tracing::{debug, info, warn};

struct ActiveUdpAssociate;

impl ActiveUdpAssociate {
    fn new() -> Self {
        gauge!(M_UDP_ASSOCIATES_ACTIVE).increment(1.0);
        Self
    }
}

impl Drop for ActiveUdpAssociate {
    fn drop(&mut self) {
        gauge!(M_UDP_ASSOCIATES_ACTIVE).decrement(1.0);
    }
}

/// 绑定 SOCKS5 监听端口，并把最常见的两类部署事故翻译成可直接照做的错误。
///
/// 由 main 在 WARP 账号 API 调用与 WireGuard 握手**之前**调用：端口冲突/权限问题
/// 能在 <1s 内失败，不必每次重启都先跑一遍注册 + 建联再失败。裸 `?` 只会抛
/// "Address in use (os error 98)" / "Permission denied (os error 13)"，配合 systemd
/// 重启会变成上千次根因不可见的静默 crash-loop。
pub async fn bind_listener(bind: SocketAddr) -> Result<TcpListener> {
    match TcpListener::bind(bind).await {
        Ok(l) => Ok(l),
        Err(e) if e.kind() == std::io::ErrorKind::AddrInUse => Err(Error::other(format!(
            "SOCKS5 无法绑定 {bind}：端口已被占用。另一个进程正在监听该端口\
             （本机若在跑 V2bX/Xray/sing-box 等代理，很可能就是它占用了 {port}）。\
             排查：`ss -tlnp 'sport = :{port}'` 或 `lsof -iTCP:{port} -sTCP:LISTEN`。\
             修复：把 config.toml 里 [server].bind 改到一个空闲且 >=1024 的端口\
             （如 127.0.0.1:11080）再重启，或停掉占用该端口的进程。",
            port = bind.port(),
        ))),
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
            // 端口 <1024 时几乎总是「非 root + 无 CAP_NET_BIND_SERVICE」；>=1024 仍
            // PermissionDenied 时多为 SELinux/AppArmor/seccomp 或 systemd 沙箱限制。
            let cause = if bind.port() < 1024 {
                format!(
                    "端口 {} < 1024 属特权端口，warp-rust 以非 root 用户运行、无 \
                     CAP_NET_BIND_SERVICE，无权绑定。请把 [server].bind 改到 >=1024 的端口\
                     （如 127.0.0.1:11080）。",
                    bind.port()
                )
            } else {
                "端口 >=1024 却仍被拒，通常是 SELinux/AppArmor/seccomp 或 systemd 沙箱\
                 （如 RestrictAddressFamilies/IPAddressDeny）在拦截，请检查这些策略。"
                    .to_string()
            };
            Err(Error::other(format!(
                "SOCKS5 无法绑定 {bind}：权限不足。{cause}"
            )))
        }
        Err(e) => Err(e.into()),
    }
}

/// 连接上限拒绝日志的限速闸门。
///
/// 达到 `max_concurrent_connections` 之后，**每个**被拒连接都会走到同一条
/// warn。过载时这瞬间就是日志洪水（现场 journald 单窗口压制过 3885 条），
/// 既淹掉真正有用的日志，又白烧 CPU 和磁盘——而过载恰恰是最需要日志可读的
/// 时候。每秒放行一条，其余计数后随下一条一起汇总。
struct RejectionLogGate {
    last_logged: ParkingMutex<Option<Instant>>,
    suppressed: AtomicU64,
}

impl RejectionLogGate {
    const INTERVAL: Duration = Duration::from_secs(1);

    fn new() -> Self {
        Self {
            last_logged: ParkingMutex::new(None),
            suppressed: AtomicU64::new(0),
        }
    }

    /// 允许输出时返回「上次输出以来被抑制的条数」，否则返回 `None`。
    fn should_log(&self) -> Option<u64> {
        let now = Instant::now();
        let mut last = self.last_logged.lock();
        match *last {
            Some(previous) if now.duration_since(previous) < Self::INTERVAL => {
                self.suppressed.fetch_add(1, Ordering::Relaxed);
                counter!(M_CONNS_REJECTED_LOG_SUPPRESSED).increment(1);
                None
            }
            _ => {
                *last = Some(now);
                Some(self.suppressed.swap(0, Ordering::Relaxed))
            }
        }
    }
}

pub async fn serve(
    listener: TcpListener,
    cfg: ServerConfig,
    limits: LimitsConfig,
    resolver: Arc<Resolver>,
    pool: Arc<TunnelPool>,
    buffers: Arc<RelayBufferPool>,
    cancel: CancellationToken,
) -> Result<()> {
    // 并发上限默认按物理内存自适应，不同机器上算出来的值不一样——必须打出来，
    // 否则运维无从知道当前到底放行多少并发，也没法判断拒绝是不是上限造成的。
    info!(
        addr = %cfg.bind,
        tunnels = pool.len(),
        max_concurrent = limits.max_concurrent_connections,
        max_pending_dials = limits.max_pending_dials,
        relay_buffer_kib = limits.relay_buffer_size / 1024,
        handshake_timeout = ?limits.handshake_timeout,
        connect_timeout = ?limits.connect_timeout,
        idle_timeout = ?limits.idle_timeout,
        "SOCKS5 listening"
    );

    let semaphore = Arc::new(Semaphore::new(limits.max_concurrent_connections));
    let reject_log = RejectionLogGate::new();
    let dial_semaphore = Arc::new(Semaphore::new(limits.max_pending_dials));
    let server_ip = cfg.bind.ip();
    let limits = Arc::new(limits);
    let mut connections = JoinSet::new();

    loop {
        tokio::select! {
            biased;
            _ = cancel.cancelled() => {
                info!("SOCKS5 listener stopping");
                // abort 会 drop 在飞 connect future / TcpConnection；两者都有 RAII
                // 清理 smoltcp socket 与临时端口，不留下 detached task。
                connections.shutdown().await;
                return Ok(());
            }
            joined = connections.join_next(), if !connections.is_empty() => {
                if let Some(Err(e)) = joined {
                    warn!(error = ?e, "SOCKS5 connection task panicked or was cancelled");
                }
            }
            accept = listener.accept() => {
                let (stream, peer) = match accept {
                    Ok(pair) => pair,
                    Err(e) => {
                        // EMFILE/ENFILE 等资源压力通常是瞬态；不能让整个监听服务
                        // 因一次 accept 失败永久退出。短退避也避免错误热循环。
                        warn!(error = %e, "SOCKS5 accept failed; retrying");
                        tokio::select! {
                            _ = cancel.cancelled() => {
                                connections.shutdown().await;
                                return Ok(());
                            }
                            _ = tokio::time::sleep(Duration::from_millis(100)) => {}
                        }
                        continue;
                    }
                };

                // FIX-3 并发上限：满即拒（fail-fast）
                let permit = match semaphore.clone().try_acquire_owned() {
                    Ok(p) => p,
                    Err(_) => {
                        counter!(M_CONNS_REJECTED).increment(1);
                        if let Some(suppressed) = reject_log.should_log() {
                            warn!(
                                %peer,
                                max_concurrent = limits.max_concurrent_connections,
                                suppressed,
                                "连接被拒绝：达到 max_concurrent_connections"
                            );
                        }
                        drop(stream);
                        continue;
                    }
                };

                let pool = pool.clone();
                let resolver = resolver.clone();
                let auth = cfg.auth.clone();
                let limits = limits.clone();
                let dial_semaphore = dial_semaphore.clone();
                let buffers = buffers.clone();
                let parent_cancel = cancel.clone();
                connections.spawn(async move {
                    // permit 在 task 退出时自动 release
                    let _permit = permit;
                    if let Err(e) = handle(
                        stream, peer, server_ip, pool, resolver, auth, limits,
                        dial_semaphore, buffers, parent_cancel,
                    )
                    .await
                    {
                        warn!(%peer, error = %e, "socks5 connection failed");
                    }
                });
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle(
    stream: TcpStream,
    peer: SocketAddr,
    server_ip: IpAddr,
    pool: Arc<TunnelPool>,
    resolver: Arc<Resolver>,
    auth: Option<AuthConfig>,
    limits: Arc<LimitsConfig>,
    dial_semaphore: Arc<Semaphore>,
    buffers: Arc<RelayBufferPool>,
    parent_cancel: CancellationToken,
) -> Result<()> {
    stream.set_nodelay(true)?;
    // wildcard 监听时 cfg.bind.ip() 是 0.0.0.0/::，不能把它作为 UDP
    // ASSOCIATE 的 BND.ADDR 回给客户端；使用这条 TCP 连接实际到达的本地 IP。
    let local_server_ip = stream.local_addr().map_or(server_ip, |addr| addr.ip());

    // FIX-3 握手超时
    let hs = tokio::time::timeout(
        limits.handshake_timeout,
        handshake_and_read_command(stream, &auth, &limits, peer),
    )
    .await;

    let (proto, cmd, target) = match hs {
        Ok(Ok(v)) => v,
        Ok(Err(e)) => return Err(e),
        Err(_) => {
            counter!(M_HANDSHAKE_TIMEOUT).increment(1);
            debug!(%peer, "socks5 握手超时");
            return Ok(());
        }
    };

    // 支持的命令分发
    match cmd {
        Socks5Command::TCPConnect => {
            // 继续往下走
        }
        Socks5Command::UDPAssociate => {
            // 一个 UDP ASSOCIATE 自始至终用同一条隧道。
            let Some(slot) = pool.pick_for_udp() else {
                counter!(M_CONNS_REJECTED).increment(1);
                counter!(M_CONNS_REJECTED_UNHEALTHY).increment(1);
                proto.reply_error(&ReplyError::GeneralFailure).await?;
                return Ok(());
            };
            // 和 CONNECT 一样：启动后先等第一次地址族选择（有上限）。
            slot.families.wait_until_settled().await;
            return handle_udp_associate(
                proto,
                peer,
                local_server_ip,
                slot,
                resolver,
                parent_cancel,
                limits.idle_timeout,
            )
            .await;
        }
        Socks5Command::TCPBind => {
            debug!(%peer, "BIND not supported");
            proto.reply_error(&ReplyError::CommandNotSupported).await?;
            return Ok(());
        }
    }

    // 把这个请求分给一条隧道：健康的隧道里最近新建连接最少的那一条（见
    // `crate::pool`）。从这里到连上为止，它都算在那条隧道「还没连上的请求」里。
    //
    // 没有隧道可用（全部被各自的 supervisor 判为不健康）时，不再进入 DNS +
    // 拨号路径。一个失败拨号最多会并行预分配多组 smoltcp RX/TX buffer；浏览器
    // 的自动重试风暴会因此把外部线路故障放大成内存和 CPU 压力。返回标准
    // SOCKS5 GeneralFailure 让客户端快速退避，有隧道恢复后新请求自动放行。
    let Some(assigned) = pool.pick() else {
        counter!(M_CONNS_REJECTED).increment(1);
        counter!(M_CONNS_REJECTED_UNHEALTHY).increment(1);
        debug!(%peer, %target, "no healthy tunnel; rejecting upstream dial");
        proto.reply_error(&ReplyError::GeneralFailure).await?;
        return Ok(());
    };
    let slot = assigned.slot().clone();

    // `[egress] family = "auto"`：启动后第一次检测出结果之前稍等（有上限），
    // 免得头几秒的连接落到有问题的那一族上。之后这一步立即返回。放在取建连
    // permit 之前，等待期间不占建连名额。
    slot.families.wait_until_settled().await;

    // permit 只覆盖 DNS + 上游建连；进入 relay 后即释放，不压低已建立长连接并发。
    let _dial_permit = match dial_semaphore.try_acquire_owned() {
        Ok(permit) => permit,
        Err(_) => {
            counter!(M_CONNS_REJECTED).increment(1);
            counter!(M_CONNS_REJECTED_DIAL_PRESSURE).increment(1);
            debug!(%peer, %target, "pending dial limit reached; rejecting request");
            proto.reply_error(&ReplyError::GeneralFailure).await?;
            return Ok(());
        }
    };

    slot.families
        .note_request(matches!(target, TargetAddr::Ip(addr) if addr.is_ipv4()));

    // v0.2.1：解析为候选列表（v6 优先，v4 兜底）
    let candidates = match resolve_target(&resolver, &target).await {
        Ok(c) => c,
        Err(e) => {
            warn!(%peer, %target, error = %e, "address resolution failed");
            proto.reply_error(&ReplyError::HostUnreachable).await?;
            return Ok(());
        }
    };

    // 在分到的那条隧道上拨号；upstream_addr 是实际连上的地址。
    let (upstream_addr, upstream) = match dial_upstream(&slot, candidates, &limits).await {
        Ok(v) => {
            // 业务拨号成败是健康判定的第三个信号。没有它，supervisor 对
            // 「探针全绿但业务全挂」的选择性出口故障是完全失明的。记在
            // 这条隧道自己的账上：别的隧道拨不通不该算到它头上。
            slot.egress.record(true);
            slot.note_dial_result(true);
            v
        }
        Err(e) => {
            // TunnelNotReady 是我们自己在重建窗口里主动拒绝的，不代表出口
            // 有问题；把它算进失败率会让重建期间的正常拒绝反过来触发下一轮
            // 重建，形成自激循环。FamilyNotAllowed 同理：那是 strict_family
            // 配置要求的拒绝，一次拨号都没有发出去。
            let reply = match &e {
                Error::TunnelNotReady => {
                    log_dial_failure(peer, &target, &e);
                    ReplyError::GeneralFailure
                }
                Error::FamilyNotAllowed(_) => {
                    // 只记专门的计数：`conns_rejected_total` 是资源和健康
                    // 原因的拒绝，用来看过载，不该混进配置要求的拒绝。
                    counter!(M_CONNS_REJECTED_FAMILY).increment(1);
                    debug!(%peer, %target, error = %e, "target rejected by strict_family");
                    ReplyError::NetworkUnreachable
                }
                Error::FamilyLookupFailed(_) => {
                    // 解析的问题，一次拨号都没有发出去：和解析失败一样处理，
                    // 不算到出口头上。
                    warn!(%peer, %target, error = %e, "address resolution failed");
                    ReplyError::HostUnreachable
                }
                _ => {
                    slot.egress.record(false);
                    slot.note_dial_result(false);
                    log_dial_failure(peer, &target, &e);
                    ReplyError::HostUnreachable
                }
            };
            proto.reply_error(&reply).await?;
            return Ok(());
        }
    };
    drop(_dial_permit);
    // 连上了：不再算作这条隧道「还没连上的请求」。
    drop(assigned);

    let client = proto.reply_success(upstream_addr).await?;
    let connection = slot.connection_opened();
    debug!(%peer, %upstream_addr, tunnel = slot.index(), "socks5 connect established");

    // FIX-3 idle 超时 + 双向 relay
    let (bytes_up, bytes_down) = relay_with_idle_timeout(
        client,
        upstream,
        limits.idle_timeout,
        buffers,
        limits.relay_close_grace,
    )
    .await?;
    connection.closed(bytes_up, bytes_down);
    debug!(%peer, %upstream_addr, bytes_up, bytes_down, "socks5 connection closed");
    Ok(())
}

/// 连接目标不可达时浏览器通常会立即并发重试。逐连接 `warn!` 会把一个上游故障
/// 放大成 journald 洪水和格式化 CPU；保留 debug 明细，同时每 2 秒最多输出一条
/// 聚合 warn，并报告期间抑制的条数。Prometheus 的 dial failure/timeout counter
/// 仍逐次精确计数，不受日志采样影响。
fn log_dial_failure(peer: SocketAddr, target: &TargetAddr, error: &Error) {
    struct State {
        last: Instant,
        suppressed: u64,
    }

    static STATE: OnceLock<std::sync::Mutex<State>> = OnceLock::new();
    const INTERVAL: Duration = Duration::from_secs(2);

    debug!(%peer, %target, %error, "all upstream candidates failed");
    let state = STATE.get_or_init(|| {
        std::sync::Mutex::new(State {
            last: Instant::now() - INTERVAL,
            suppressed: 0,
        })
    });
    let mut state = state
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if state.last.elapsed() >= INTERVAL {
        let suppressed = std::mem::take(&mut state.suppressed);
        state.last = Instant::now();
        warn!(
            %peer,
            %target,
            %error,
            suppressed_since_last = suppressed,
            "upstream dial failures (rate limited)"
        );
    } else {
        state.suppressed = state.suppressed.saturating_add(1);
    }
}

async fn handshake_and_read_command(
    stream: TcpStream,
    auth: &Option<AuthConfig>,
    limits: &LimitsConfig,
    peer: SocketAddr,
) -> Result<(
    fast_socks5::server::Socks5ServerProtocol<TcpStream, fast_socks5::server::states::CommandRead>,
    Socks5Command,
    TargetAddr,
)> {
    let proto = match auth {
        None => Socks5ServerProtocol::accept_no_auth(stream).await?,
        Some(a) => {
            let (proto, ok) = Socks5ServerProtocol::accept_password_auth(stream, |u, p| {
                bool::from(u.as_bytes().ct_eq(a.username.as_bytes()))
                    & bool::from(p.as_bytes().ct_eq(a.password.as_bytes()))
            })
            .await?;
            if !ok {
                // FIX-3 鉴权失败延迟（防暴破）
                counter!(M_AUTH_FAIL).increment(1);
                warn!(%peer, "socks5 auth failed; sleeping {:?} before drop", limits.auth_fail_sleep);
                tokio::time::sleep(limits.auth_fail_sleep).await;
                return Err(Error::other("auth failed"));
            }
            proto
        }
    };
    let (proto, cmd, target) = proto.read_command().await?;
    Ok((proto, cmd, target))
}

/// 处理 SOCKS5 UDP ASSOCIATE。`slot`：这个 ASSOCIATE 用的那条隧道。
async fn handle_udp_associate(
    proto: fast_socks5::server::Socks5ServerProtocol<
        TcpStream,
        fast_socks5::server::states::CommandRead,
    >,
    peer: SocketAddr,
    server_ip: IpAddr,
    slot: Arc<TunnelSlot>,
    resolver: Arc<Resolver>,
    parent_cancel: CancellationToken,
    idle_timeout: Duration,
) -> Result<()> {
    let relay_bind = match UdpSocket::bind(SocketAddr::new(server_ip, 0)).await {
        Ok(s) => s,
        Err(e) => {
            warn!(%peer, error = %e, "udp relay bind failed");
            proto.reply_error(&ReplyError::GeneralFailure).await?;
            return Ok(());
        }
    };
    let relay_addr = relay_bind.local_addr()?;
    debug!(%peer, %relay_addr, "udp associate: relay bound");

    let mut control = proto.reply_success(relay_addr).await?;
    let relay_token = parent_cancel.child_token();
    let _active = ActiveUdpAssociate::new();

    let mut relay_handle = AbortOnDropHandle::new({
        let resolver = resolver.clone();
        let token = relay_token.clone();
        tokio::spawn(async move {
            if let Err(e) = udp::run_relay(
                relay_bind,
                slot.tunnel.clone(),
                resolver,
                slot.families.clone(),
                peer.ip(),
                idle_timeout,
                token,
            )
            .await
            {
                warn!(error = %e, "udp relay exited with error");
            }
        })
    });

    let mut buf = [0u8; 16];
    let relay_completed = tokio::select! {
        biased;
        _ = parent_cancel.cancelled() => false,
        result = &mut relay_handle => {
            if let Err(e) = result {
                warn!(error = ?e, "udp relay task failed");
            }
            true
        }
        result = control.read(&mut buf) => {
            if let Err(e) = result {
                debug!(%peer, error = %e, "udp associate control stream failed");
            } else {
                debug!(%peer, "udp associate: client closed control stream");
            }
            false
        }
    };

    relay_token.cancel();
    if !relay_completed
        && tokio::time::timeout(Duration::from_secs(2), &mut relay_handle)
            .await
            .is_err()
    {
        relay_handle.abort();
        let _ = relay_handle.await;
    }
    Ok(())
}

/// v0.2.1：双栈解析，返回候选 SocketAddr 列表（v6 优先在前）。
/// - IP 类型目标：原样单条
/// - Domain：并发查 A + AAAA，按 happy-eyeballs 顺序排
async fn resolve_target(resolver: &Resolver, target: &TargetAddr) -> Result<Resolved> {
    match target {
        TargetAddr::Ip(sa) => Ok(Resolved::known(vec![*sa])),
        TargetAddr::Domain(host, port) => resolver.resolve(host, *port).await,
    }
}

/// 在 `slot` 这条隧道上拨 `candidates`，返回连上的地址和连接。
async fn dial_upstream(
    slot: &Arc<TunnelSlot>,
    candidates: Resolved,
    limits: &LimitsConfig,
) -> Result<(SocketAddr, TunnelTcpConnection)> {
    let plan = dial_plan(
        candidates,
        slot.tunnel.has_ipv6(),
        &slot.families,
        limits.max_dial_candidates,
    )?;
    let choice = plan.choice();
    let tunnel = slot.tunnel.clone();
    let (result, report) = staggered_dial(
        plan,
        DialTiming::from_limits(limits),
        slot.as_ref(),
        move |addr| {
            let tunnel = tunnel.clone();
            async move { tunnel.dial_tcp(addr).await }
        },
    )
    .await;
    // 两族之间做了取舍的拨号：把结果记到这条隧道的账上，下一个请求据此决定
    // 先拨哪一族。
    if let Some(outcome) = dial_outcome(choice, &result, report) {
        slot.families.learn(outcome);
    }
    result
}

/// 把 DNS 候选排成这次拨号要试的地址（见 [`DialPlan`]）。
///
/// 1. 隧道无 IPv6 出口时丢弃 v6 候选：否则会向 netstack 发起注定
///    `Ipv6NotSupported` 的拨号，浪费一次 socket 分配。仅 v6 而隧道无 v6 时直接
///    报不可达。
/// 2. 按出口地址族的选择分组（见 `crate::family`）：选定了某一族时，有这一族
///    地址的目标只留这一族；两族都用时，这条隧道上最近拨得通的那一族先拨，
///    另一族作为后备。
/// 3. 去重，再截到 `max_candidates`。截断放在最后，名额才不会被筛掉的那一族占走。
///
/// 选定了只用某一族、而这一族地址的 DNS 查询没有得到回答时不排计划，报
/// [`Error::FamilyLookupFailed`]：见 [`FamilySelector::require_answer`]。
pub(crate) fn dial_plan(
    resolved: Resolved,
    tunnel_has_ipv6: bool,
    families: &FamilySelector,
    max_candidates: usize,
) -> Result<DialPlan> {
    let Resolved {
        addrs: candidates,
        v4_unknown,
        v6_unknown,
    } = resolved;
    if candidates.is_empty() {
        return Err(Error::other("no upstream candidates"));
    }
    let reachable: Vec<SocketAddr> = if tunnel_has_ipv6 {
        candidates
    } else {
        let v4_only: Vec<SocketAddr> = candidates.into_iter().filter(|a| a.is_ipv4()).collect();
        if v4_only.is_empty() {
            return Err(Error::other(
                "target resolved to IPv6 only, but tunnel has no IPv6 route",
            ));
        }
        v4_only
    };
    // 隧道没有 IPv6 出口时，AAAA 问没问到都一样：反正用不上。
    families.require_answer(&reachable, v4_unknown, v6_unknown && tunnel_has_ipv6)?;
    let mut plan = families.plan(reachable)?;
    plan.dedup_and_truncate(max_candidates);
    Ok(plan)
}

/// 一次拨号的节拍。
#[derive(Debug, Clone, Copy)]
pub(crate) struct DialTiming {
    /// 同一组里相邻两个地址之间错开多久（`happy_eyeballs_delay`）。
    pub stagger: Duration,
    /// 先拨的那一族过了这么久还没连上，就开始拨另一族
    /// （`family_fallback_delay`）。
    pub fallback_after: Duration,
    /// 整次拨号的时间上限（`connect_timeout`）。
    pub total: Duration,
    /// 同时在飞的拨号数上限（`max_parallel_dials`）。
    pub max_parallel: usize,
}

impl DialTiming {
    fn from_limits(limits: &LimitsConfig) -> Self {
        Self {
            stagger: limits.happy_eyeballs_delay,
            fallback_after: limits.family_fallback_delay,
            total: limits.connect_timeout,
            max_parallel: limits.max_parallel_dials,
        }
    }
}

/// 拨号过程中发生的事，由隧道记进自己的指标和「最近新建」统计。
pub(crate) trait DialEvents: Sync {
    /// 发起了一次拨号。`extra`：这个请求的第二个及以后的地址。
    fn attempt(&self, extra: bool);
    /// 一个地址拨号失败。
    fn failure(&self);
    /// 整次拨号超时。
    fn timeout(&self);
}

impl DialEvents for TunnelSlot {
    fn attempt(&self, extra: bool) {
        self.note_dial_attempt(extra);
    }

    fn failure(&self) {
        self.note_dial_failure();
    }

    fn timeout(&self) {
        self.note_dial_timeout();
    }
}

/// 一次拨号里后备那一族（见 [`DialPlan::fallback`]）的经过。
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(crate) struct DialReport {
    /// 后备那一族有没有被拨过。
    pub fallback_tried: bool,
    /// 后备那一族有没有拨号明确失败。
    pub fallback_failed: bool,
}

/// 由一次拨号的结果得出要记进拨号记忆的内容；这次拨号没有在两族之间做取舍
/// （`choice` 为 `None`）时没有可记的。
fn dial_outcome<C>(
    choice: Option<Family>,
    result: &Result<(SocketAddr, C)>,
    report: DialReport,
) -> Option<DialOutcome> {
    let first = choice?;
    let winner = match result {
        Ok((addr, _)) => Some(Family::of(addr)),
        // 隧道正在重建时的拒绝说明不了哪一族通不通。
        Err(Error::TunnelNotReady) => return None,
        Err(_) => None,
    };
    Some(DialOutcome {
        first,
        winner,
        fallback_tried: report.fallback_tried,
        fallback_failed: report.fallback_failed,
    })
}

/// 有界的错峰拨号：把 `plan` 里的地址依次试到有一个连上为止。
///
/// - 先拨的那一组（`plan.first`）：第一个地址立刻拨，之后每隔 `stagger` 再拨
///   一个，同时在飞的不超过 `max_parallel`；在飞的全部失败时不等计时器，立刻
///   拨下一个。
/// - 后备组（`plan.fallback`，另一族的地址）：先拨的那一组全部失败，或者过了
///   `fallback_after` 还没有连上，才开始拨。因为超时才开始的，之后优先拨后备
///   组剩下的地址——先拨的那一族已经被证明至少是慢的。此时在飞的已经到了
///   上限的话，取消最晚发出的那一个给后备组腾位置。
/// - 整次拨号超过 `total` 就放弃。
///
/// 同时返回后备组的经过，供调用方更新拨号记忆。
async fn staggered_dial<C, D, Fut, E>(
    plan: DialPlan,
    timing: DialTiming,
    events: &E,
    dial: D,
) -> (Result<(SocketAddr, C)>, DialReport)
where
    C: Send + 'static,
    D: Fn(SocketAddr) -> Fut + Clone + Send + Sync + 'static,
    Fut: Future<Output = Result<C>> + Send + 'static,
    E: DialEvents + ?Sized,
{
    let mut report = DialReport::default();
    // 排队等着拨的地址；`bool` = 是不是后备组的。
    let mut queue: VecDeque<(SocketAddr, bool)> =
        plan.first.into_iter().map(|addr| (addr, false)).collect();
    // 还没放行的后备组。
    let mut held: VecDeque<SocketAddr> = plan.fallback.into();
    if queue.is_empty() {
        queue.extend(held.drain(..).map(|addr| (addr, true)));
    }
    if queue.is_empty() {
        return (Err(Error::other("no usable upstream candidates")), report);
    }

    let max_parallel = timing.max_parallel.max(1);
    let mut attempts = JoinSet::new();
    // 先拨的那一组里发出去的拨号，按发出的先后；腾位置时从最晚的取消起。
    let mut first_group = Vec::new();
    let mut attempted = 0usize;
    let mut last_error: Option<Error> = None;

    let deadline = tokio::time::sleep(timing.total);
    let launch = tokio::time::sleep(timing.stagger);
    let open_fallback = tokio::time::sleep(timing.fallback_after);
    tokio::pin!(deadline);
    tokio::pin!(launch);
    tokio::pin!(open_fallback);

    // 发出队首那个地址的拨号，并重置错峰计时器。
    macro_rules! launch_next {
        () => {
            if let Some((addr, is_fallback)) = queue.pop_front() {
                events.attempt(attempted > 0);
                attempted += 1;
                let next_dial = dial.clone();
                let handle =
                    attempts.spawn(async move { (addr, is_fallback, next_dial(addr).await) });
                if is_fallback {
                    report.fallback_tried = true;
                } else {
                    first_group.push(handle);
                }
                launch
                    .as_mut()
                    .reset(tokio::time::Instant::now() + timing.stagger);
            }
        };
    }
    // 放行后备组：排到队伍最前面。
    macro_rules! release_fallback {
        () => {
            for addr in held.drain(..).rev() {
                queue.push_front((addr, true));
            }
        };
    }

    launch_next!();

    loop {
        if attempts.is_empty() {
            if queue.is_empty() {
                if held.is_empty() {
                    break;
                }
                // 先拨的那一组全部失败了。
                release_fallback!();
            }
            // 在飞的全部失败时，不必白等错峰计时器。
            launch_next!();
        }

        tokio::select! {
            biased;
            joined = attempts.join_next(), if !attempts.is_empty() => {
                match joined {
                    Some(Ok((addr, _, Ok(connection)))) => {
                        attempts.shutdown().await;
                        return (Ok((addr, connection)), report);
                    }
                    Some(Ok((addr, is_fallback, Err(e)))) => {
                        events.failure();
                        report.fallback_failed |= is_fallback;
                        debug!(%addr, error = %e, "upstream candidate failed");
                        last_error = Some(e);
                    }
                    // 给后备组腾位置时我们自己取消的，不算失败。
                    Some(Err(e)) if e.is_cancelled() => {}
                    Some(Err(e)) => {
                        last_error = Some(Error::other(format!("dial task failed: {e}")));
                    }
                    None => {}
                }
            }
            _ = &mut open_fallback, if !held.is_empty() => {
                debug!(
                    waited = ?timing.fallback_after,
                    "first address family still not connected; trying the other one as well"
                );
                release_fallback!();
                if attempts.len() >= max_parallel {
                    if let Some(position) =
                        first_group.iter().rposition(|handle| !handle.is_finished())
                    {
                        first_group.remove(position).abort();
                    }
                }
                launch_next!();
            }
            _ = &mut launch, if !queue.is_empty() && attempts.len() < max_parallel => {
                launch_next!();
            }
            _ = &mut deadline => {
                events.timeout();
                attempts.shutdown().await;
                return (
                    Err(Error::other(format!(
                        "upstream dial timed out after {:?} ({} candidates started)",
                        timing.total, attempted
                    ))),
                    report,
                );
            }
        }
    }

    // 隧道正在重建时的拒绝要原样交回去：调用方不把它算作出口故障。
    if matches!(last_error, Some(Error::TunnelNotReady)) {
        return (Err(Error::TunnelNotReady), report);
    }
    let detail = last_error
        .map(|e| e.to_string())
        .unwrap_or_else(|| "no dial result".to_owned());
    (
        Err(Error::other(format!(
            "all {attempted} upstream candidates failed; last error: {detail}"
        ))),
        report,
    )
}

/// 带 idle 超时的双向 relay。上下行共享一个活动计时器；任一方向成功
/// 传输都会续期，避免持续下载/上传被另一个空闲方向误杀。
///
/// v0.3.1 修复（Bug #3）：两个方向通过 `CancellationToken` 协调，任一方向
/// EOF / 错误 / idle 超时都会立刻 cancel 对端并 shutdown 自己的写半边——
/// 对端从阻塞的 read 上立刻返回 0 字节并退出。
///
/// v0.3.2 修复（Bug #1 outer-timeout）：原版的 `timeout(idle + 500ms, try_join!)`
/// 按「连接总生命周期」墙钟计时，任何活过 idle 窗的正常连接都会被错杀；并且
/// 兜底分支 drop 两个 JoinHandle 不会 abort task（tokio 语义：drop = detach），
/// 这两个 task 会带着 socket 继续 detach 跑到 idle 才退，期间还在占 fd 与并发槽。
/// 现在改成：
///   1) 字节计数走 Arc<AtomicU64>，被 abort 也能拿回 partial；
///   2) 不再 try_join!（任一 Err 会丢另一侧）；
///   3) `coordinate_relay` 等第一侧退出 → 给对端 `grace` → 还不退就 abort
///      并 await 回收 JoinError，绝不让 task 泄漏。
///
/// 行为变化（v0.3.2）：不再有「连接总生命周期上限」。长连接（HTTP/2、SSH、
/// WebSocket）只要持续有数据/keepalive 落在 idle 窗内就会一直保活。
///
/// 返回 `(bytes_up, bytes_down)` 是 atomic-snapshot：极端情况下若对端在 grace
/// 超时后被 abort，对应方向可能少计已经写到 socket 但 fetch_add 未发生的字节
/// （write_all 不是 cancel 检测点；只有 write_all Ok 才 fetch_add，所以 atomic
/// 严格 ≤ 实际写出字节，metric 不会虚高）。
async fn relay_with_idle_timeout(
    client: TcpStream,
    upstream: TunnelTcpConnection,
    idle: Duration,
    buffers: Arc<RelayBufferPool>,
    grace: Duration,
) -> Result<(u64, u64)> {
    // into_split 给出的读半边有 readable / try_read，可以等到真有数据再拿缓冲。
    let (client_r, mut client_w) = client.into_split();
    let send_buffers = buffers.clone();
    let recv_buffers = buffers;
    let upstream = Arc::new(upstream);
    let up_for_send = upstream.clone();
    let up_for_recv = upstream;

    let token = CancellationToken::new();
    let send_token = token.clone();
    let recv_token = token.clone();
    let activity = Arc::new(Notify::new());
    let send_activity = activity.clone();
    let recv_activity = activity.clone();

    // 整条连接唯一的 idle watcher。它只发 cancel，两个 relay task
    // 仍由 coordinate_relay 优雅等待/超时 abort 并 reap。
    let idle_token = token.clone();
    let idle_watch = AbortOnDropHandle::new(tokio::spawn(async move {
        let deadline = tokio::time::sleep(idle);
        tokio::pin!(deadline);
        loop {
            tokio::select! {
                biased;
                _ = idle_token.cancelled() => return,
                _ = activity.notified() => {
                    deadline.as_mut().reset(tokio::time::Instant::now() + idle);
                }
                _ = &mut deadline => {
                    counter!(M_IDLE_TIMEOUT).increment(1);
                    idle_token.cancel();
                    return;
                }
            }
        }
    }));

    // 字节计数：放在 atomic，task 被 abort 仍能拿回已经传输的 partial 值。
    // Ordering::Relaxed 足够——`JoinHandle::await` 自身提供 happens-before，
    // load 在两个 task 都 join 完成之后才发生，单调累加无需 SeqCst。
    let up_bytes = Arc::new(AtomicU64::new(0));
    let down_bytes = Arc::new(AtomicU64::new(0));
    let up_bytes_t = up_bytes.clone();
    let down_bytes_t = down_bytes.clone();

    // 两个方向都只在有数据可读时才占一块中继缓冲（见 `relay_buf` 模块）：
    // 数据源源不断时一直拿着同一块，读不到数据时先还回去再等。

    // client → upstream
    let send = tokio::spawn(async move {
        let mut buf: Option<RelayBuffer> = None;
        loop {
            if send_token.is_cancelled() {
                break;
            }
            match wait_ready(client_r.readable(), &send_token, || buf = None).await {
                Some(Ok(())) => {}
                // 被取消，或 socket 出错
                _ => break,
            }
            let chunk = buf.get_or_insert_with(|| send_buffers.get());
            let n = match client_r.try_read(chunk) {
                Ok(0) => break,
                Ok(n) => n,
                // readable 允许误报；回去重新等
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => continue,
                Err(_) => break, // 读出错（含对端 reset）
            };
            if up_for_send.write_all(&chunk[..n]).await.is_err() {
                break;
            }
            up_bytes_t.fetch_add(n as u64, Ordering::Relaxed);
            send_activity.notify_one();
        }
        drop(buf);
        // 关 upstream 写半边——让对端 recv read 立刻拿到 0
        up_for_send.shutdown();
        send_token.cancel();
    });

    // upstream → client
    let recv = tokio::spawn(async move {
        let mut buf: Option<RelayBuffer> = None;
        loop {
            if recv_token.is_cancelled() {
                break;
            }
            match wait_ready(up_for_recv.readable(), &recv_token, || buf = None).await {
                Some(Ok(())) => {}
                // 被取消，或隧道这一代已经退休
                _ => break,
            }
            let chunk = buf.get_or_insert_with(|| recv_buffers.get());
            // readable 之后这次读通常立刻返回（有数据，或者 EOF）。仍然和取消
            // 一起等：万一它要等，取消时也能马上退出。
            let n = tokio::select! {
                biased;
                _ = recv_token.cancelled() => break,
                r = up_for_recv.read(chunk) => match r {
                    Ok(n) => n,
                    Err(_) => break,
                },
            };
            if n == 0 {
                break;
            }
            if client_w.write_all(&chunk[..n]).await.is_err() {
                break;
            }
            down_bytes_t.fetch_add(n as u64, Ordering::Relaxed);
            recv_activity.notify_one();
        }
        drop(buf);
        // 关 client 写半边——让对端 send 的 client_r.read 立刻拿到 0
        let _ = client_w.shutdown().await;
        recv_token.cancel();
    });

    // 不设「连接总寿命」；只由共享 watcher 根据双向最后活动判定 idle。
    coordinate_relay(send, recv, grace).await;
    token.cancel();
    if let Err(e) = idle_watch.await {
        if e.is_panic() {
            warn!(panic = ?e, "idle watcher panicked");
        }
    }

    Ok((
        up_bytes.load(Ordering::Relaxed),
        down_bytes.load(Ordering::Relaxed),
    ))
}

/// 等 `ready` 完成。它不能立刻完成时先调用 `before_waiting`（中继任务在这里
/// 归还缓冲）再等；等待期间被取消则返回 `None`。
async fn wait_ready<F: std::future::Future>(
    ready: F,
    cancel: &CancellationToken,
    before_waiting: impl FnOnce(),
) -> Option<F::Output> {
    tokio::pin!(ready);
    tokio::select! {
        biased;
        output = &mut ready => return Some(output),
        _ = std::future::ready(()) => {}
    }
    before_waiting();
    tokio::select! {
        biased;
        _ = cancel.cancelled() => None,
        output = &mut ready => Some(output),
    }
}

/// 等任一 JoinHandle 完成；之后给对端 `grace`，到点再 abort 并 await 回收。
///
/// 调用约定：两个 task 自身在退出前已经把对端的 CancellationToken cancel 掉、
/// 把自己写半边 shutdown 掉，所以 `grace` 只是兜底（对端通常在毫秒级就响应）。
/// 被 abort 的 task 仍然会被 `await` 一次——这是 tokio 文档要求的，否则
/// `JoinError` 不会被消费、cleanup 不会跑完。
///
/// 区分 `JoinError`：`is_cancelled()` 是预期的 abort 路径（静默）；`is_panic()`
/// 表示 relay loop 里 panic 了，必须 `warn!` 出来，否则运维不可见。
///
/// 提取成 `pub(crate)` 泛型 helper 是为了单元测试——它不依赖 TcpStream /
/// TcpConnection，可以用普通 `tokio::spawn` 的 `JoinHandle<()>` 直接覆盖。
pub(crate) async fn coordinate_relay(
    a: tokio::task::JoinHandle<()>,
    b: tokio::task::JoinHandle<()>,
    grace: Duration,
) {
    // 调用方 future 如果被上层取消（例如服务停机的 JoinSet::shutdown），
    // 普通 JoinHandle 的 Drop 会 detach。在首个 await 前包装为 abort-on-drop，
    // 保证取消路径同样回收 socket/buffer 任务。
    let mut a = AbortOnDropHandle::new(a);
    let mut b = AbortOnDropHandle::new(b);
    // v0.3.2 修复：原版 select! 用 `_ =` 把 first-completes 的 JoinResult 吞掉了，
    // 若先完成那侧自己 panic（不是被 abort）panic 信息会被 drop，运维不可见。
    // 改成 `r =` 拿到 JoinResult 再 surface panic；对端的 panic 在它 grace
    // 内完成路径（timeout Ok(Err)）和 abort 路径（timeout Err → await reap）
    // 两条都要 check。`warn_if_panic` helper 把 4 个调用点收敛成一个。
    fn warn_if_panic(r: std::result::Result<(), tokio::task::JoinError>) {
        if let Err(e) = r {
            if e.is_panic() {
                warn!(panic = ?e, "relay task panicked");
            }
        }
    }

    tokio::select! {
        biased;
        ra = &mut a => {
            warn_if_panic(ra);
            // 等 b 退出；grace 内完成 → check panic；超时 → abort + reap
            match tokio::time::timeout(grace, &mut b).await {
                Ok(rb) => warn_if_panic(rb),
                Err(_) => {
                    b.abort();
                    warn_if_panic(b.await);
                }
            }
        }
        rb = &mut b => {
            warn_if_panic(rb);
            match tokio::time::timeout(grace, &mut a).await {
                Ok(ra) => warn_if_panic(ra),
                Err(_) => {
                    a.abort();
                    warn_if_panic(a.await);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{EgressConfig, FamilyMode};
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering as AOrdering};
    use tokio::sync::Notify;

    /// 端口已被占用时，bind_listener 必须回可操作错误（含"端口已被占用"），
    /// 而不是裸的 "Address in use"。
    #[tokio::test]
    async fn bind_listener_reports_addr_in_use_actionably() {
        let held = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = held.local_addr().unwrap();
        let err = bind_listener(addr)
            .await
            .expect_err("second bind must fail");
        let msg = err.to_string();
        assert!(
            msg.contains("端口已被占用") && msg.contains("ss -tlnp"),
            "错误应可操作，实际: {msg}"
        );
    }

    /// 端口空闲时应成功绑定。
    #[tokio::test]
    async fn bind_listener_succeeds_on_free_port() {
        assert!(bind_listener("127.0.0.1:0".parse().unwrap()).await.is_ok());
    }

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

    /// 测试里的拨号计划：候选是已知的地址，没有哪一族「没问到」。
    fn dial_plan(
        candidates: Vec<SocketAddr>,
        tunnel_has_ipv6: bool,
        families: &FamilySelector,
        max_candidates: usize,
    ) -> Result<DialPlan> {
        super::dial_plan(
            Resolved::known(candidates),
            tunnel_has_ipv6,
            families,
            max_candidates,
        )
    }

    const V4_A: &str = "192.0.2.1:443";
    const V4_B: &str = "192.0.2.2:443";
    const V4_C: &str = "192.0.2.3:443";
    const V6_A: &str = "[2001:db8::1]:443";
    const V6_B: &str = "[2001:db8::2]:443";

    /// 测试里不关心指标。
    impl DialEvents for () {
        fn attempt(&self, _extra: bool) {}
        fn failure(&self) {}
        fn timeout(&self) {}
    }

    /// 记下每次拨号是不是「同一个请求多拨的地址」，以及失败和超时的次数。
    #[derive(Default)]
    struct RecordedEvents {
        attempts: std::sync::Mutex<Vec<bool>>,
        failures: AtomicUsize,
        timeouts: AtomicUsize,
    }

    impl DialEvents for RecordedEvents {
        fn attempt(&self, extra: bool) {
            self.attempts.lock().unwrap().push(extra);
        }
        fn failure(&self) {
            self.failures.fetch_add(1, AOrdering::SeqCst);
        }
        fn timeout(&self) {
            self.timeouts.fetch_add(1, AOrdering::SeqCst);
        }
    }

    /// 默认的节拍：同族错开 200ms，另一族等 2 秒，整次 8 秒，最多 2 个在飞。
    fn timing() -> DialTiming {
        DialTiming {
            stagger: Duration::from_millis(200),
            fallback_after: Duration::from_secs(2),
            total: Duration::from_secs(8),
            max_parallel: 2,
        }
    }

    #[test]
    fn both_families_are_split_into_first_and_fallback() {
        let dual = families(FamilyMode::Dual, false);
        let candidates = addrs(&[V6_A, V4_A, V6_B, V4_B]);
        let plan = dial_plan(candidates.clone(), true, &dual, 8).unwrap();
        assert_eq!(plan.first, addrs(&[V6_A, V6_B]), "先拨 IPv6");
        assert_eq!(plan.fallback, addrs(&[V4_A, V4_B]), "IPv4 作为后备");
        assert_eq!(plan.choice(), Some(Family::V6));

        let plan = dial_plan(addrs(&[V6_A, V4_A, V6_A, V4_A]), true, &dual, 8).unwrap();
        assert_eq!(
            plan.into_ordered(),
            addrs(&[V6_A, V4_A]),
            "重复的地址只拨一次"
        );

        let plan = dial_plan(candidates, false, &dual, 8).unwrap();
        assert_eq!(
            plan.first,
            addrs(&[V4_A, V4_B]),
            "隧道没有 IPv6 地址时不拨 IPv6"
        );
        assert!(plan.fallback.is_empty());
        assert_eq!(plan.choice(), None, "只剩一族，没有取舍可做");

        assert!(dial_plan(addrs(&[V6_A]), false, &dual, 8).is_err());
        assert!(dial_plan(Vec::new(), true, &dual, 8).is_err());
    }

    /// 截断必须在按地址族筛选之后：否则名额先被另一族占掉，筛完只剩一个候选。
    #[test]
    fn candidate_limit_applies_after_the_family_choice() {
        let ipv6 = families(FamilyMode::Ipv6, false);
        assert_eq!(
            dial_plan(addrs(&[V6_A, V4_A, V4_B, V4_C, V6_B]), true, &ipv6, 2).unwrap(),
            DialPlan::single(addrs(&[V6_A, V6_B]))
        );
    }

    /// 两族都用时，截断要给后备那一族留一个名额：先拨的那一族地址再多，也不能
    /// 让另一族一个都试不到。
    #[test]
    fn candidate_limit_keeps_one_address_of_the_other_family() {
        let dual = families(FamilyMode::Dual, false);
        let plan = dial_plan(addrs(&[V6_A, V6_B, V4_A, V4_B]), true, &dual, 2).unwrap();
        assert_eq!(plan.first, addrs(&[V6_A]));
        assert_eq!(plan.fallback, addrs(&[V4_A]));
    }

    #[test]
    fn ipv6_mode_on_a_tunnel_without_ipv6() {
        let lenient = families(FamilyMode::Ipv6, false);
        assert_eq!(
            dial_plan(addrs(&[V6_A, V4_A]), false, &lenient, 8).unwrap(),
            DialPlan::single(addrs(&[V4_A])),
            "没有 IPv6 出口时退到 IPv4，而不是全部拒绝"
        );
        let strict = families(FamilyMode::Ipv6, true);
        assert!(matches!(
            dial_plan(addrs(&[V6_A, V4_A]), false, &strict, 8),
            Err(Error::FamilyNotAllowed("IPv6"))
        ));
    }

    /// 只用 IPv6 的机器上，AAAA 查询超时（只拿到了 A 记录）：不能把这个请求发到
    /// IPv4 出口上去。隧道本身没有 IPv6 出口时无所谓，照旧走 IPv4。
    #[test]
    fn an_unanswered_aaaa_lookup_does_not_send_the_request_to_ipv4() {
        let ipv6 = families(FamilyMode::Ipv6, false);
        let only_a_answered = || Resolved {
            addrs: addrs(&[V4_A]),
            v4_unknown: false,
            v6_unknown: true,
        };
        assert!(matches!(
            super::dial_plan(only_a_answered(), true, &ipv6, 8),
            Err(Error::FamilyLookupFailed("IPv6"))
        ));
        assert_eq!(
            super::dial_plan(only_a_answered(), false, &ipv6, 8).unwrap(),
            DialPlan::single(addrs(&[V4_A]))
        );
        // 两族都用时照常拨问到的那一族。
        let dual = families(FamilyMode::Dual, false);
        assert_eq!(
            super::dial_plan(only_a_answered(), true, &dual, 8).unwrap(),
            DialPlan::single(addrs(&[V4_A]))
        );
    }

    /// 一次拨号的经过：连上的地址、每个地址是什么时候被拨的、后备组的经过。
    struct Dialed {
        winner: Option<SocketAddr>,
        log: Vec<(SocketAddr, Duration)>,
        report: DialReport,
        took: Duration,
    }

    impl Dialed {
        fn addrs(&self) -> Vec<SocketAddr> {
            self.log.iter().map(|(addr, _)| *addr).collect()
        }

        fn dialed_at(&self, addr: &str) -> Duration {
            let addr: SocketAddr = addr.parse().unwrap();
            self.log
                .iter()
                .find(|(dialed, _)| *dialed == addr)
                .map(|(_, at)| *at)
                .unwrap_or_else(|| panic!("{addr} was never dialed"))
        }
    }

    /// IPv6 地址的表现。
    #[derive(Clone, Copy)]
    enum V6 {
        /// 过这么久连上。
        ConnectsAfter(Duration),
        /// 过这么久失败。
        FailsAfter(Duration),
    }

    /// 按 `selector` 的选择拨 `targets`；IPv4 地址立刻连上，IPv6 地址按 `v6`。
    async fn dial_with(
        selector: &FamilySelector,
        targets: &[&str],
        timing: DialTiming,
        v6: V6,
    ) -> Dialed {
        let plan = dial_plan(addrs(targets), true, selector, 8).unwrap();
        let started = tokio::time::Instant::now();
        let log = Arc::new(std::sync::Mutex::new(Vec::new()));
        let log_by_closure = log.clone();
        let (result, report) = staggered_dial(plan, timing, &(), move |addr| {
            let log = log_by_closure.clone();
            async move {
                log.lock().unwrap().push((addr, started.elapsed()));
                if addr.is_ipv4() {
                    return Ok(());
                }
                match v6 {
                    V6::ConnectsAfter(delay) => {
                        tokio::time::sleep(delay).await;
                        Ok(())
                    }
                    V6::FailsAfter(delay) => {
                        tokio::time::sleep(delay).await;
                        Err(Error::other("synthetic IPv6 failure"))
                    }
                }
            }
        })
        .await;
        let log = log.lock().unwrap().clone();
        Dialed {
            winner: result.ok().map(|(addr, ())| addr),
            log,
            report,
            took: started.elapsed(),
        }
    }

    /// v0.6.0 及之前：IPv6 比错峰间隔（200ms）慢一点，IPv4 就并行发出，一个请求
    /// 在隧道里开出两条新连接。现在 IPv6 有 `family_fallback_delay` 的时间，
    /// 这期间 IPv4 一次都不拨。
    #[tokio::test(start_paused = true)]
    async fn slow_ipv6_no_longer_triggers_a_parallel_ipv4_dial() {
        let dual = families(FamilyMode::Dual, false);
        let dialed = dial_with(
            &dual,
            &[V6_A, V4_A],
            timing(),
            V6::ConnectsAfter(Duration::from_secs(1)),
        )
        .await;
        assert!(dialed.winner.unwrap().is_ipv6());
        assert_eq!(dialed.addrs(), addrs(&[V6_A]));
        assert_eq!(dialed.report, DialReport::default());
    }

    /// IPv6 迟迟连不上：过了 `family_fallback_delay` 才拨 IPv4。
    #[tokio::test(start_paused = true)]
    async fn ipv4_is_tried_once_ipv6_has_taken_too_long() {
        let dual = families(FamilyMode::Dual, false);
        let dialed = dial_with(
            &dual,
            &[V6_A, V4_A],
            timing(),
            V6::ConnectsAfter(Duration::from_secs(30)),
        )
        .await;
        assert!(dialed.winner.unwrap().is_ipv4());
        assert_eq!(dialed.addrs(), addrs(&[V6_A, V4_A]));
        assert_eq!(dialed.dialed_at(V4_A), Duration::from_secs(2));
        assert!(dialed.report.fallback_tried);
        assert!(!dialed.report.fallback_failed);
    }

    /// IPv6 明确失败（比如被拒绝）：马上拨 IPv4，不等 `family_fallback_delay`。
    #[tokio::test(start_paused = true)]
    async fn ipv4_is_tried_at_once_when_ipv6_fails() {
        let dual = families(FamilyMode::Dual, false);
        let dialed = dial_with(
            &dual,
            &[V6_A, V4_A],
            timing(),
            V6::FailsAfter(Duration::from_millis(50)),
        )
        .await;
        assert!(dialed.winner.unwrap().is_ipv4());
        assert_eq!(dialed.dialed_at(V4_A), Duration::from_millis(50));
        assert_eq!(dialed.took, Duration::from_millis(50));
    }

    /// 目标有两个 IPv6 地址：同一族的第二个地址仍然只错开 200ms；另一族要等
    /// 2 秒，届时在飞的已到上限，取消最晚发出的那个 IPv6 给 IPv4 腾位置。
    #[tokio::test(start_paused = true)]
    async fn fallback_makes_room_within_the_parallel_limit() {
        let dual = families(FamilyMode::Dual, false);
        let dialed = dial_with(
            &dual,
            &[V6_A, V6_B, V4_A],
            timing(),
            V6::ConnectsAfter(Duration::from_secs(30)),
        )
        .await;
        assert_eq!(dialed.addrs(), addrs(&[V6_A, V6_B, V4_A]));
        assert_eq!(dialed.dialed_at(V6_B), Duration::from_millis(200));
        assert_eq!(dialed.dialed_at(V4_A), Duration::from_secs(2));
        assert!(dialed.winner.unwrap().is_ipv4());
    }

    /// `family_fallback_delay` 设成和 `happy_eyeballs_delay` 一样，就是 v0.6.0
    /// 的行为：IPv4 在 200ms 后并行发出并抢先连上。
    #[tokio::test(start_paused = true)]
    async fn a_short_fallback_delay_restores_the_old_racing() {
        let dual = families(FamilyMode::Dual, false);
        let racing = DialTiming {
            fallback_after: Duration::from_millis(200),
            ..timing()
        };
        let dialed = dial_with(
            &dual,
            &[V6_A, V4_A],
            racing,
            V6::ConnectsAfter(Duration::from_secs(1)),
        )
        .await;
        assert!(dialed.winner.unwrap().is_ipv4());
        assert_eq!(dialed.dialed_at(V4_A), Duration::from_millis(200));
    }

    /// 「只用 IPv6」：IPv6 再慢也等它，IPv4 一次都不会被拨。
    #[tokio::test(start_paused = true)]
    async fn slow_ipv6_never_falls_back_to_ipv4_in_ipv6_mode() {
        let ipv6 = families(FamilyMode::Ipv6, false);
        let dialed = dial_with(
            &ipv6,
            &[V6_A, V4_A],
            timing(),
            V6::ConnectsAfter(Duration::from_secs(3)),
        )
        .await;
        assert!(dialed.winner.unwrap().is_ipv6());
        assert_eq!(dialed.addrs(), addrs(&[V6_A]));
    }

    /// `auto`：检测到 IPv4 出口有问题之后，效果和「只用 IPv6」一样。
    #[tokio::test(start_paused = true)]
    async fn auto_stops_falling_back_once_ipv4_is_known_to_be_bad() {
        use crate::reputation::{ExitCheck, Verdict};

        let auto = families(FamilyMode::Auto, false);
        let slow = V6::ConnectsAfter(Duration::from_secs(3));
        let dialed = dial_with(&auto, &[V6_A, V4_A], timing(), slow).await;
        assert!(
            dialed.winner.unwrap().is_ipv4(),
            "还没有检测结果时两族都用：IPv6 太慢就退到 IPv4"
        );

        auto.observe(&ExitCheck {
            v4: Verdict::ChinaRegion("HTTP 302 跳转到 www.google.com.hk".into()),
            v6: Some(Verdict::Clean),
        });
        let dialed = dial_with(&auto, &[V6_A, V4_A], timing(), slow).await;
        assert!(dialed.winner.unwrap().is_ipv6());
        assert_eq!(dialed.addrs(), addrs(&[V6_A]));
    }

    /// 一条隧道上 IPv6 一直拨不通：头几个请求各多等一轮，之后这条隧道改为先拨
    /// IPv4，IPv6 不再被拨。
    #[tokio::test(start_paused = true)]
    async fn a_tunnel_learns_to_dial_the_family_that_works() {
        let dual = families(FamilyMode::Dual, false);
        let broken = V6::FailsAfter(Duration::from_millis(50));
        let mut rounds = 0;
        while dual.first_choice() == Family::V6 {
            rounds += 1;
            assert!(rounds <= 32, "先拨的那一族一直没有换过来");
            let plan = dial_plan(addrs(&[V6_A, V4_A]), true, &dual, 8).unwrap();
            let choice = plan.choice();
            let (result, report) = staggered_dial(plan, timing(), &(), move |addr| async move {
                if addr.is_ipv4() {
                    Ok(())
                } else {
                    Err(Error::other("synthetic IPv6 failure"))
                }
            })
            .await;
            dual.learn(dial_outcome(choice, &result, report).expect("a choice was made"));
        }
        assert_eq!(rounds, 8, "攒够 8 次结果就换");

        let dialed = dial_with(&dual, &[V6_A, V4_A], timing(), broken).await;
        assert_eq!(dialed.addrs(), addrs(&[V4_A]), "之后只拨 IPv4");
        assert_eq!(dialed.took, Duration::ZERO);
    }

    #[test]
    fn dial_outcome_reports_what_the_memory_needs() {
        let v6: SocketAddr = V6_A.parse().unwrap();
        let v4: SocketAddr = V4_A.parse().unwrap();
        let tried = DialReport {
            fallback_tried: true,
            fallback_failed: false,
        };
        // 没有在两族之间做取舍：没有可记的。
        assert_eq!(dial_outcome(None, &Ok((v6, ())), tried), None);
        assert_eq!(
            dial_outcome(Some(Family::V6), &Ok((v4, ())), tried),
            Some(DialOutcome {
                first: Family::V6,
                winner: Some(Family::V4),
                fallback_tried: true,
                fallback_failed: false,
            })
        );
        let failed: Result<(SocketAddr, ())> = Err(Error::other("all candidates failed"));
        assert_eq!(
            dial_outcome(Some(Family::V6), &failed, DialReport::default()),
            Some(DialOutcome {
                first: Family::V6,
                winner: None,
                fallback_tried: false,
                fallback_failed: false,
            })
        );
        // 隧道正在重建：说明不了哪一族通不通。
        let rebuilding: Result<(SocketAddr, ())> = Err(Error::TunnelNotReady);
        assert_eq!(dial_outcome(Some(Family::V6), &rebuilding, tried), None);
    }

    #[tokio::test]
    async fn staggered_dial_tries_every_candidate_until_success() {
        let candidates: Vec<SocketAddr> = ["192.0.2.1:1", "192.0.2.2:2", "192.0.2.3:3"]
            .into_iter()
            .map(|value| value.parse().unwrap())
            .collect();
        let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
        let seen_for_dial = seen.clone();
        let events = RecordedEvents::default();
        let quick = DialTiming {
            stagger: Duration::from_millis(10),
            total: Duration::from_secs(1),
            ..timing()
        };
        let (result, _) =
            staggered_dial(DialPlan::single(candidates), quick, &events, move |addr| {
                let seen = seen_for_dial.clone();
                async move {
                    seen.lock().unwrap().push(addr);
                    if addr.port() == 3 {
                        Ok("connected")
                    } else {
                        Err(Error::other("synthetic failure"))
                    }
                }
            })
            .await;
        let (addr, value) = result.expect("third candidate should win");

        assert_eq!(addr.port(), 3);
        assert_eq!(value, "connected");
        assert_eq!(seen.lock().unwrap().len(), 3);
        // 第一个地址之后的每一次拨号，都是同一个请求在隧道里多开的连接。
        assert_eq!(*events.attempts.lock().unwrap(), vec![false, true, true]);
        assert_eq!(events.failures.load(AOrdering::SeqCst), 2);
        assert_eq!(events.timeouts.load(AOrdering::SeqCst), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn staggered_dial_gives_up_at_the_total_timeout() {
        let events = RecordedEvents::default();
        let plan = DialPlan {
            first: addrs(&[V6_A]),
            fallback: addrs(&[V4_A]),
        };
        let started = tokio::time::Instant::now();
        let (result, report) = staggered_dial(plan, timing(), &events, |_addr| async {
            tokio::time::sleep(Duration::from_secs(60)).await;
            Ok(())
        })
        .await;
        assert!(result.is_err());
        assert_eq!(started.elapsed(), Duration::from_secs(8));
        assert!(report.fallback_tried);
        assert!(!report.fallback_failed, "超时不是明确的失败");
        assert_eq!(events.timeouts.load(AOrdering::SeqCst), 1);
        assert_eq!(events.failures.load(AOrdering::SeqCst), 0);
    }

    /// 隧道正在重建时的拒绝原样交回，调用方才不会把它算成出口故障。
    #[tokio::test]
    async fn staggered_dial_passes_tunnel_not_ready_through() {
        let (result, _) = staggered_dial(
            DialPlan::single(addrs(&[V4_A, V4_B])),
            timing(),
            &(),
            |_addr| async { Err::<(), _>(Error::TunnelNotReady) },
        )
        .await;
        assert!(matches!(result, Err(Error::TunnelNotReady)));
    }

    #[tokio::test]
    async fn staggered_dial_aborts_and_reaps_losing_attempt() {
        struct ActiveGuard(Arc<AtomicUsize>);
        impl Drop for ActiveGuard {
            fn drop(&mut self) {
                self.0.fetch_sub(1, AOrdering::SeqCst);
            }
        }

        let candidates: Vec<SocketAddr> = ["192.0.2.1:1", "192.0.2.2:2"]
            .into_iter()
            .map(|value| value.parse().unwrap())
            .collect();
        let active = Arc::new(AtomicUsize::new(0));
        let active_for_dial = active.clone();
        let quick = DialTiming {
            stagger: Duration::from_millis(10),
            total: Duration::from_secs(1),
            ..timing()
        };
        let (result, _) = staggered_dial(DialPlan::single(candidates), quick, &(), move |addr| {
            let active = active_for_dial.clone();
            async move {
                active.fetch_add(1, AOrdering::SeqCst);
                let _guard = ActiveGuard(active);
                if addr.port() == 1 {
                    tokio::time::sleep(Duration::from_secs(30)).await;
                    Err(Error::other("should have been aborted"))
                } else {
                    Ok(())
                }
            }
        })
        .await;
        let (addr, ()) = result.expect("second candidate should win");

        assert_eq!(addr.port(), 2);
        assert_eq!(active.load(AOrdering::SeqCst), 0, "loser must be reaped");
    }

    /// 给后备组腾位置时，同时在飞的拨号不超过上限，被取消的那一个确实被回收。
    #[tokio::test(start_paused = true)]
    async fn making_room_for_the_fallback_never_exceeds_the_parallel_limit() {
        struct ActiveGuard(Arc<AtomicUsize>);
        impl Drop for ActiveGuard {
            fn drop(&mut self) {
                self.0.fetch_sub(1, AOrdering::SeqCst);
            }
        }

        let active = Arc::new(AtomicUsize::new(0));
        let peak = Arc::new(AtomicUsize::new(0));
        let (active_for_dial, peak_for_dial) = (active.clone(), peak.clone());
        let plan = DialPlan {
            first: addrs(&[V6_A, V6_B]),
            fallback: addrs(&[V4_A, V4_B]),
        };
        let (result, report) = staggered_dial(plan, timing(), &(), move |_addr| {
            let (active, peak) = (active_for_dial.clone(), peak_for_dial.clone());
            async move {
                let now = active.fetch_add(1, AOrdering::SeqCst) + 1;
                peak.fetch_max(now, AOrdering::SeqCst);
                let _guard = ActiveGuard(active);
                // 哪个地址都连不上。
                tokio::time::sleep(Duration::from_secs(60)).await;
                Ok(())
            }
        })
        .await;
        assert!(result.is_err());
        assert!(report.fallback_tried);
        assert_eq!(peak.load(AOrdering::SeqCst), 2);
        assert_eq!(active.load(AOrdering::SeqCst), 0, "全部回收");
    }

    /// 一侧 EOF（立刻退出），另一侧合作（监听 notify 后退出）→ 应在 grace 内退出，
    /// 远低于原版 idle+500ms (≈300s) 的错杀窗口。
    #[tokio::test(flavor = "current_thread")]
    async fn coordinate_relay_peer_exits_within_grace() {
        let notify = Arc::new(Notify::new());
        let n2 = notify.clone();

        let a = tokio::spawn(async move { /* 立刻 EOF */ });
        let b = tokio::spawn(async move {
            // 模拟「被对端踢醒后立刻退出」：等 notify
            n2.notified().await;
        });

        // 让 a 先调度完成；模拟 token.cancel() 通知
        tokio::task::yield_now().await;
        notify.notify_one();

        let start = tokio::time::Instant::now();
        coordinate_relay(a, b, Duration::from_millis(50)).await;
        assert!(
            start.elapsed() < Duration::from_secs(1),
            "peer should exit well under 1s, got {:?}",
            start.elapsed()
        );
    }

    /// 一侧 EOF，另一侧死循环不响应 → coordinate_relay 必须 abort 它。
    /// 验证三条不变量：
    ///   1) 进入 task body（entered=true，证明 task 真的被 scheduled 了）
    ///   2) elapsed ∈ [grace, grace+200ms]（abort 时机正确）
    ///   3) abort 之后 100ms 内 ticks 不再增长（证明 abort 真的生效，task 不再跑）
    /// 这套 sentinel 比原方案（loop sleep 之后写 unreachable_code）严格得多——
    /// 旧方案里 sentinel store 是 dead code，alive 恒为 true，witnesses nothing。
    #[tokio::test(flavor = "current_thread")]
    async fn coordinate_relay_aborts_stuck_peer() {
        let entered = Arc::new(AtomicBool::new(false));
        let ticks = Arc::new(AtomicUsize::new(0));
        let entered_t = entered.clone();
        let ticks_t = ticks.clone();

        let a = tokio::spawn(async move { /* 立刻 EOF */ });
        let b = tokio::spawn(async move {
            entered_t.store(true, AOrdering::Relaxed);
            loop {
                ticks_t.fetch_add(1, AOrdering::Relaxed);
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        });

        let grace = Duration::from_millis(100);
        let start = tokio::time::Instant::now();
        coordinate_relay(a, b, grace).await;
        let elapsed = start.elapsed();

        // 不变量 1：task 真的 enter 了（spawn 之后被 scheduled）
        assert!(
            entered.load(AOrdering::Relaxed),
            "b task should have entered its body before abort"
        );
        // 不变量 2：elapsed 在 grace 附近（用 250ms 上界容忍调度抖动）
        assert!(
            elapsed >= grace && elapsed < grace + Duration::from_millis(250),
            "abort should happen right after grace, got {:?}",
            elapsed
        );
        // 不变量 3：abort 之后 task 真的不再跑——再等 100ms，ticks 不应继续累加
        let ticks_after_abort = ticks.load(AOrdering::Relaxed);
        tokio::time::sleep(Duration::from_millis(100)).await;
        let ticks_now = ticks.load(AOrdering::Relaxed);
        assert_eq!(
            ticks_now, ticks_after_abort,
            "task should be aborted, but still ticking: {ticks_after_abort} → {ticks_now}"
        );
    }

    #[tokio::test]
    async fn coordinate_relay_outer_cancellation_aborts_both_tasks() {
        struct DropFlag(Arc<AtomicBool>);
        impl Drop for DropFlag {
            fn drop(&mut self) {
                self.0.store(true, AOrdering::SeqCst);
            }
        }

        let a_dropped = Arc::new(AtomicBool::new(false));
        let b_dropped = Arc::new(AtomicBool::new(false));
        let a_flag = DropFlag(a_dropped.clone());
        let b_flag = DropFlag(b_dropped.clone());
        let a = tokio::spawn(async move {
            let _drop = a_flag;
            std::future::pending::<()>().await;
        });
        let b = tokio::spawn(async move {
            let _drop = b_flag;
            std::future::pending::<()>().await;
        });
        let coordinator = tokio::spawn(coordinate_relay(a, b, Duration::from_secs(30)));
        tokio::task::yield_now().await;
        coordinator.abort();
        let _ = coordinator.await;

        tokio::time::timeout(Duration::from_secs(1), async {
            while !a_dropped.load(AOrdering::SeqCst) || !b_dropped.load(AOrdering::SeqCst) {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("outer cancellation must not detach relay tasks");
    }
}

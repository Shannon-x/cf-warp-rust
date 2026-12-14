//! 周期性健康探针 —— 并发拨号配置的多个 Cloudflare/外部目标，以多数派判断
//! WireGuard、netstack 与真实公网出口是否健康。结果发给 supervisor 恢复状态机。
//!
//! 一轮健康判定由几个独立信号合成：
//!
//! 1. **拨号探针**：经隧道拨 `health.targets`，达到 `min_successes` 即通过。
//! 2. **业务出口成功率**（`EgressStats`）：补上「探针全绿但业务全挂」这个盲区。
//! 3. **WireGuard 会话是否新鲜**：只作为失败原因里的佐证，不单独判死。
//!
//! # 为什么每个「坏消息」都要先复核（v0.5.0）
//!
//! 上报一次故障的代价很高：supervisor 会暂停接受新连接并启动恢复流程。此前
//! 任何一个信号单独亮红灯都会直接上报，于是出现了自激：
//!
//! - 一轮探针失败（一次丢包、探针目标自己限流）→ 立刻判故障 → 30 秒内所有新
//!   连接被拒；
//! - 客户端在拨一批本来就不通的目标（扫描器、失效订阅）→ 业务失败率飙高 →
//!   判「出口降级」→ 好端端的隧道被周期性重建。
//!
//! 现在每个坏消息都要过一道反证：
//!
//! - 探针失败 → 等 `confirm_delay` 再探一轮，两轮都失败才算；
//! - 两轮都失败，但复核期间真实业务仍在成功建连 → 是探针目标的问题，隧道正常；
//! - 业务失败率过高 → 先经隧道拨几个知名站点（`canary_hosts`），过半可达就
//!   说明出口没问题，是客户端自己的目标不通。

use crate::config::HealthConfig;
use crate::dns::Resolver;
use crate::error::Error;
use crate::metrics::{
    M_EGRESS_CANARY_OVERRIDE, M_EGRESS_DEGRADED, M_HANDSHAKE_STALE, M_PROBE_CONFIRM_RECOVERED,
    M_PROBE_FAIL, M_PROBE_OK, M_PROBE_OVERRIDDEN_BY_TRAFFIC, M_PROBE_TARGET_FAIL,
};
use crate::pool::TunnelSlot;
use crate::supervisor::SupervisorEvent;
use crate::tunnel::Tunnel;
use metrics::counter;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{mpsc, Notify};
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, trace, warn};

/// WireGuard 会话超过这么久没有成功握手就视为陈旧。
///
/// 活跃会话的重握手周期约 120s，180s 给了 1.5 倍余量。
const HANDSHAKE_STALE_AFTER: Duration = Duration::from_secs(180);

/// 业务出口连续这么多轮判定为降级，才去做金丝雀对照。
const EGRESS_DEGRADED_ROUNDS: u32 = 2;

/// 上一轮判定为故障时，下一轮最晚这么久之后就开始，而不是等完整的
/// `health.interval`。恢复动作完成后 supervisor 还会立刻触发一轮，所以正常
/// 情况下「恢复 → 重新放行新连接」只需要一次探针的时间。
const UNHEALTHY_INTERVAL: Duration = Duration::from_secs(10);

/// 每个金丝雀域名最多尝试这么多个解析结果。
const CANARY_ADDRS_PER_HOST: usize = 2;

/// 探针循环需要的全部依赖。每条隧道有自己的一个探针循环。
pub struct ProbeContext {
    /// 被探测的那条隧道：经它拨号，看它自己的业务拨号成败。
    pub slot: Arc<TunnelSlot>,
    pub cfg: HealthConfig,
    pub resolver: Arc<Resolver>,
    /// supervisor 在每次恢复动作结束后 notify，让探针立刻复查而不是等下一个周期。
    pub reprobe: Arc<Notify>,
}

/// 解析 `域名:端口` / `IP:端口`。
pub(crate) fn parse_host_port(value: &str) -> Option<(String, u16)> {
    let (host, port) = value.trim().rsplit_once(':')?;
    let port: u16 = port.parse().ok().filter(|port| *port != 0)?;
    let host = host.trim_start_matches('[').trim_end_matches(']');
    if host.is_empty() || host.chars().any(char::is_whitespace) {
        return None;
    }
    Some((host.to_owned(), port))
}

/// 金丝雀对照是否通过：至少一个可达，且可达的不少于一半。
fn canary_passed(reachable: usize, total: usize) -> bool {
    reachable > 0 && reachable * 2 >= total
}

pub async fn probe_loop(
    ctx: ProbeContext,
    tx: mpsc::Sender<SupervisorEvent>,
    cancel: CancellationToken,
) {
    let tunnel_label = ctx.slot.label().to_owned();
    let mut degraded_rounds: u32 = 0;
    // 第一轮立即执行：启动时只验证了 WireGuard 握手，尚未验证公网出口；不能在
    // 第一个 30s 窗口里把半健康隧道暴露为 ready。
    let mut next = tokio::time::Instant::now();

    loop {
        tokio::select! {
            biased;
            _ = cancel.cancelled() => {
                debug!("health probe stopping");
                return;
            }
            _ = ctx.reprobe.notified() => {}
            _ = tokio::time::sleep_until(next) => {}
        }
        let observed_at = std::time::Instant::now();
        let outcome = run_round(&ctx, &mut degraded_rounds).await;
        let interval = if outcome.is_err() {
            ctx.cfg.interval.min(UNHEALTHY_INTERVAL)
        } else {
            ctx.cfg.interval
        };
        let evt = match outcome {
            Ok(()) => {
                trace!("probe ok");
                counter!(M_PROBE_OK, "tunnel" => tunnel_label.clone()).increment(1);
                SupervisorEvent::ProbeOk { observed_at }
            }
            Err(reason) => {
                counter!(M_PROBE_FAIL, "tunnel" => tunnel_label.clone()).increment(1);
                SupervisorEvent::ProbeFailed {
                    reason,
                    observed_at,
                }
            }
        };
        if tx.send(evt).await.is_err() {
            return;
        }
        next = tokio::time::Instant::now() + interval;
    }
}

/// 跑一轮健康判定。`Err` 携带要上报的故障原因。
async fn run_round(ctx: &ProbeContext, degraded_rounds: &mut u32) -> Result<(), String> {
    let cfg = &ctx.cfg;
    let tunnel = &ctx.slot.tunnel;
    let egress = &ctx.slot.egress;
    let label = || ctx.slot.label().to_owned();
    let stale_handshake = tunnel
        .time_since_last_handshake()
        .filter(|since| *since > HANDSHAKE_STALE_AFTER);

    let mut probe = probe_targets(&ctx.slot, &cfg.targets, cfg.min_successes, cfg.timeout).await;

    // 反证 1：单轮失败先复核。同时记下复核期间的业务拨号情况。
    let mut during_confirm = None;
    if let Err(first) = &probe {
        if !cfg.confirm_delay.is_zero() {
            debug!(error = %first, delay = ?cfg.confirm_delay, "probe round failed; confirming");
            let before = egress.totals();
            tokio::time::sleep(cfg.confirm_delay).await;
            let confirm =
                probe_targets(&ctx.slot, &cfg.targets, cfg.min_successes, cfg.timeout).await;
            if confirm.is_ok() {
                counter!(M_PROBE_CONFIRM_RECOVERED, "tunnel" => label()).increment(1);
                info!(first_error = %first, "健康探针首轮失败、复核通过，视为瞬时抖动");
            }
            during_confirm = Some(egress.totals().since(before));
            probe = confirm;
        }
    }

    // 业务窗口必须**每轮都取走**，否则旧数据会一直累积并污染后续判断。
    let window = egress.take_window();
    if window.is_degraded() {
        *degraded_rounds = degraded_rounds.saturating_add(1);
    } else {
        *degraded_rounds = 0;
    }

    if let Err(e) = probe {
        // 反证 2：探针目标不通，但真实业务在通。
        if let Some(during) = during_confirm.filter(|during| during.is_flowing()) {
            counter!(M_PROBE_OVERRIDDEN_BY_TRAFFIC, "tunnel" => label()).increment(1);
            warn!(
                error = %e,
                business_ok = during.ok,
                business_failed = during.failed,
                "健康探针目标不可达，但同期业务连接仍在成功建立；判定隧道正常（请检查 health.targets）"
            );
            return Ok(());
        }
        let mut reason = e.to_string();
        if let Some(since) = stale_handshake {
            counter!(M_HANDSHAKE_STALE, "tunnel" => label()).increment(1);
            reason = format!("{reason}; WireGuard handshake stale for {since:?}");
        }
        debug!(reason, "probe failed");
        return Err(reason);
    }

    if *degraded_rounds >= EGRESS_DEGRADED_ROUNDS {
        *degraded_rounds = 0;
        // 反证 3：业务失败率高，先确认是不是出口的问题。
        let canaries = probe_canaries(ctx).await;
        match canaries {
            Some((reachable, total)) if canary_passed(reachable, total) => {
                counter!(M_EGRESS_CANARY_OVERRIDE, "tunnel" => label()).increment(1);
                warn!(
                    ok = window.ok,
                    failed = window.failed,
                    canaries_reachable = reachable,
                    canaries_total = total,
                    "业务拨号失败率过高，但金丝雀站点可达；判定为客户端目标不可达而非出口故障，不重建隧道"
                );
            }
            other => {
                counter!(M_EGRESS_DEGRADED, "tunnel" => label()).increment(1);
                let canary_note = match other {
                    Some((reachable, total)) => {
                        format!("; canaries reachable {reachable}/{total}")
                    }
                    None => String::new(),
                };
                warn!(
                    ok = window.ok,
                    failed = window.failed,
                    fail_ratio = window.fail_ratio(),
                    "拨号探针通过但业务出口成功率过低，且金丝雀站点同样不可达，判定为选择性出口故障"
                );
                return Err(format!(
                    "egress degraded: {}/{} business dials failed ({:.0}%) while probes passed{canary_note}",
                    window.failed,
                    window.total(),
                    window.fail_ratio() * 100.0
                ));
            }
        }
    }

    Ok(())
}

async fn probe_targets(
    slot: &TunnelSlot,
    targets: &[SocketAddr],
    min_successes: usize,
    timeout: Duration,
) -> Result<(), Error> {
    let mut probes = tokio::task::JoinSet::new();
    for &target in targets {
        let tunnel = slot.tunnel.clone();
        probes.spawn(async move { (target, probe_once(&tunnel, target, timeout).await) });
    }

    // 等所有目标完成（并发，最坏 = 单个 timeout ≈ 8s）。**不**一到 quorum 就取消
    // 其余目标——那会永久隐藏「Google 全挂但 1.1.1.1/9.9.9.9 正常」这类选择性
    // 故障。达标与否仍按 min_successes 判。
    let mut successes = 0usize;
    let mut failures = Vec::new();
    while let Some(result) = probes.join_next().await {
        match result {
            Ok((_target, Ok(()))) => successes += 1,
            Ok((target, Err(e))) => {
                counter!(
                    M_PROBE_TARGET_FAIL,
                    "tunnel" => slot.label().to_owned(),
                    "target" => target.to_string()
                )
                .increment(1);
                failures.push(format!("{target}: {e}"));
            }
            Err(e) => failures.push(format!("probe task: {e}")),
        }
    }

    if successes >= min_successes {
        // 达标即健康，但有目标失败要留痕（日志 + 已在上面按 target 计数），
        // 让选择性/部分出口故障可见，而不是被 quorum 掩盖。
        if !failures.is_empty() {
            debug!(
                successes,
                min_successes,
                failed = %failures.join("; "),
                "health probe passed quorum but some targets failed"
            );
        }
        Ok(())
    } else {
        Err(Error::other(format!(
            "egress quorum failed ({successes}/{min_successes} required): {}",
            failures.join("; ")
        )))
    }
}

async fn probe_once(tunnel: &Tunnel, target: SocketAddr, timeout: Duration) -> Result<(), Error> {
    match tokio::time::timeout(timeout, tunnel.dial_tcp(target)).await {
        Ok(Ok(_conn)) => Ok(()),
        Ok(Err(e)) => Err(e),
        Err(_) => Err(Error::other(format!("probe timeout after {:?}", timeout))),
    }
}

/// 经隧道拨一遍金丝雀站点，返回 `(可达数, 总数)`；没有配置金丝雀时返回 `None`。
async fn probe_canaries(ctx: &ProbeContext) -> Option<(usize, usize)> {
    let hosts: Vec<(String, u16)> = ctx
        .cfg
        .canary_hosts
        .iter()
        .filter_map(|host| parse_host_port(host))
        .collect();
    if hosts.is_empty() {
        return None;
    }
    let total = hosts.len();
    let timeout = ctx.cfg.timeout;
    let mut probes = tokio::task::JoinSet::new();
    for (host, port) in hosts {
        let tunnel = ctx.slot.tunnel.clone();
        let resolver = ctx.resolver.clone();
        probes.spawn(async move {
            let attempt = async {
                let addrs = resolver.resolve_dual(&host, port).await?;
                let has_v6 = tunnel.has_ipv6();
                let mut last = Error::other(format!("no usable address for {host}"));
                for addr in addrs
                    .into_iter()
                    .filter(|addr| has_v6 || addr.is_ipv4())
                    .take(CANARY_ADDRS_PER_HOST)
                {
                    match tunnel.dial_tcp(addr).await {
                        Ok(_conn) => return Ok(()),
                        Err(e) => last = e,
                    }
                }
                Err(last)
            };
            match tokio::time::timeout(timeout, attempt).await {
                Ok(Ok(())) => true,
                Ok(Err(e)) => {
                    debug!(host, error = %e, "canary unreachable");
                    false
                }
                Err(_) => {
                    debug!(host, "canary timed out");
                    false
                }
            }
        });
    }
    let mut reachable = 0usize;
    while let Some(result) = probes.join_next().await {
        if matches!(result, Ok(true)) {
            reachable += 1;
        }
    }
    Some((reachable, total))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_port_parsing() {
        assert_eq!(
            parse_host_port("www.cloudflare.com:443"),
            Some(("www.cloudflare.com".into(), 443))
        );
        assert_eq!(parse_host_port("1.1.1.1:53"), Some(("1.1.1.1".into(), 53)));
        assert_eq!(
            parse_host_port("[2606:4700::1111]:443"),
            Some(("2606:4700::1111".into(), 443))
        );
        for bad in [
            "",
            "example.com",
            "example.com:",
            ":443",
            "example.com:0",
            "a b:80",
        ] {
            assert_eq!(parse_host_port(bad), None, "{bad:?} should be rejected");
        }
    }

    /// 金丝雀对照要「过半可达」才算出口正常；全部不可达、或只有零星可达时，
    /// 业务失败率高仍然要按出口故障处理。
    #[test]
    fn canary_needs_at_least_half_reachable() {
        assert!(canary_passed(3, 3));
        assert!(canary_passed(2, 3));
        assert!(!canary_passed(1, 3));
        assert!(!canary_passed(0, 3));
        assert!(canary_passed(1, 2));
        assert!(canary_passed(1, 1));
        assert!(!canary_passed(0, 1));
        assert!(!canary_passed(0, 0));
    }
}

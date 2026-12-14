//! Prometheus 指标暴露层。
//!
//! 通过 `metrics` facade 注入指标，调用点不需要知道 exporter；`serve` 在
//! 启动时挂上 `metrics-exporter-prometheus`，并用 axum 提供 `/metrics`。
//!
//! # `tunnel` 标签（v0.7.0）
//!
//! 说的是某一条隧道的指标都带 `tunnel` 标签，值是隧道编号（`"0"`、`"1"`……），
//! 只有一条隧道时也带（`tunnel="0"`）：连接数、字节数、拨号（次数 / 失败 /
//! 超时）、健康探针、恢复动作、隧道代际、信誉检测与换 IP、地址族。不带标签的
//! 是整个进程的指标：并发上限和各类拒绝、缓冲内存、DNS、UDP、鉴权。
//!
//! 不按标签筛选的查询（`sum(rate(warp_rust_conns_opened_total[5m]))` 之类）
//! 结果和以前一样。

use crate::config::MetricsConfig;
use crate::error::{Error, Result};
use crate::pool::TunnelPool;
use axum::{http::StatusCode, routing::get, Router};
use metrics_exporter_prometheus::{PrometheusBuilder, PrometheusHandle};
use std::net::SocketAddr;
use std::sync::Arc;
use tokio_util::sync::CancellationToken;
use tracing::{info, warn};

// ── 指标命名集中放这里，调用点写起来短 ─────────────────────────────────────
pub const M_CONNS_OPENED: &str = "warp_rust_conns_opened_total";
pub const M_CONNS_CLOSED: &str = "warp_rust_conns_closed_total";
pub const M_BYTES_UP: &str = "warp_rust_bytes_up_total";
pub const M_BYTES_DOWN: &str = "warp_rust_bytes_down_total";
pub const M_PROBE_OK: &str = "warp_rust_probe_success_total";
pub const M_PROBE_FAIL: &str = "warp_rust_probe_failure_total";
/// 单个探针目标失败计数（带 target 标签）。即使整轮 quorum 达标也会累计，
/// 用于发现「某上游被选择性阻断而整体仍判健康」的情况。
pub const M_PROBE_TARGET_FAIL: &str = "warp_rust_probe_target_failure_total";
pub const M_TUNNEL_REBUILD: &str = "warp_rust_tunnel_rebuild_total";
/// WireGuard 会话陈旧（超过重握手周期仍无成功握手）被健康探针判定为不健康的次数。
pub const M_HANDSHAKE_STALE: &str = "warp_rust_handshake_stale_total";
/// 「拨号探针通过、但业务出口成功率过低」这一选择性故障被判定的次数。
///
/// 这个指标持续增长意味着探针目标可达而业务目标不可达——要么出口被对端选择性
/// 屏蔽，要么探针目标选得不能代表业务路径。
pub const M_EGRESS_DEGRADED: &str = "warp_rust_egress_degraded_total";
/// 达到 max_concurrent_connections 而被拒的连接中，因日志限速被抑制的条数。
pub const M_CONNS_REJECTED_LOG_SUPPRESSED: &str = "warp_rust_conns_rejected_log_suppressed_total";
/// 实际下发给 WireGuard 隧道的 MTU。让「配置到底生效没有」在运行期可验证，
/// 而不是只能靠安装脚本那两行一闪而过的 warn。
pub const M_EFFECTIVE_MTU: &str = "warp_rust_effective_mtu";
pub const M_ACTIVE_TUNNEL_GENERATIONS: &str = "warp_rust_active_tunnel_generations";
pub const M_TUNNEL_GENERATIONS_FORCED_RETIRE: &str =
    "warp_rust_tunnel_generation_forced_retire_total";
pub const M_REREGISTER: &str = "warp_rust_reregister_total";
pub const M_ROTATE: &str = "warp_rust_rotate_identity_total";
pub const M_UDP_ASSOCIATES_ACTIVE: &str = "warp_rust_udp_associates_active";
/// client→tunnel 方向在入队前被丢弃的客户端报文数，带 `reason` label
/// （`queue_full` / `oversized`）。
///
/// 这个指标存在的意义：转发侧（域名解析 + 隧道回压等待）可能 await 很久，
/// 如果直接在 recv 循环里 await，丢包会发生在**内核** socket buffer 里——
/// 完全不可观测。把丢包点搬到我们自己的有界队列后，回压才是可度量的。
pub const M_UDP_CLIENT_RX_DROPPED: &str = "warp_rust_udp_client_rx_dropped_total";
// v0.1.1：DoS 防护与 DNS 解析相关
pub const M_CONNS_REJECTED: &str = "warp_rust_conns_rejected_total";
pub const M_CONNS_REJECTED_UNHEALTHY: &str = "warp_rust_conns_rejected_tunnel_unhealthy_total";
pub const M_CONNS_REJECTED_DIAL_PRESSURE: &str = "warp_rust_conns_rejected_dial_pressure_total";
/// `[egress] strict_family = true` 时，因目标没有选定那一族的地址而被拒的连接数。
pub const M_CONNS_REJECTED_FAMILY: &str = "warp_rust_conns_rejected_family_total";
/// 内存预算用完、中继任务只拿到小缓冲的次数。持续增长说明 `buffer_memory_mb`
/// 对当前流量偏小。
///
/// 同一个预算的用量和 TCP 缓冲想增长而被拒的次数由 vendored wireguard-netstack
/// 直接上报：`warp_rust_buffer_memory_bytes`（gauge）和
/// `warp_rust_buffer_memory_denied_total`（counter）。
pub const M_RELAY_BUFFER_SMALL: &str = "warp_rust_relay_buffer_small_total";
/// 启动时算出来的缓冲内存预算（字节）。
pub const M_BUFFER_MEMORY_LIMIT: &str = "warp_rust_buffer_memory_limit_bytes";
/// 启动时生效的并发上限。
pub const M_MAX_CONCURRENT: &str = "warp_rust_max_concurrent_connections";
pub const M_HANDSHAKE_TIMEOUT: &str = "warp_rust_handshake_timeout_total";
pub const M_IDLE_TIMEOUT: &str = "warp_rust_idle_timeout_total";
pub const M_AUTH_FAIL: &str = "warp_rust_auth_fail_total";
pub const M_DNS_CACHE_HIT: &str = "warp_rust_dns_cache_hit_total";
pub const M_DNS_QUERY: &str = "warp_rust_dns_query_total";
/// 没有查到记录的查询数：包括服务器明确回答「没有」和没有得到回答两种。
pub const M_DNS_QUERY_FAIL: &str = "warp_rust_dns_query_failure_total";
/// 没有得到回答的查询数（超时、服务器报错；能经隧道问的也问过了）。持续增长
/// 说明解析器本身有问题，而不是客户端在查不存在的域名。
pub const M_DNS_LOOKUP_FAILED: &str = "warp_rust_dns_lookup_failed_total";
/// 本机 DNS 没问到（失败，或者 1 秒没回答）、改经隧道问到的查询数
/// （`[dns] fallback`）。持续增长说明本机 DNS 有问题，只是没有影响到请求。
pub const M_DNS_FALLBACK: &str = "warp_rust_dns_fallback_total";
/// 查询失败、沿用了过期缓存（`[dns] stale_ttl`）的次数。
pub const M_DNS_STALE_SERVED: &str = "warp_rust_dns_stale_served_total";
// v0.3.x：DNS 负缓存 + singleflight
pub const M_DNS_SINGLEFLIGHT_DEDUP: &str = "warp_rust_dns_singleflight_dedup_total";
pub const M_DNS_NEGATIVE_CACHE_HIT: &str = "warp_rust_dns_negative_cache_hit_total";
// v0.3.x：容器内 0.0.0.0 + 无 auth 放行时的警告计数（聚合后可触发告警）
pub const M_CONTAINER_OPEN_PROXY_WARN: &str = "warp_rust_container_open_proxy_warn_total";
// v0.3.2：任何「未鉴权 + 非 loopback 仍被放行」的统一计数器，覆盖两条路径：
//   · WARP_RUST_ALLOW_OPEN_PROXY=1（显式 escape hatch）
//   · 容器 + 0.0.0.0 + WARP_RUST_TRUSTED_HOST_NET=1（容器例外）
// 命名与同模块其它 counter 一致：动作（_allowed）而非程度（_risk）。
// 单条 Prometheus 告警 `increase(warp_rust_open_proxy_allowed_total[5m]) > 0`
// 即可监听全部高风险放行姿势。
pub const M_OPEN_PROXY_ALLOWED: &str = "warp_rust_open_proxy_allowed_total";
// `warp_rust_ephemeral_port_exhausted_total{proto}` 由 vendored
// wireguard-netstack 直接发出（那一层引用不到本 crate 的常量），所以这里不定义
// 常量，只登记一笔免得有人以为漏了。含义：netstack ephemeral 端口池耗尽——
// 端口池固定 32768 个，是**单实例的架构天花板**，该指标非零说明并发 TCP 连接
// 已顶到上限，调大 max_concurrent_connections 无济于事，需要横向拆成多实例。
// v0.5.0：健康判定的反证、原地重连、出口 IP 信誉
/// 探针首轮失败、复核通过（瞬时抖动，未上报故障）的次数。
pub const M_PROBE_CONFIRM_RECOVERED: &str = "warp_rust_probe_confirm_recovered_total";
/// 探针两轮都失败，但同期业务连接仍在成功建立、因而没有判故障的次数。
/// 持续增长说明 `health.targets` 选得不合适。
pub const M_PROBE_OVERRIDDEN_BY_TRAFFIC: &str = "warp_rust_probe_overridden_by_traffic_total";
/// 业务失败率过高，但金丝雀站点可达、因而没有判出口故障的次数。
pub const M_EGRESS_CANARY_OVERRIDE: &str = "warp_rust_egress_canary_override_total";
/// 原地重连（保留 netstack 与现有连接，只换 UDP socket + WireGuard 会话）的次数。
pub const M_TUNNEL_RECONNECT_IN_PLACE: &str = "warp_rust_tunnel_reconnect_in_place_total";
/// 因出口 IP 被 Google 标记或被当成中国大陆 IP 而发起的换 IP 轮次，带 `result`
/// 标签：`switched` / `exhausted` / `throttled` / `error`，以及地区止损的
/// `cn_region_gave_up`（进入暂停）/ `cn_region_paused`（暂停期内跳过）。
pub const M_REPUTATION_ROTATION: &str = "warp_rust_reputation_rotation_total";
/// 向隧道里发起的拨号次数（一个请求试了几个地址就算几次），带 `tunnel` 标签。
/// 它的速率就是那条隧道每秒新建连接的数量。
pub const M_DIAL_ATTEMPT: &str = "warp_rust_dial_attempt_total";
pub const M_DIAL_FAILURE: &str = "warp_rust_dial_failure_total";
/// 整个请求在 `connect_timeout` 内没连上的次数，带 `tunnel` 标签。
pub const M_DIAL_TIMEOUT: &str = "warp_rust_dial_timeout_total";
// v0.7.0：多条隧道
/// 配置的隧道条数（`[warp] tunnels`）。
pub const M_TUNNELS: &str = "warp_rust_tunnels";
/// 这条隧道现在是否接新连接（1 = 健康），带 `tunnel` 标签。
pub const M_TUNNEL_HEALTHY: &str = "warp_rust_tunnel_healthy";
/// 这条隧道上最近的请求是否连续拨不通（1 = 是），带 `tunnel` 标签。为 1 时
/// 只要还有别的隧道可用，新连接就先分给它们，不等健康探针下结论。
pub const M_TUNNEL_SUSPECT: &str = "warp_rust_tunnel_suspect";
/// 分给这条隧道的请求数，带 `tunnel` 标签。几条隧道的速率应当接近。
pub const M_TUNNEL_ASSIGNED: &str = "warp_rust_tunnel_assigned_total";
/// 这条隧道上正在转发的 TCP 连接数，带 `tunnel` 标签。
pub const M_TUNNEL_CONNECTIONS: &str = "warp_rust_tunnel_connections";
/// 已经分给这条隧道、还在建连中的请求数，带 `tunnel` 标签。某一条明显高于
/// 其他几条，说明它上面的握手在变慢或者在丢。
pub const M_TUNNEL_PENDING_DIALS: &str = "warp_rust_tunnel_pending_dials";

/// 在启动期最早安装 recorder，使配置安全校验和隧道初始化阶段
/// 产生的 counter/gauge 不会在 HTTP 服务开始前丢失。
pub fn install_recorder() -> Result<PrometheusHandle> {
    PrometheusBuilder::new()
        .install_recorder()
        .map_err(|e| Error::other(format!("install prometheus recorder: {e}")))
}

/// 装配 Prometheus exporter，在 `cfg.bind` 上启动一个 axum 服务。正常停机时
/// 返回 Ok(())。
pub async fn serve(
    cfg: MetricsConfig,
    cancel: CancellationToken,
    pool: Arc<TunnelPool>,
    handle: PrometheusHandle,
) -> Result<()> {
    if !cfg.enabled {
        info!("metrics disabled in config");
        return Ok(());
    }

    let app = Router::new()
        .route("/metrics", get(move || render(handle.clone())))
        .route("/livez", get(|| async { "ok" }))
        .route(
            "/healthz",
            get(move || {
                let pool = pool.clone();
                async move {
                    // 还有隧道在接新连接就算健康：一条出问题不影响服务。
                    if pool.any_healthy() {
                        (StatusCode::OK, "ok")
                    } else {
                        (StatusCode::SERVICE_UNAVAILABLE, "tunnel unhealthy")
                    }
                }
            }),
        );

    let addr: SocketAddr = cfg.bind;
    info!(%addr, "metrics endpoint listening");

    let listener = tokio::net::TcpListener::bind(addr).await?;
    let serve =
        axum::serve(listener, app).with_graceful_shutdown(async move { cancel.cancelled().await });

    if let Err(e) = serve.await {
        warn!(error = %e, "metrics server exited with error");
    }
    Ok(())
}

async fn render(handle: PrometheusHandle) -> String {
    handle.render()
}

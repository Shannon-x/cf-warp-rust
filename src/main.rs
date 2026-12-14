//! warp-rust —— 通过 Cloudflare WARP 长期常驻的 SOCKS5 代理。
//!
//! 启动序列：解析配置 → 初始化日志 → 安装信号处理 → 加载/注册 WARP 账号
//! → 建立 WireGuard 隧道 → 每条隧道启动一个 supervisor → 启动 SOCKS5 监听 →
//! 启动 metrics 服务 → 启动配置热重载 watcher → 等待 cancel token。
//!
//! `[warp] tunnels` 大于 1 时有多条隧道（见 `pool`）：第 0 条和以前一样在启动
//! 时同步建好，建不起来就启动失败；其余的在后台建，建不起来只影响它自己。

mod config;
mod config_watch;
mod dns;
mod egress;
mod error;
mod family;
mod fdlimit;
mod health;
mod metrics;
mod pool;
mod proxy;
mod reputation;
mod signals;
mod supervisor;
mod telemetry;
mod tunnel;
mod warp;

use crate::config::Config;
use crate::error::Result;
use crate::pool::TunnelPool;
use crate::supervisor::{provision, Shared, TunnelRuntime};
use crate::warp::{AccountManager, IdentityPool, RegisterPacer, TransportTuning};
use clap::Parser;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tokio_util::sync::CancellationToken;
use tracing::{info, warn, Instrument};

/// 多条隧道时，启动后最多等这么久让已有账号的隧道都就绪，再开始接新连接
/// （见 [`TunnelPool::hold_new_connections`]）。到时间还没齐就不等了。
const STARTUP_TUNNEL_WAIT: Duration = Duration::from_secs(15);

#[derive(Debug, Parser)]
#[command(
    name = "warp-rust",
    version,
    about = "SOCKS5 proxy through Cloudflare WARP"
)]
struct Cli {
    /// 配置文件路径。默认 ./config.toml
    #[arg(long, default_value = "config.toml")]
    config: PathBuf,
}

#[tokio::main]
async fn main() {
    let cli = Cli::parse();
    if let Err(e) = run(cli).await {
        eprintln!("fatal: {e:#}");
        std::process::exit(1);
    }
}

async fn run(cli: Cli) -> Result<()> {
    let mut cfg = Config::load(Some(&cli.config))?;
    telemetry::init(&cfg.logging);

    info!(version = env!("CARGO_PKG_VERSION"), config = %cli.config.display(), "warp-rust starting");

    // 在 validate/隧道初始化前安装，否则开放代理等启动期安全计数会丢失。
    let metrics_handle = if cfg.metrics.enabled {
        Some(metrics::install_recorder()?)
    } else {
        None
    };

    // 启动前安全校验：拒绝公网+无鉴权组合等高危配置
    if let Err(msg) = cfg.validate() {
        eprintln!("\n{msg}\n");
        return Err(crate::error::Error::Config(msg));
    }

    // 每条连接占一个文件描述符。先把软上限提到硬上限；还不够就把并发上限收到
    // 放得下的数，否则超出的连接会在 accept 时以 EMFILE 失败，比明确拒绝难查得多。
    let nofile = fdlimit::raise_nofile_limit();
    if let Some(capacity) = nofile.map(fdlimit::connection_capacity) {
        if capacity < cfg.limits.max_concurrent_connections {
            warn!(
                nofile = nofile.unwrap_or_default(),
                max_concurrent = cfg.limits.max_concurrent_connections,
                effective_max_concurrent = capacity.max(1),
                "文件描述符上限低于并发上限所需，并发上限已按它收紧。\
                 systemd 请设 LimitNOFILE=65535，Docker 请加 --ulimit nofile=65535:65535"
            );
            cfg.limits.max_concurrent_connections = capacity.max(1);
            cfg.limits.max_pending_dials = cfg
                .limits
                .max_pending_dials
                .min(cfg.limits.max_concurrent_connections);
        }
    }
    if let Some(detail) = cfg.cgroup_memory_warning() {
        warn!("内存上限来自 cgroup（容器的 --memory 或 systemd 的 MemoryMax），按它计算：{detail}");
    }
    // 配置里写死的并发上限不会随机器内存变化。它明显低于自动值时提示一次：
    // 连接被拒绝时，这通常就是原因。
    let automatic = Config::automatic_max_concurrent_connections();
    if cfg.limits.max_concurrent_connections < automatic / 2 {
        info!(
            max_concurrent = cfg.limits.max_concurrent_connections,
            automatic,
            "配置里的 [limits] max_concurrent_connections 低于按本机内存自动推算的值；\
             删掉这一行即可使用自动值"
        );
    }

    // 全部连接共用的缓冲内存预算，以及按并发上限推算的协议栈分片数。两者对
    // 之后建立的每一条隧道都一样，所以在这里算好，交给账号管理器随配置下发。
    let buffer_budget = wireguard_netstack::BufferBudget::new(cfg.buffer_memory_bytes());
    let tuning = TransportTuning {
        netstack_shards: cfg.netstack_shards(),
        buffer_budget: Some(buffer_budget.clone()),
    };
    ::metrics::gauge!(metrics::M_BUFFER_MEMORY_LIMIT).set(buffer_budget.limit() as f64);
    ::metrics::gauge!(metrics::M_MAX_CONCURRENT).set(cfg.limits.max_concurrent_connections as f64);
    info!(
        max_concurrent = cfg.limits.max_concurrent_connections,
        buffer_memory_mb = buffer_budget.limit() / (1024 * 1024),
        tcp_buffer_kib = cfg.warp.tcp_buffer_size / 1024,
        netstack_shards = tuning.netstack_shards,
        nofile = nofile.unwrap_or_default(),
        "容量：并发上限、连接缓冲的内存预算、协议栈分片数"
    );

    let cancel = CancellationToken::new();
    signals::install(cancel.clone());

    // 0. 先占好 SOCKS5 端口，再做任何昂贵操作。端口被占用/特权端口是最常见的
    //    部署事故；提前绑定可让这类错误在 <1s 内以可操作信息失败，而不是每次
    //    重启都先跑一遍 WARP 注册 API + WireGuard 握手再失败（既慢又刷账号）。
    let socks_listener = proxy::bind_listener(cfg.server.bind).await?;

    // 1. 每条隧道一个位置、一个账号管理器。第 0 条的账号就是数据目录下原来的
    //    account.json；其余的在 `tN/` 下，没有就各自注册一个（注册排成一队，
    //    之间隔开 `tunnel_register_spacing`）。
    let pool = TunnelPool::new(&cfg);
    let multi = pool.len() > 1;
    let pacer = Arc::new(RegisterPacer::default());
    let accounts: Vec<Arc<AccountManager>> = (0..pool.len())
        .map(|index| {
            Arc::new(AccountManager::new(
                cfg.warp.clone(),
                tuning.clone(),
                index,
                cfg.account_dir_for_tunnel(index),
                pacer.clone(),
            ))
        })
        .collect();
    // 启动时账号已经在盘上的隧道几秒内就能建好；要现注册的不等。
    let ready_soon: Vec<usize> = (0..pool.len())
        .filter(|index| *index == 0 || accounts[*index].has_account())
        .collect();
    if multi {
        info!(
            tunnels = pool.len(),
            with_account = ready_soon.len(),
            to_register = pool.len() - ready_soon.len(),
            select = ?cfg.warp.tunnel_select,
            register_spacing = ?cfg.warp.tunnel_register_spacing,
            "多条隧道：每条用自己的 WARP 账号，新连接在它们之间分配"
        );
        if cfg.warp.license_key.is_some() {
            warn!(
                "[warp] license_key 会用在每一条隧道注册的设备上；WARP+ 对同一个密钥能\
                 绑定的设备数有上限，隧道数不要超过它"
            );
        }
    }
    if cfg.egress.family_per_tunnel.len() > pool.len() {
        info!(
            family_per_tunnel = cfg.egress.family_per_tunnel.len(),
            tunnels = pool.len(),
            "[egress] family_per_tunnel 的项数多于隧道数，多出来的几项不生效"
        );
    }
    // 多条隧道时每条的日志带上 tunnel{id=N}；只有一条时日志和以前一样。
    let tunnel_span = |index: usize| {
        if multi {
            tracing::info_span!("tunnel", id = index)
        } else {
            tracing::Span::none()
        }
    };

    // 2. 加载身份池（为空也允许）。几条隧道共用一个池，以及每小时换 IP 的上限。
    let shared = Shared::new(IdentityPool::load(&cfg.warp.data_dir)?);

    // 3. 第 0 条隧道：加载凭据（未注册则向 Cloudflare 申请新身份），起 WireGuard
    //    隧道。它建不起来就启动失败，和只有一条隧道时一样。
    let first = provision(0, &accounts[0], &shared)
        .instrument(tunnel_span(0))
        .await?;

    // 4. 每条隧道一个 supervisor。健康标志初始为 false；一条隧道首次公网探针
    // 成功前不给它分配连接，全部都还没成功时 SOCKS5 只完成协议握手并快速返回
    // GeneralFailure，不再为注定失败的请求批量分配 smoltcp socket buffer。
    // DNS 解析层由 SOCKS5、健康探针的金丝雀对照、出口 IP 信誉探测共用。
    let resolver = Arc::new(crate::dns::Resolver::new(&cfg.dns, pool.clone()));
    let mut services = tokio::task::JoinSet::new();
    let mut first = Some(first);
    for (slot, account) in pool.slots().iter().zip(&accounts) {
        let runtime = TunnelRuntime {
            cfg: cfg.clone(),
            slot: slot.clone(),
            account: account.clone(),
            resolver: resolver.clone(),
            shared: shared.clone(),
        };
        // 第 0 条已经建好；其余的在各自的任务里建，失败了自己重试。
        let ready = if slot.index() == 0 {
            first.take()
        } else {
            None
        };
        let supervisor_cancel = cancel.clone();
        services.spawn(
            async move { ("supervisor", runtime.run(ready, supervisor_cancel).await) }
                .instrument(tunnel_span(slot.index())),
        );
    }

    // 多条隧道：等已有账号的那几条都通过第一次探测再开始接新连接（有上限）。
    if multi {
        pool.hold_new_connections();
        let pool = pool.clone();
        let cancel = cancel.clone();
        tokio::spawn(async move {
            let all_ready = tokio::select! {
                _ = cancel.cancelled() => return,
                all_ready = pool.wait_healthy(&ready_soon, STARTUP_TUNNEL_WAIT) => all_ready,
            };
            pool.accept_new_connections();
            let healthy = pool.slots().iter().filter(|slot| slot.is_healthy()).count();
            if all_ready {
                info!(healthy, tunnels = pool.len(), "开始接新连接");
            } else {
                warn!(
                    healthy,
                    tunnels = pool.len(),
                    waited = ?STARTUP_TUNNEL_WAIT,
                    "有隧道还没就绪，不再等：先用已经就绪的接新连接，其余的就绪后自动加入"
                );
            }
        });
    }

    // 5. 启动 SOCKS5 监听（带 DoS 防护 + DNS 解析层）
    let server_cfg = cfg.server.clone();
    let limits = cfg.limits.clone();
    let relay_buffers =
        proxy::RelayBufferPool::new(cfg.limits.relay_buffer_size, Some(buffer_budget));
    let socks_cancel = cancel.clone();
    let socks_pool = pool.clone();
    services.spawn(async move {
        (
            "SOCKS5",
            proxy::serve(
                socks_listener,
                server_cfg,
                limits,
                resolver,
                socks_pool,
                relay_buffers,
                socks_cancel,
            )
            .await,
        )
    });

    // 6. metrics 端点
    let metrics_cfg = cfg.metrics.clone();
    let metrics_cancel = cancel.clone();
    if let Some(metrics_handle) = metrics_handle {
        let metrics_pool = pool.clone();
        services.spawn(async move {
            (
                "metrics",
                metrics::serve(metrics_cfg, metrics_cancel, metrics_pool, metrics_handle).await,
            )
        });
    }

    // 7. 配置文件热重载 watcher
    info!(
        hot_reload_enabled = cfg.hot_reload.enabled,
        "hot reload status"
    );
    if cfg.hot_reload.enabled {
        let abs_path = std::fs::canonicalize(&cli.config).unwrap_or_else(|_| cli.config.clone());
        config_watch::spawn(abs_path, cancel.clone());
    }

    // 8. 等待停机信号；任一关键服务意外退出也必须让主进程失败退出，交给
    // systemd 重启。旧实现只记一条日志后继续假装健康，监听 bind 失败时尤其危险。
    let unexpected = tokio::select! {
        _ = cancel.cancelled() => None,
        joined = services.join_next() => {
            match joined {
                Some(Ok((name, Ok(())))) => Some(format!("{name} service exited unexpectedly")),
                Some(Ok((name, Err(e)))) => Some(format!("{name} service failed: {e}")),
                Some(Err(e)) => Some(format!("service task failed: {e}")),
                None => Some("all services exited unexpectedly".to_owned()),
            }
        }
    };
    cancel.cancel();
    info!("shutdown initiated");

    // 9. 排空子任务
    let drain = async {
        while let Some(result) = services.join_next().await {
            if let Err(e) = result {
                warn!(error = ?e, "service task did not stop cleanly");
            }
        }
    };
    if tokio::time::timeout(Duration::from_secs(5), drain)
        .await
        .is_err()
    {
        warn!("service shutdown grace expired; aborting remaining tasks");
        services.shutdown().await;
    }
    pool.clear();
    info!("warp-rust stopped");
    if let Some(message) = unexpected {
        Err(crate::error::Error::other(message))
    } else {
        Ok(())
    }
}

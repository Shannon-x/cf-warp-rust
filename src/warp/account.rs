//! WARP 账号管理：首次启动时向 Cloudflare 注册，持久化凭据，按需刷新
//! WireGuard 配置。
//!
//! **整个项目只有这一个模块会调用 Cloudflare API**。注册冷却保护也放在这
//! 里，避免某次失败后被 supervisor 一遍遍地反复触发重注册。

use crate::config::WarpConfig;
use crate::error::{Error, Result};
use crate::metrics::M_EFFECTIVE_MTU;
use crate::warp::persistence;
use metrics::gauge;
use parking_lot::Mutex as ParkingMutex;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime};
use tokio::sync::Mutex;
use tracing::{debug, info, warn};
use warp_wireguard_gen::{
    delete_registration, get_config, register, RegistrationOptions, WarpCredentials,
};
use wireguard_netstack::{BufferBudget, WireGuardConfig};

/// 不属于 `[warp]` 配置段、但每条隧道都要带上的传输参数。由完整配置推算一次，
/// 之后所有隧道（首次连接、原地重连、换号、换代）共用。
#[derive(Clone, Default)]
pub struct TransportTuning {
    /// 用户态 TCP 栈的分片数（已按并发上限推算，不为 0）。
    pub netstack_shards: usize,
    /// 全部连接共用的缓冲内存预算。换代时新旧隧道同时存在，所以必须是同一个。
    pub buffer_budget: Option<BufferBudget>,
}

/// 持久化文件的形状
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccountFile {
    pub credentials: WarpCredentials,
    /// UNIX 时间戳（秒），记录上一次成功（重）注册的时间
    #[serde(default)]
    pub registered_at: u64,
}

/// 一次成功启动后程序需要的全部信息：可直接 connect 的 WG 配置 + 后续用于刷新的凭据。
#[derive(Clone)]
pub struct AccountSnapshot {
    pub wg_config: WireGuardConfig,
    pub credentials: WarpCredentials,
}

/// 尚未激活的账号候选。只有候选隧道完成 WireGuard 握手后，
/// supervisor 才会持久化 `account_file` 并原子切换隧道。
pub struct AccountCandidate {
    pub wg_config: WireGuardConfig,
    pub account_file: AccountFile,
}

pub struct AccountManager {
    cfg: WarpConfig,
    tuning: TransportTuning,
    /// 锁定一切会改 `account.json` 或调 WARP API 的操作，确保注册冷却被严格遵守
    api_lock: Mutex<()>,
    /// 内存中的最近重注册尝试。候选隧道握手失败时不会覆盖旧
    /// account.json，因此单靠持久化时间戳会连续注册多个新账号。
    last_register_attempt: ParkingMutex<Option<Instant>>,
}

impl AccountManager {
    pub fn new(cfg: WarpConfig, tuning: TransportTuning) -> Self {
        Self {
            cfg,
            tuning,
            api_lock: Mutex::new(()),
            last_register_attempt: ParkingMutex::new(None),
        }
    }

    fn account_path(&self) -> PathBuf {
        self.cfg.data_dir.join("account.json")
    }

    fn apply_transport_tuning(&self, wg_config: &mut WireGuardConfig) {
        wg_config.mtu = Some(self.cfg.mtu);
        wg_config.tcp_buffer_size = Some(self.cfg.tcp_buffer_size);
        wg_config.netstack_shards = Some(self.tuning.netstack_shards);
        wg_config.tcp_buffer_budget = self.tuning.buffer_budget.clone();
        if !self.cfg.reserved_bytes {
            wg_config.reserved = None;
        }
        // 所有拿到 WG 配置的路径（首次注册 / 加载已有凭据 / 定期 refresh）都收口
        // 在这里，因此这是唯一能保证「生效 MTU 一定被暴露出来」的位置。
        //
        // v0.4.5 之前只有首次注册那条分支打印过 mtu，而绝大多数存量部署走的是
        // 「已有 account.json」分支——升级之后完全无从确认自己到底跑在 1280 还是
        // 遗留的 1420 上，"MTU 真正送达" 这个主张也就无法验证。
        gauge!(M_EFFECTIVE_MTU).set(f64::from(self.cfg.mtu));
        info!(
            mtu = self.cfg.mtu,
            tcp_buffer_size = self.cfg.tcp_buffer_size,
            reserved_bytes = wg_config.reserved.is_some(),
            netstack_shards = self.tuning.netstack_shards,
            "effective tunnel transport tuning"
        );
    }

    /// 已有持久化凭据时加载并向 Cloudflare 拉一份最新 WG 配置；否则发起一次全新注册。
    pub async fn load_or_register(&self) -> Result<AccountSnapshot> {
        let _guard = self.api_lock.lock().await;
        let path = self.account_path();

        if let Some(file) = persistence::load::<AccountFile>(&path)? {
            info!(
                device_id = %file.credentials.device_id,
                "loaded credentials from {}",
                path.display()
            );
            // 刷一次配置：成本很低，但能让长时间离线后的恢复更快
            let mut wg_config = get_config(&file.credentials).await?;
            self.apply_transport_tuning(&mut wg_config);
            return Ok(AccountSnapshot {
                wg_config,
                credentials: file.credentials,
            });
        }

        info!("no account.json found; registering with Cloudflare WARP");
        let candidate = self.register_candidate().await?;
        persistence::save(&path, &candidate.account_file)?;
        Ok(AccountSnapshot {
            wg_config: candidate.wg_config,
            credentials: candidate.account_file.credentials,
        })
    }

    /// 准备一个重注册候选（先校验注册冷却），但不覆盖现用账号。
    pub async fn prepare_reregister(&self) -> Result<AccountCandidate> {
        let _guard = self.api_lock.lock().await;
        let path = self.account_path();

        if let Some(file) = persistence::load::<AccountFile>(&path)? {
            let last = SystemTime::UNIX_EPOCH + Duration::from_secs(file.registered_at);
            if let Ok(elapsed) = SystemTime::now().duration_since(last) {
                if elapsed < self.cfg.register_cooldown {
                    let remaining = self.cfg.register_cooldown - elapsed;
                    warn!(
                        cooldown_remaining_secs = remaining.as_secs(),
                        "re-register requested but cooldown not elapsed; skipping"
                    );
                    return Err(Error::other(format!(
                        "register cooldown active, {}s remaining",
                        remaining.as_secs()
                    )));
                }
            }
        }

        {
            let mut last_attempt = self.last_register_attempt.lock();
            if let Some(elapsed) = last_attempt.map(|last| last.elapsed()) {
                if elapsed < self.cfg.register_cooldown {
                    let remaining = self.cfg.register_cooldown - elapsed;
                    return Err(Error::other(format!(
                        "register cooldown active after recent attempt, {}s remaining",
                        remaining.as_secs()
                    )));
                }
            }
            // 在网络调用之前记录：API 失败也必须受冷却限制。
            *last_attempt = Some(Instant::now());
        }

        self.register_candidate().await
    }

    /// 为「换出口 IP」注册一个全新的候选账户，**不受 `register_cooldown` 约束**。
    ///
    /// `register_cooldown` 防的是故障恢复阶梯在隧道不通时反复重注册；换 IP 则
    /// 必须能连续试几个账户（新账户分到的 IP 可能同样被标记）。这条路径的限速
    /// 由 supervisor 的 `RotationGovernor` 负责：每轮最多几个候选、两轮之间有
    /// 冷却、每小时有上限。
    ///
    /// 仍然会刷新「最近一次注册尝试」的时间戳，这样刚换完 IP 之后恢复阶梯不会
    /// 紧接着再注册一次。
    pub async fn register_fresh(&self) -> Result<AccountCandidate> {
        let _guard = self.api_lock.lock().await;
        *self.last_register_attempt.lock() = Some(Instant::now());
        self.register_candidate().await
    }

    /// 向 Cloudflare 注销一个不再使用的设备注册。失败只影响云端的整洁，调用方
    /// 记日志即可。
    pub async fn delete_account(&self, credentials: &WarpCredentials) -> Result<()> {
        let _guard = self.api_lock.lock().await;
        delete_registration(credentials).await?;
        Ok(())
    }

    /// 读取一个身份文件里的设备 ID（不访问网络）。
    pub fn device_id_of(&self, source: &Path) -> Option<String> {
        persistence::load::<AccountFile>(source)
            .ok()
            .flatten()
            .map(|file| file.credentials.device_id)
    }

    /// 单独刷新 WG 配置（被 supervisor 的周期定时器调用）。
    pub async fn refresh_config(&self, creds: &WarpCredentials) -> Result<WireGuardConfig> {
        let _guard = self.api_lock.lock().await;
        debug!("refreshing WARP WG config");
        let mut wg_config = get_config(creds).await?;
        self.apply_transport_tuning(&mut wg_config);
        Ok(wg_config)
    }

    /// 验证候选身份并拉取 WG 配置，但不覆盖当前 `account.json`。
    pub async fn prepare_identity(&self, source: &Path) -> Result<AccountCandidate> {
        let _guard = self.api_lock.lock().await;
        let file = persistence::load::<AccountFile>(source)?.ok_or_else(|| {
            Error::other(format!("identity file disappeared: {}", source.display()))
        })?;
        let mut wg_config = get_config(&file.credentials).await?;
        self.apply_transport_tuning(&mut wg_config);
        Ok(AccountCandidate {
            wg_config,
            account_file: file,
        })
    }

    /// 候选隧道已经完成握手后，才调用此方法原子提交账号。
    pub async fn commit_candidate(&self, file: &AccountFile) -> Result<()> {
        let _guard = self.api_lock.lock().await;
        persistence::save(&self.account_path(), file)
    }

    async fn register_candidate(&self) -> Result<AccountCandidate> {
        let options = RegistrationOptions {
            device_model: self.cfg.device_model.clone(),
            license_key: self.cfg.license_key.clone(),
            teams: None,
        };

        let (mut wg_config, credentials) = register(options).await?;
        // 注入用户配置的传输参数（覆盖 warp-wireguard-gen 返回的默认值）
        self.apply_transport_tuning(&mut wg_config);
        info!(
            device_id = %credentials.device_id,
            mtu = self.cfg.mtu,
            tcp_buffer_size = self.cfg.tcp_buffer_size,
            "WARP registration ok"
        );

        let now = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);

        Ok(AccountCandidate {
            wg_config,
            account_file: AccountFile {
                credentials: credentials.clone(),
                registered_at: now,
            },
        })
    }
}

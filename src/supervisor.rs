//! 一条隧道的状态机。负责跑恢复阶梯、根据探针失败修复隧道、按周期刷新 WG
//! 配置，以及在出口 IP 被 Google 标记时更换出口 IP。
//!
//! # 多条隧道（v0.7.0）
//!
//! `[warp] tunnels = N` 时有 N 个 [`Supervisor`]，每条隧道一个，互不牵连：各自
//! 探测、各自重连、各自换号。一条隧道出问题只影响它自己——它被摘出去不再接
//! 新连接，其余的照常（新连接怎么分见 `crate::pool`）。
//!
//! 几条隧道之间只有三样东西是共用的（[`Shared`]）：
//!
//! - **身份池**：同一个身份同一时间只给一条隧道用。两条隧道用同一把密钥时，
//!   Cloudflare 只把回程流量发给其中一条。
//! - **每小时换 IP 的轮数上限**：按几条隧道的总数算，隧道多了不会多注册账号。
//! - **注册节拍**（`RegisterPacer`，在账号管理器里）：注册请求排成一队。
//!
//! # 健康判定和恢复动作分开了（v0.7.0）
//!
//! 此前探针失败一轮就同时做两件事：把服务标成不健康（拒绝全部新连接），并启动
//! 恢复动作。原地重连加复查大约 7 秒，这 7 秒里新连接全部被拒——而已建立的
//! 连接往往还在正常收发。现在恢复动作照旧（第一轮失败就原地重连），但要连续
//! `[health] unhealthy_after`（默认 2）轮失败才停止接新连接。
//!
//! # 恢复动作对现有连接的影响（v0.5.0）
//!
//! | 动作 | 做什么 | 现有连接 |
//! |---|---|---|
//! | Reconnect | 原地换 UDP socket + WireGuard 会话 | 保留 |
//! | RebuildConfig | 向 API 拉新配置，再原地重连 | 保留 |
//! | Reregister / RotateIdentity | 新账户 = 新密钥 + 新隧道地址，必须新建隧道 | 15 秒后切断 |
//! | 周期刷新 | 只更新候选 endpoint 列表 | 不受影响 |
//! | 换出口 IP | 新账户的隧道先验后切 | 旧隧道保留 30 分钟 |
//!
//! 此前 Reconnect / RebuildConfig / 周期刷新都会新建一个隧道代际：恢复时 15 秒后
//! 强制切断所有在途连接，并且因为新旧隧道用的是同一把密钥，Cloudflare 把回程
//! 流量只发给其中一个，两套 netstack 还会互相 RST 对方的连接。

use crate::config::{Config, FamilyMode};
use crate::dns::Resolver;
use crate::error::{Error, Result};
use crate::health::{self, ProbeContext};
use crate::metrics::{
    M_REPUTATION_ROTATION, M_REREGISTER, M_ROTATE, M_TUNNEL_REBUILD, M_TUNNEL_RECONNECT_IN_PLACE,
};
use crate::pool::TunnelSlot;
use crate::reputation::{self, ExitProblem, Verdict};
use crate::tunnel::{same_identity, ConnectedTunnel, InPlaceOutcome, ReplaceReason, Tunnel};
use crate::warp::account::AccountFile;
use crate::warp::identity_pool::IdentityPool;
use crate::warp::AccountManager;
use metrics::counter;
use parking_lot::Mutex as ParkingMutex;
use std::collections::{HashMap, VecDeque};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::{mpsc, Mutex, Notify};
use tokio_util::sync::CancellationToken;
use tracing::{debug, error, info, warn, Instrument};
use warp_wireguard_gen::WarpCredentials;
use wireguard_netstack::WireGuardConfig;

#[derive(Debug)]
pub enum SupervisorEvent {
    ProbeOk {
        observed_at: Instant,
    },
    ProbeFailed {
        reason: String,
        observed_at: Instant,
    },
    RefreshTimerFired,
    /// 信誉监测确认当前出口 IP 有问题：被 Google 标记，或被当成中国大陆 IP。
    ExitIpFlagged {
        problem: ExitProblem,
        reason: String,
        observed_at: Instant,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecoveryAction {
    None,
    Reconnect,
    RebuildConfig,
    Reregister,
    RotateIdentity,
}

/// 连续失败 `failures` 轮之后，这条隧道是否该停止接新连接。
fn marks_unhealthy(failures: u8, unhealthy_after: u8) -> bool {
    failures >= unhealthy_after.max(1)
}

/// 恢复阶梯：连续失败 `n` 次时该做什么。顺序很重要——要匹配命中的最高阈值。
fn action_for(r: &crate::config::RecoveryConfig, n: u8) -> RecoveryAction {
    if n >= r.rotate_identity_after {
        RecoveryAction::RotateIdentity
    } else if n >= r.reregister_after {
        RecoveryAction::Reregister
    } else if n >= r.rebuild_config_after {
        RecoveryAction::RebuildConfig
    } else if n >= r.reconnect_after {
        RecoveryAction::Reconnect
    } else {
        RecoveryAction::None
    }
}

/// 换 IP 的统计窗口与退避上限。
const ROTATION_WINDOW: Duration = Duration::from_secs(60 * 60);
const MAX_ROTATION_BACKOFF: Duration = Duration::from_secs(60 * 60);

/// 新出口撑过这么久才又要换，算是正常寿命；没撑到就说明这个地区的出口普遍不稳，
/// 下一次要停留得更久。同时也是停留时间翻倍的上限。
const SETTLED_EXIT_LIFETIME: Duration = Duration::from_secs(2 * 60 * 60);

/// 候选出口两遍检测之间隔多久。
const CANDIDATE_CHECK_GAP: Duration = Duration::from_secs(5);

/// 多出来的隧道（第 1 条起）启动时建不起来，隔多久再试：从 30 秒起每次翻倍，
/// 封顶 10 分钟。注册被限流是最常见的原因，重试得太勤只会让限流持续下去。
const PROVISION_RETRY_MIN: Duration = Duration::from_secs(30);
const PROVISION_RETRY_MAX: Duration = Duration::from_secs(10 * 60);

/// 最近 1 小时内各轮换 IP 的开始时刻。几条隧道共用一份。
pub type RotationRounds = Arc<ParkingMutex<VecDeque<Instant>>>;

/// 换出口 IP 的节流器，每条隧道一个。
///
/// 换 IP 要注册新账户，而新账户分到的 IP 可能同样被标记——整个出口段都被
/// Google 标记时，不加限制就会无休止地注册账户。这里保证：
/// - 换成功之后至少在新出口上停留 `dwell`（默认 30 分钟）。换一次 IP 会让客户的
///   新连接换一个出口地址，太频繁本身就是故障：现场出现过 2 小时半换 9 次；
/// - 新出口没撑到 [`SETTLED_EXIT_LIFETIME`] 就又要换时，停留时间翻倍，封顶
///   [`SETTLED_EXIT_LIFETIME`]；撑过了就恢复；
/// - 一轮没找到干净 IP 时（现有连接不受影响）按 `cooldown` 等，2 倍递增，封顶
///   1 小时；
/// - 任意 1 小时内的轮数不超过上限——这个上限按**几条隧道的总数**算（`rounds`
///   是共用的），隧道开得多不会让注册的账号成倍增加。
#[derive(Debug, Default)]
pub struct RotationGovernor {
    rounds: RotationRounds,
    not_before: Option<Instant>,
    failed_rounds: u32,
    /// 上一次换成功的时刻，以及那之后规定的停留时间。
    last_switch: Option<(Instant, Duration)>,
}

impl RotationGovernor {
    /// 和别的隧道共用 `rounds` 这份每小时的轮数统计。
    pub fn sharing(rounds: RotationRounds) -> Self {
        Self {
            rounds,
            ..Self::default()
        }
    }

    /// 现在能否开始新一轮；不能时返回还要等多久。放行的同时就占掉这一小时里的
    /// 一个名额：两条隧道同时来问时，不会都以为还剩一个。
    pub fn admit(&mut self, now: Instant, max_per_hour: u32) -> std::result::Result<(), Duration> {
        if let Some(not_before) = self.not_before {
            if now < not_before {
                return Err(not_before - now);
            }
        }
        let mut rounds = self.rounds.lock();
        while rounds
            .front()
            .is_some_and(|start| now.saturating_duration_since(*start) >= ROTATION_WINDOW)
        {
            rounds.pop_front();
        }
        if rounds.len() >= max_per_hour as usize {
            let oldest = *rounds.front().expect("non-empty when at the cap");
            return Err(ROTATION_WINDOW.saturating_sub(now.saturating_duration_since(oldest)));
        }
        rounds.push_back(now);
        Ok(())
    }

    /// 记录一轮的结果，并据此设定这条隧道下一轮最早的开始时间。
    pub fn record(&mut self, now: Instant, switched: bool, cooldown: Duration, dwell: Duration) {
        let wait = if switched {
            self.failed_rounds = 0;
            let dwell = match self.last_switch {
                Some((at, previous))
                    if now.saturating_duration_since(at)
                        < SETTLED_EXIT_LIFETIME.max(previous.saturating_mul(2)) =>
                {
                    // 配置的停留时间本来就更长时以配置为准。
                    previous
                        .saturating_mul(2)
                        .min(SETTLED_EXIT_LIFETIME)
                        .max(dwell)
                }
                _ => dwell,
            };
            self.last_switch = Some((now, dwell));
            dwell.max(cooldown)
        } else {
            self.failed_rounds = self.failed_rounds.saturating_add(1);
            let factor = 2u32.saturating_pow(self.failed_rounds.saturating_sub(1).min(8));
            cooldown.saturating_mul(factor).min(MAX_ROTATION_BACKOFF)
        };
        self.not_before = Some(now + wait);
    }
}

/// 「因为出口被当成中国大陆 IP 而换 IP」的止损器。
///
/// 被 Google 标记为异常流量是单个出口 IP 的事，换一个账户多半就好。地区则不同：
/// Cloudflare 让 WARP 出口 IP 的地理位置跟随本机的真实位置，本机 IP 自己被归到
/// 中国大陆时，换多少个账户拿到的都还是同一类地址。所以连续 `give_up_after` 轮
/// 都换不到「非中国大陆」的出口后就暂停一段时间；暂停期满只给一轮机会，仍然
/// 换不到就接着暂停。
#[derive(Debug, Default)]
pub struct RegionGuard {
    failed_rounds: u32,
    paused_until: Option<Instant>,
}

impl RegionGuard {
    /// 还在暂停期内时返回剩余时间。
    pub fn paused(&mut self, now: Instant) -> Option<Duration> {
        match self.paused_until {
            Some(until) if now < until => Some(until - now),
            Some(_) => {
                self.paused_until = None;
                None
            }
            None => None,
        }
    }

    /// 记录一轮「候选出口仍然是中国大陆 IP」的失败。返回 `true` 表示就此进入暂停。
    pub fn record_failure(&mut self, now: Instant, give_up_after: u32, pause: Duration) -> bool {
        self.failed_rounds = self.failed_rounds.saturating_add(1);
        if self.failed_rounds < give_up_after {
            return false;
        }
        // 暂停期满后再失败一轮就重新暂停，而不是从头再数 `give_up_after` 轮。
        self.failed_rounds = give_up_after.saturating_sub(1);
        self.paused_until = Some(now + pause);
        true
    }

    /// 换到了一个地区正常的出口。
    pub fn record_success(&mut self) {
        *self = Self::default();
    }

    /// 按一轮换 IP 的结果更新止损状态。返回 `true` 表示就此进入暂停。
    ///
    /// `tolerated`：这一轮是否放宽了标准、接受被当成中国大陆 IP 的候选（暂停期内
    /// 因人机验证换 IP 时如此）。放宽标准换来的出口说明不了地区是否正常。
    fn observe(
        &mut self,
        round: RotationRound,
        tolerated: bool,
        now: Instant,
        give_up_after: u32,
        pause: Duration,
    ) -> bool {
        if round.switched {
            if !tolerated {
                self.record_success();
            }
            return false;
        }
        // 只有「新账户拿到的出口全是中国大陆 IP」才算地区止损的一轮；候选隧道
        // 建不起来、候选被判为异常流量之类的失败说明不了地区问题。候选里有的被当成
        // 中国大陆、有的不是，说明这个地区的出口池是混着的，再试还有机会，不该暂停
        // 12 小时。
        //
        // 这一轮是因为什么而换的并不重要：当前出口被人机验证拦着、而新账户拿到
        // 的全是中国大陆 IP 时，同样要靠止损放宽标准，否则人机验证永远换不掉。
        if round.cn_region_rejects > 0 && round.flagged_rejects == 0 {
            return self.record_failure(now, give_up_after, pause);
        }
        false
    }
}

/// 一轮换 IP 的结果。
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
struct RotationRound {
    /// 是否已切换到新出口。
    switched: bool,
    /// 本轮有多少个候选出口因为被当成中国大陆 IP 而被丢弃。
    cn_region_rejects: u32,
    /// 本轮有多少个候选出口因为被标记（人机验证，或判到俄罗斯、伊朗）而被丢弃。
    flagged_rejects: u32,
}

impl RotationRound {
    /// 这样的候选出口能不能用。
    fn acceptable(verdict: &Verdict, tolerate_cn_region: bool) -> bool {
        match verdict {
            Verdict::Clean => true,
            Verdict::ChinaRegion(_) => tolerate_cn_region,
            Verdict::Flagged(_) | Verdict::Inconclusive(_) => false,
        }
    }

    /// 一个候选出口能不能用。`verdict` 是切过去之后实际会用的那一族的判定
    /// （[`FamilySelector::assess`]），不是两族合在一起的。
    ///
    /// `tolerate_cn_region`：被当成中国大陆 IP 的候选是否仍然接受（地区止损处于
    /// 暂停期时为 `true`）。因地区被丢弃的候选会被记下来，供止损计数。
    fn consider(&mut self, verdict: &Verdict, tolerate_cn_region: bool) -> bool {
        let acceptable = Self::acceptable(verdict, tolerate_cn_region);
        if !acceptable {
            match verdict {
                Verdict::ChinaRegion(_) => self.cn_region_rejects += 1,
                Verdict::Flagged(_) => self.flagged_rejects += 1,
                Verdict::Clean | Verdict::Inconclusive(_) => {}
            }
        }
        acceptable
    }
}

/// 几条隧道共用的状态。
pub struct Shared {
    /// 预注册的身份池（`data_dir/identities/`）。几条隧道共用一个池。
    identity_pool: Mutex<IdentityPool>,
    /// 每条隧道现在用的是哪个账号（设备 ID）。同一个账号不能同时给两条隧道用：
    /// 密钥相同，Cloudflare 只会把回程流量发给最近握手的那一条。
    devices: ParkingMutex<HashMap<usize, String>>,
    /// 最近 1 小时内换 IP 的轮数，按总数限制。
    rotation_rounds: RotationRounds,
}

impl Shared {
    pub fn new(identity_pool: IdentityPool) -> Arc<Self> {
        Arc::new(Self {
            identity_pool: Mutex::new(identity_pool),
            devices: ParkingMutex::new(HashMap::new()),
            rotation_rounds: RotationRounds::default(),
        })
    }

    /// 别的隧道是否正在用 `device_id` 这个账号；是的话返回那条隧道的编号。
    fn used_elsewhere(&self, tunnel: usize, device_id: &str) -> Option<usize> {
        self.devices
            .lock()
            .iter()
            .find(|(holder, held)| **holder != tunnel && held.as_str() == device_id)
            .map(|(holder, _)| *holder)
    }

    /// 登记第 `tunnel` 条隧道改用 `device_id` 这个账号（它原先登记的账号随之
    /// 释放）。这个账号已经被别的隧道占着时不登记，返回占用者的编号。
    fn claim(&self, tunnel: usize, device_id: &str) -> std::result::Result<(), usize> {
        let mut devices = self.devices.lock();
        if let Some((holder, _)) = devices
            .iter()
            .find(|(holder, held)| **holder != tunnel && held.as_str() == device_id)
        {
            return Err(*holder);
        }
        devices.insert(tunnel, device_id.to_owned());
        Ok(())
    }
}

/// 一条隧道启动所需的东西：账号凭据，和已经完成握手的隧道。
pub struct Provisioned {
    credentials: WarpCredentials,
    connected: ConnectedTunnel,
}

/// 准备好第 `index` 条隧道：加载它的账号（没有就注册一个），握手建联。
pub async fn provision(
    index: usize,
    account: &AccountManager,
    shared: &Shared,
) -> Result<Provisioned> {
    let snapshot = account.load_or_register().await?;
    if let Err(holder) = shared.claim(index, &snapshot.credentials.device_id) {
        return Err(Error::other(format!(
            "第 {index} 条隧道的账号和第 {holder} 条是同一个（设备 ID {}）。同一个账号不能\
             同时用在两条隧道上：请删掉第 {index} 条的 account.json，程序会给它注册一个新账号",
            snapshot.credentials.device_id
        )));
    }
    info!(
        tunnel_ip = %snapshot.wg_config.tunnel_ip,
        peer = %snapshot.wg_config.peer_endpoint,
        "connecting WireGuard tunnel"
    );
    let connected = Tunnel::connect_candidate(snapshot.wg_config).await?;
    Ok(Provisioned {
        credentials: snapshot.credentials,
        connected,
    })
}

/// 跑一条隧道需要的全部依赖。
pub struct TunnelRuntime {
    pub cfg: Config,
    pub slot: Arc<TunnelSlot>,
    pub account: Arc<AccountManager>,
    pub resolver: Arc<Resolver>,
    pub shared: Arc<Shared>,
}

impl TunnelRuntime {
    /// 跑这条隧道直到停机。
    ///
    /// `ready`：已经准备好的账号和隧道。为 `None` 时先在后台把它们准备好，失败
    /// 了就过一会儿再试——多出来的隧道建不起来（最常见的是注册新账号被限流）
    /// 不该拖住整个服务，其余隧道在这期间照常接新连接。
    pub async fn run(self, ready: Option<Provisioned>, cancel: CancellationToken) -> Result<()> {
        let ready = match ready {
            Some(ready) => ready,
            None => match self.provision_until_ready(&cancel).await {
                Some(ready) => ready,
                // 还没准备好就停机了。
                None => return Ok(()),
            },
        };
        let wg_config = ready.connected.config.clone();
        // 句柄里原本是空的，这里是把第一条隧道装进去，没有旧代际要 drain。
        self.slot
            .tunnel
            .replace(ready.connected, ReplaceReason::Refresh);
        Supervisor::new(
            self.cfg,
            self.slot,
            self.account,
            self.resolver,
            self.shared,
            ready.credentials,
            wg_config,
        )
        .run(cancel)
        .await
    }

    async fn provision_until_ready(&self, cancel: &CancellationToken) -> Option<Provisioned> {
        let index = self.slot.index();
        let mut retry_in = PROVISION_RETRY_MIN;
        loop {
            let attempt = tokio::select! {
                biased;
                _ = cancel.cancelled() => return None,
                attempt = provision(index, &self.account, &self.shared) => attempt,
            };
            match attempt {
                Ok(ready) => return Some(ready),
                Err(e) => warn!(
                    error = %e,
                    retry_in_secs = retry_in.as_secs(),
                    "这条隧道暂时建不起来，稍后重试；其余隧道照常服务"
                ),
            }
            tokio::select! {
                biased;
                _ = cancel.cancelled() => return None,
                _ = tokio::time::sleep(retry_in) => {}
            }
            retry_in = (retry_in * 2).min(PROVISION_RETRY_MAX);
        }
    }
}

pub struct Supervisor {
    cfg: Config,
    /// 这个 supervisor 管的那条隧道。
    slot: Arc<TunnelSlot>,
    account: Arc<AccountManager>,
    resolver: Arc<Resolver>,
    shared: Arc<Shared>,
    /// 当前生效的凭据（rotate / re-register / 换 IP 时会被更新）
    creds: Mutex<WarpCredentials>,
    /// 当前已验证的隧道配置。第一级 Reconnect 直接复用，不访问 API。
    wg_config: Mutex<WireGuardConfig>,
    events_tx: mpsc::Sender<SupervisorEvent>,
    events_rx: Mutex<mpsc::Receiver<SupervisorEvent>>,
    consecutive_failures: Mutex<u8>,
    /// 最近一次恢复动作结束（无论成败）的时刻。在此之前观测到、排队到之后才
    /// 处理的探针结果描述的是「动作之前」的隧道，必须丢弃；否则一串过期的失败
    /// 会连续推动恢复阶梯，造成无谓的重注册/身份轮换风暴。
    last_recovery_completed: Mutex<Option<Instant>>,
    /// 恢复动作结束后叫醒健康探针立刻复查，而不是等下一个探测周期。
    reprobe: Arc<Notify>,
    rotation: Mutex<RotationGovernor>,
    cn_region: Mutex<RegionGuard>,
}

impl Supervisor {
    /// `slot` 里的隧道已经建好；`creds` / `wg_config` 是它现在用的账号和配置。
    ///
    /// 这条隧道是否健康、业务拨号的成败、新连接走哪一族，都记在 `slot` 上：
    /// SOCKS5 一侧读写的也是它。健康标志初始为 `false`，首次公网探针成功前不给
    /// 这条隧道分配连接。
    pub fn new(
        cfg: Config,
        slot: Arc<TunnelSlot>,
        account: Arc<AccountManager>,
        resolver: Arc<Resolver>,
        shared: Arc<Shared>,
        creds: WarpCredentials,
        wg_config: WireGuardConfig,
    ) -> Arc<Self> {
        let (tx, rx) = mpsc::channel(64);
        let rotation = RotationGovernor::sharing(shared.rotation_rounds.clone());
        Arc::new(Self {
            cfg,
            slot,
            account,
            resolver,
            shared,
            creds: Mutex::new(creds),
            wg_config: Mutex::new(wg_config),
            events_tx: tx,
            events_rx: Mutex::new(rx),
            consecutive_failures: Mutex::new(0),
            last_recovery_completed: Mutex::new(None),
            reprobe: Arc::new(Notify::new()),
            rotation: Mutex::new(rotation),
            cn_region: Mutex::new(RegionGuard::default()),
        })
    }

    /// 这条隧道的编号，写进指标的 `tunnel` 标签。
    fn label(&self) -> String {
        self.slot.label().to_owned()
    }

    pub async fn run(self: Arc<Self>, cancel: CancellationToken) -> Result<()> {
        info!("supervisor started");
        let mut background = tokio::task::JoinSet::new();
        let family = self.slot.families.mode();

        // 健康探针
        {
            let ctx = ProbeContext {
                slot: self.slot.clone(),
                cfg: self.cfg.health.clone(),
                resolver: self.resolver.clone(),
                reprobe: self.reprobe.clone(),
            };
            let tx = self.events_tx.clone();
            let child = cancel.child_token();
            background.spawn(health::probe_loop(ctx, tx, child).in_current_span());
        }

        // 出口 IP 信誉监测
        if self.cfg.reputation.enabled {
            background.spawn(
                reputation::monitor_loop(
                    self.slot.clone(),
                    self.resolver.clone(),
                    self.cfg.reputation.clone(),
                    self.events_tx.clone(),
                    cancel.child_token(),
                )
                .in_current_span(),
            );
        } else {
            info!("exit IP reputation monitor disabled");
            if family == FamilyMode::Auto {
                info!(
                    "[egress] family = \"auto\" 要靠信誉监测的结果选地址族；监测已关闭，\
                     IPv4 和 IPv6 出口都用（等同于 \"dual\"）"
                );
            }
        }
        if !self.slot.tunnel.has_ipv6() && family == FamilyMode::Ipv6 {
            if self.cfg.egress.strict_family {
                warn!(
                    "[egress] family = \"ipv6\" 且 strict_family = true，但当前隧道没有 \
                     IPv6 地址：所有连接都会被拒绝"
                );
            } else {
                warn!("[egress] family = \"ipv6\"，但当前隧道没有 IPv6 地址：连接实际走 IPv4");
            }
        }

        // 配置刷新定时器
        if !self.cfg.warp.refresh_interval.is_zero() {
            let interval = self.cfg.warp.refresh_interval;
            let tx = self.events_tx.clone();
            let child = cancel.child_token();
            background.spawn(
                async move {
                    let mut ticker = tokio::time::interval(interval);
                    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                    ticker.tick().await; // 跳过 interval 的首次立即 fire
                    loop {
                        tokio::select! {
                            biased;
                            _ = child.cancelled() => break,
                            _ = ticker.tick() => {
                                if tx.send(SupervisorEvent::RefreshTimerFired).await.is_err() {
                                    break;
                                }
                            }
                        }
                    }
                }
                .in_current_span(),
            );
        } else {
            info!("scheduled WARP config refresh disabled");
        }

        // 事件分发循环
        let mut rx = self.events_rx.lock().await;
        loop {
            tokio::select! {
                biased;
                _ = cancel.cancelled() => {
                    background.shutdown().await;
                    break;
                },
                joined = background.join_next(), if !background.is_empty() => {
                    return Err(match joined {
                        Some(Ok(())) => Error::other("supervisor background task exited unexpectedly"),
                        Some(Err(e)) => Error::other(format!("supervisor background task failed: {e}")),
                        None => Error::other("supervisor background tasks disappeared"),
                    });
                }
                Some(evt) = rx.recv() => {
                    if let Err(e) = self.handle_event(evt).await {
                        error!(error = %e, "supervisor handler failed");
                    }
                }
            }
        }
        info!("supervisor stopping");
        Ok(())
    }

    async fn handle_event(&self, evt: SupervisorEvent) -> Result<()> {
        match evt {
            SupervisorEvent::ProbeOk { observed_at } => {
                if self.probe_is_stale(observed_at).await {
                    debug!("discarding stale successful probe");
                    return Ok(());
                }
                self.slot.set_healthy(true);
                let mut fails = self.consecutive_failures.lock().await;
                if *fails > 0 {
                    info!(prior_failures = *fails, "probe ok — healthy again");
                    *fails = 0;
                }
            }
            SupervisorEvent::ProbeFailed {
                reason,
                observed_at,
            } => {
                if self.probe_is_stale(observed_at).await {
                    debug!(reason, "discarding stale failed probe");
                    return Ok(());
                }
                let unhealthy_after = self.cfg.health.unhealthy_after;
                let (action, failures) = {
                    let mut fails = self.consecutive_failures.lock().await;
                    *fails = fails.saturating_add(1);
                    let n = *fails;
                    let act = action_for(&self.cfg.recovery, n);
                    warn!(
                        failures = n,
                        reason,
                        ?act,
                        still_accepting =
                            !marks_unhealthy(n, unhealthy_after) && self.slot.is_healthy(),
                        "probe failed"
                    );
                    (act, n)
                };
                // 恢复动作从第一轮失败就开始（见下面的 escalate），但停止接新连接
                // 要等连续失败够了轮数：一轮失败时已建立的连接往往还在正常收发，
                // 原地重连加复查的这几秒里没有理由把新连接全部拒掉。
                if marks_unhealthy(failures, unhealthy_after) {
                    self.slot.set_healthy(false);
                }
                self.escalate(action, failures).await?;
            }
            SupervisorEvent::RefreshTimerFired => {
                debug!("scheduled config refresh");
                if let Err(e) = self.action_refresh().await {
                    warn!(error = %e, "scheduled refresh failed");
                }
            }
            SupervisorEvent::ExitIpFlagged {
                problem,
                reason,
                observed_at,
            } => {
                if self.probe_is_stale(observed_at).await {
                    debug!(reason, "discarding stale reputation verdict");
                    return Ok(());
                }
                if !self.slot.is_healthy() {
                    debug!(reason, "tunnel unhealthy; postponing exit IP rotation");
                    return Ok(());
                }
                self.handle_flagged_exit(problem, reason).await;
            }
        }
        Ok(())
    }

    async fn probe_is_stale(&self, observed_at: Instant) -> bool {
        self.last_recovery_completed
            .lock()
            .await
            .is_some_and(|completed| observed_at <= completed)
    }

    /// 一次恢复动作（或换 IP）结束：此前的观测全部作废，并让探针立刻复查。
    async fn finish_recovery(&self) {
        *self.last_recovery_completed.lock().await = Some(Instant::now());
        self.reprobe.notify_one();
    }

    async fn escalate(&self, action: RecoveryAction, failures: u8) -> Result<()> {
        if action == RecoveryAction::None {
            return Ok(());
        }
        // 任何一级恢复动作前都先按指数退避等一下
        self.backoff().await;
        let result = match action {
            RecoveryAction::None => Ok(()),
            // 第一次重连先试当前 endpoint；再失败就优先换别的 IP / 端口。
            RecoveryAction::Reconnect => {
                self.action_reconnect(failures > self.cfg.recovery.reconnect_after)
                    .await
            }
            RecoveryAction::RebuildConfig => self.action_rebuild_config().await,
            RecoveryAction::Reregister => self.action_reregister().await,
            RecoveryAction::RotateIdentity => self.action_rotate().await,
        };
        match &result {
            Ok(()) => info!(?action, "recovery step completed"),
            Err(e) => warn!(error = %e, ?action, "recovery step failed"),
        }
        // 成功与否都要作废旧观测并立刻复查：失败时下一轮探针给出的是「现在」的
        // 结论，而不是让排队中的过期失败把阶梯连推好几级。
        self.finish_recovery().await;
        result
    }

    async fn backoff(&self) {
        // 指数退避：backoff_min * 2^(failures-1)，封顶到 backoff_max
        let n = *self.consecutive_failures.lock().await;
        let min_ms = self.cfg.recovery.backoff_min.as_millis() as u64;
        let max_ms = self.cfg.recovery.backoff_max.as_millis() as u64;
        let exp = (n.saturating_sub(1)).min(16) as u32;
        let ms = min_ms.saturating_mul(2u64.saturating_pow(exp)).min(max_ms);
        debug!(failures = n, backoff_ms = ms, "applying recovery backoff");
        tokio::time::sleep(Duration::from_millis(ms)).await;
    }

    /// 把 `cfg` 原地套到现有隧道上；身份变了才整条重建。返回最终生效的配置。
    async fn apply_config(
        &self,
        mut cfg: WireGuardConfig,
        prefer_other_endpoints: bool,
        reason: ReplaceReason,
    ) -> Result<WireGuardConfig> {
        match self
            .slot
            .tunnel
            .reconnect_in_place(&cfg, prefer_other_endpoints)
            .await?
        {
            InPlaceOutcome::Switched(endpoint) => {
                counter!(M_TUNNEL_RECONNECT_IN_PLACE, "tunnel" => self.label()).increment(1);
                cfg.peer_endpoint = endpoint;
                Ok(cfg)
            }
            InPlaceOutcome::IdentityChanged => {
                info!("tunnel identity changed; rebuilding the whole tunnel");
                let active = self.slot.tunnel.rebuild(cfg, reason).await?;
                counter!(M_TUNNEL_REBUILD, "tunnel" => self.label()).increment(1);
                Ok(active)
            }
        }
    }

    async fn action_reconnect(&self, prefer_other_endpoints: bool) -> Result<()> {
        let wg = self.wg_config.lock().await.clone();
        let active = self
            .apply_config(wg, prefer_other_endpoints, ReplaceReason::Recovery)
            .await?;
        *self.wg_config.lock().await = active;
        Ok(())
    }

    /// 恢复阶梯第二级：向 API 拉一份新配置（endpoint 候选可能已经变了），再原地
    /// 重连。走到这一级说明直接重连没用，所以优先尝试别的 endpoint。
    async fn action_rebuild_config(&self) -> Result<()> {
        let creds = self.creds.lock().await.clone();
        let mut fresh = self.account.refresh_config(&creds).await?;
        fresh.peer_endpoint = self.wg_config.lock().await.peer_endpoint;
        let active = self
            .apply_config(fresh, true, ReplaceReason::Recovery)
            .await?;
        *self.wg_config.lock().await = active;
        Ok(())
    }

    /// 周期刷新：向 API 拉新配置。身份没变（绝大多数情况）时**完全不动隧道**，
    /// 只把新的 endpoint 候选记下来，留给以后的重连使用。
    async fn action_refresh(&self) -> Result<()> {
        let creds = self.creds.lock().await.clone();
        let mut fresh = self.account.refresh_config(&creds).await?;
        let current = self.wg_config.lock().await.clone();
        if same_identity(&current, &fresh) {
            // 保留当前正在用的 endpoint（可能是握手时选中的备用端口）。
            fresh.peer_endpoint = current.peer_endpoint;
            *self.wg_config.lock().await = fresh;
            debug!("WARP config refreshed; identity unchanged, tunnel left untouched");
            return Ok(());
        }
        info!("WARP config refresh changed the tunnel identity; rebuilding");
        let active = self
            .slot
            .tunnel
            .rebuild(fresh, ReplaceReason::Refresh)
            .await?;
        *self.wg_config.lock().await = active;
        counter!(M_TUNNEL_REBUILD, "tunnel" => self.label()).increment(1);
        Ok(())
    }

    /// 把这条隧道的账号换成 `file`：先登记占用（同一个账号不能同时给两条隧道
    /// 用），再写盘。写盘失败时登记退回原来的账号。
    async fn switch_account(&self, file: &AccountFile) -> Result<()> {
        let index = self.slot.index();
        let previous = self.creds.lock().await.device_id.clone();
        if let Err(holder) = self.shared.claim(index, &file.credentials.device_id) {
            return Err(Error::other(format!(
                "account {} is already in use by tunnel {holder}",
                file.credentials.device_id
            )));
        }
        if let Err(e) = self.account.commit_candidate(file).await {
            let _ = self.shared.claim(index, &previous);
            return Err(e);
        }
        *self.creds.lock().await = file.credentials.clone();
        Ok(())
    }

    /// 身份池里下一个可用的身份。池是几条隧道共用的，别的隧道正在用的跳过；
    /// 转完一圈都不可用时返回 `None`。
    async fn next_pool_identity(&self) -> Option<PathBuf> {
        let mut pool = self.shared.identity_pool.lock().await;
        for _ in 0..pool.paths().len() {
            let file = pool.next_identity()?;
            let in_use_by = self
                .account
                .device_id_of(&file)
                .and_then(|device_id| self.shared.used_elsewhere(self.slot.index(), &device_id));
            match in_use_by {
                Some(holder) => debug!(
                    file = %file.display(),
                    holder,
                    "skipping pool identity in use by another tunnel"
                ),
                None => return Some(file),
            }
        }
        None
    }

    async fn action_reregister(&self) -> Result<()> {
        // 候选账号和候选隧道都成功后才提交，任何 API/握手/磁盘错误
        // 都会保留当前可用账号与隧道。
        match self.account.prepare_reregister().await {
            Ok(candidate) => {
                let next_wg = candidate.wg_config;
                let connected = Tunnel::connect_candidate(next_wg).await?;
                self.switch_account(&candidate.account_file).await?;
                *self.wg_config.lock().await = connected.config.clone();
                self.slot.tunnel.replace(connected, ReplaceReason::Recovery);
                counter!(M_REREGISTER, "tunnel" => self.label()).increment(1);
                counter!(M_TUNNEL_REBUILD, "tunnel" => self.label()).increment(1);
                Ok(())
            }
            Err(e) => {
                warn!(
                    error = %e,
                    "reregister 失败（多半 register_cooldown 未到），fallback 到 rebuild_config"
                );
                self.action_rebuild_config().await
            }
        }
    }

    async fn action_rotate(&self) -> Result<()> {
        let next = self.next_pool_identity().await;
        match next {
            Some(file) => {
                let candidate = self.account.prepare_identity(&file).await?;
                let next_wg = candidate.wg_config;
                let connected = Tunnel::connect_candidate(next_wg).await?;
                self.switch_account(&candidate.account_file).await?;
                *self.wg_config.lock().await = connected.config.clone();
                self.slot.tunnel.replace(connected, ReplaceReason::Recovery);
                counter!(M_ROTATE, "tunnel" => self.label()).increment(1);
                counter!(M_TUNNEL_REBUILD, "tunnel" => self.label()).increment(1);
            }
            None => {
                // 空身份池**绝不能**是 no-op：`action_for` 在
                // `n >= rotate_identity_after` 之后永远返回 RotateIdentity，而
                // `consecutive_failures` 只有 ProbeOk 才清零。回退到 reregister
                // （其内部在 cooldown 未到时又回退到 rebuild_config），保证顶格
                // 恢复动作永远真正尝试修复隧道。
                warn!("identity pool empty; cannot rotate — falling back to reregister/rebuild so recovery never stalls");
                return self.action_reregister().await;
            }
        }
        Ok(())
    }

    // ─── 出口 IP 被标记 → 换 IP ────────────────────────────────────────────

    fn count_rotation(&self, result: &'static str) {
        counter!(M_REPUTATION_ROTATION, "tunnel" => self.label(), "result" => result).increment(1);
    }

    async fn handle_flagged_exit(&self, problem: ExitProblem, reason: String) {
        let r = &self.cfg.reputation;
        let now = Instant::now();
        // 地区止损处于暂停期：因地区的换 IP 整轮跳过；因人机验证的换 IP 照常进行，
        // 但不再因为候选出口是中国大陆 IP 而丢弃它（否则永远换不成）。
        let cn_region_paused = self.cn_region.lock().await.paused(now);
        if problem == ExitProblem::ChinaRegion {
            if let Some(remaining) = cn_region_paused {
                self.count_rotation("cn_region_paused");
                debug!(
                    reason,
                    resume_in_secs = remaining.as_secs(),
                    "出口 IP 仍被 Google 当成中国大陆 IP；因地区换 IP 处于暂停期"
                );
                return;
            }
        }
        if let Err(wait) = self
            .rotation
            .lock()
            .await
            .admit(now, r.max_rotations_per_hour)
        {
            self.count_rotation("throttled");
            match problem {
                ExitProblem::Flagged => warn!(
                    reason,
                    retry_in_secs = wait.as_secs(),
                    "出口 IP 仍被 Google 标记，但刚换过或刚试过，还没到下一次换 IP 的时间"
                ),
                ExitProblem::ChinaRegion => warn!(
                    reason,
                    retry_in_secs = wait.as_secs(),
                    "出口 IP 仍被 Google 当成中国大陆 IP，但刚换过或刚试过，还没到下一次换 IP 的时间"
                ),
            }
            return;
        }

        match problem {
            ExitProblem::Flagged => info!(reason, "出口 IP 被 Google 标记，开始更换出口 IP"),
            ExitProblem::ChinaRegion => {
                info!(reason, "出口 IP 被 Google 当成中国大陆 IP，开始更换出口 IP")
            }
        }
        let tolerate_cn_region = cn_region_paused.is_some();
        let outcome = self.rotate_exit_ip(tolerate_cn_region).await;
        let switched = matches!(outcome, Ok(round) if round.switched);
        let finished = Instant::now();
        self.rotation.lock().await.record(
            finished,
            switched,
            r.rotation_cooldown,
            r.min_exit_dwell,
        );
        let round = match outcome {
            Ok(round) => round,
            Err(e) => {
                self.count_rotation("error");
                warn!(error = %e, "更换出口 IP 失败；当前隧道保持不变，冷却后再试");
                return;
            }
        };
        if round.switched {
            self.count_rotation("switched");
        } else {
            self.count_rotation("exhausted");
            warn!(
                candidates = r.max_candidates_per_rotation,
                cn_region_rejects = round.cn_region_rejects,
                "本轮没有找到通过 Google 检测的出口 IP；当前隧道保持不变，冷却后再试"
            );
        }
        let gave_up = self.cn_region.lock().await.observe(
            round,
            tolerate_cn_region,
            finished,
            r.cn_region_give_up_after,
            r.cn_region_pause,
        );
        if gave_up {
            self.count_rotation("cn_region_gave_up");
            warn!(
                rounds = r.cn_region_give_up_after,
                pause = ?r.cn_region_pause,
                "连续多轮换到的出口仍被 Google 当成中国大陆 IP，暂停因地区换 IP。\
                 Cloudflare 让 WARP 出口 IP 的位置跟随本机的真实位置：本机 IP 自己被归到\
                 中国大陆时，换账户没有用。暂停期间检测照常进行；人机验证触发的换 IP \
                 照常进行，并且不再要求新出口的地区正常。不需要这项检测可设 \
                 [reputation] detect_cn_region = false"
            );
        }
    }

    /// 找一个出口 IP 通过 Google 检测的账户并切过去；`switched = false` 表示试完了
    /// 候选都不行。整个过程中当前隧道照常服务。
    ///
    /// `tolerate_cn_region`：候选出口被当成中国大陆 IP 时是否仍然接受（地区止损
    /// 处于暂停期时为 `true`）。
    async fn rotate_exit_ip(&self, tolerate_cn_region: bool) -> Result<RotationRound> {
        let r = &self.cfg.reputation;
        let mut round = RotationRound::default();
        let old_creds = self.creds.lock().await.clone();
        let old_exit = match self.slot.tunnel.probe_dialer() {
            Ok(dialer) => {
                let in_use = self.slot.families.policy().family();
                reputation::exit_info(&dialer, &self.resolver, r.timeout, in_use).await
            }
            Err(_) => reputation::ExitInfo::default(),
        };

        // 候选来源：先用身份池里预先注册好的账户，再现场注册新账户。
        let mut pool_files = self
            .shared
            .identity_pool
            .lock()
            .await
            .paths()
            .to_vec()
            .into_iter();

        for attempt in 1..=r.max_candidates_per_rotation {
            // disposable：这个账户是本轮现场注册的，没被采用就应当注销。
            let (candidate, disposable) = if let Some(file) = pool_files.next() {
                match self.account.prepare_identity(&file).await {
                    Ok(candidate)
                        if candidate.account_file.credentials.device_id == old_creds.device_id =>
                    {
                        debug!(file = %file.display(), "skipping pool identity already in use");
                        continue;
                    }
                    // 身份池是几条隧道共用的：别的隧道正在用的身份不能再拿来用。
                    Ok(candidate)
                        if self
                            .shared
                            .used_elsewhere(
                                self.slot.index(),
                                &candidate.account_file.credentials.device_id,
                            )
                            .is_some() =>
                    {
                        debug!(file = %file.display(), "skipping pool identity in use by another tunnel");
                        continue;
                    }
                    Ok(candidate) => (candidate, false),
                    Err(e) => {
                        warn!(file = %file.display(), error = %e, "identity pool entry unusable");
                        continue;
                    }
                }
            } else if old_creds.is_teams {
                warn!("当前是 Teams 账户，无法自动注册新身份；身份池也没有可用的候选");
                return Ok(round);
            } else {
                // 连着注册的几个账户之间由账号管理器的注册节拍隔开。注册被 API
                // 拒绝（多半是限流）就结束本轮，交给冷却退避。
                (self.account.register_fresh().await?, true)
            };

            let connected = match Tunnel::connect_candidate(candidate.wg_config.clone()).await {
                Ok(connected) => connected,
                Err(e) => {
                    warn!(attempt, error = %e, "候选账户的隧道建不起来，丢弃");
                    self.discard_candidate(&candidate.account_file, disposable)
                        .await;
                    continue;
                }
            };
            let dialer = connected.probe_dialer();
            let exit = self.check_candidate(&dialer, tolerate_cn_region).await;
            // 候选和当前出口用同一把尺子：只看切过去之后实际会用的那一族。IPv4
            // 被当成中国大陆 IP 而 IPv6 正常的候选，在只用 IPv6 时就是合格的。
            let assessed = self.slot.families.assess(&exit);
            let verdict = assessed.verdict;
            let new_exit =
                reputation::exit_info(&dialer, &self.resolver, r.timeout, assessed.policy.family())
                    .await;

            if !round.consider(&verdict, tolerate_cn_region) {
                info!(
                    attempt,
                    exit = %new_exit,
                    ?verdict,
                    ipv4 = ?exit.v4,
                    ipv6 = ?exit.v6,
                    "候选出口 IP 没有通过 Google 检测，丢弃"
                );
                connected.managed.shutdown().await;
                self.discard_candidate(&candidate.account_file, disposable)
                    .await;
                continue;
            }

            if let Err(e) = self.switch_account(&candidate.account_file).await {
                connected.managed.shutdown().await;
                self.discard_candidate(&candidate.account_file, disposable)
                    .await;
                return Err(e);
            }
            *self.wg_config.lock().await = connected.config.clone();
            // 新出口的两族各是什么状态刚刚探过：先按它选好地址族再切隧道，新隧道
            // 上的第一条连接就走对的那一族，不必等下一轮监测。
            self.slot.families.adopt(&exit);
            // 旧隧道本身是通的（只是 IP 被标记），而且和新隧道用的是不同的密钥，
            // 两者互不干扰：给足 drain 窗口，让在途连接自己结束。
            self.slot
                .tunnel
                .replace(connected, ReplaceReason::ExitRotation);
            info!(
                attempt,
                old_exit = %old_exit,
                new_exit = %new_exit,
                "出口 IP 已更换：新出口通过 Google 检测，新连接已切换到新隧道"
            );
            self.schedule_old_account_cleanup(old_creds).await;
            self.finish_recovery().await;
            round.switched = true;
            return Ok(round);
        }
        Ok(round)
    }

    /// 把候选出口连着测 `candidate_checks` 遍，合成一个结论（每一族取最差的一次）。
    /// 有一遍不合格就不再往下测。
    async fn check_candidate(
        &self,
        dialer: &crate::tunnel::ProbeDialer,
        tolerate_cn_region: bool,
    ) -> reputation::ExitCheck {
        let r = &self.cfg.reputation;
        let mut exit = reputation::check(dialer, &self.resolver, r).await;
        for _ in 1..r.candidate_checks {
            let verdict = self.slot.families.assess(&exit).verdict;
            if !RotationRound::acceptable(&verdict, tolerate_cn_region) {
                break;
            }
            tokio::time::sleep(CANDIDATE_CHECK_GAP).await;
            exit = exit.worst(reputation::check(dialer, &self.resolver, r).await);
        }
        exit
    }

    /// 丢弃一个没被采用的候选账户；现场注册的顺手向 Cloudflare 注销掉。
    async fn discard_candidate(&self, file: &AccountFile, disposable: bool) {
        if !disposable {
            return;
        }
        if let Err(e) = self.account.delete_account(&file.credentials).await {
            debug!(
                device_id = %file.credentials.device_id,
                error = %e,
                "failed to delete unused WARP registration"
            );
        }
    }

    /// 换 IP 成功后，等旧隧道 drain 完再注销旧账户。
    async fn schedule_old_account_cleanup(&self, old: WarpCredentials) {
        if !self.cfg.reputation.delete_replaced_account || old.is_teams {
            return;
        }
        // 身份池里的账户是用户自己维护的，之后还可能轮换回来，永远不注销。
        let in_pool = {
            let pool = self.shared.identity_pool.lock().await;
            pool.paths().iter().any(|path| {
                self.account.device_id_of(path).as_deref() == Some(old.device_id.as_str())
            })
        };
        if in_pool {
            debug!(device_id = %old.device_id, "replaced account belongs to the identity pool; keeping it");
            return;
        }
        // 注销之后旧隧道会立刻失效，所以必须等它上面的连接 drain 完。
        let delay =
            self.slot.tunnel.drain_grace(ReplaceReason::ExitRotation) + Duration::from_secs(10);
        let account = self.account.clone();
        tokio::spawn(
            async move {
                tokio::time::sleep(delay).await;
                match account.delete_account(&old).await {
                    Ok(()) => info!(device_id = %old.device_id, "replaced WARP account deleted"),
                    Err(e) => warn!(
                        device_id = %old.device_id,
                        error = %e,
                        "failed to delete replaced WARP account (harmless; it is simply left unused)"
                    ),
                }
            }
            .in_current_span(),
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::RecoveryConfig;
    use crate::family::{Family, FamilyPolicy, FamilySelector};

    fn recovery() -> RecoveryConfig {
        RecoveryConfig {
            reconnect_after: 1,
            rebuild_config_after: 3,
            reregister_after: 5,
            rotate_identity_after: 10,
            backoff_min: Duration::from_millis(0),
            backoff_max: Duration::from_millis(0),
        }
    }

    #[test]
    fn recovery_ladder_thresholds() {
        let r = recovery();
        assert_eq!(action_for(&r, 0), RecoveryAction::None);
        assert_eq!(action_for(&r, 1), RecoveryAction::Reconnect);
        assert_eq!(action_for(&r, 2), RecoveryAction::Reconnect);
        assert_eq!(action_for(&r, 3), RecoveryAction::RebuildConfig);
        assert_eq!(action_for(&r, 4), RecoveryAction::RebuildConfig);
        assert_eq!(action_for(&r, 5), RecoveryAction::Reregister);
        assert_eq!(action_for(&r, 9), RecoveryAction::Reregister);
        assert_eq!(action_for(&r, 10), RecoveryAction::RotateIdentity);
        assert_eq!(action_for(&r, 200), RecoveryAction::RotateIdentity);
    }

    #[test]
    fn recovery_ladder_picks_highest_threshold() {
        // 用户错配（reregister_after == rotate_identity_after）时
        // 应该取「更激进」的那一档
        let mut r = recovery();
        r.reregister_after = 10;
        r.rotate_identity_after = 10;
        assert_eq!(action_for(&r, 10), RecoveryAction::RotateIdentity);
    }

    const COOLDOWN: Duration = Duration::from_secs(300);

    #[test]
    fn rotation_is_spaced_by_the_cooldown() {
        let mut governor = RotationGovernor::default();
        let t0 = Instant::now();
        assert_eq!(governor.admit(t0, 4), Ok(()));
        governor.record(t0, true, COOLDOWN, Duration::ZERO);

        // 刚换完：冷却中，返回剩余等待时间。
        assert_eq!(
            governor.admit(t0 + Duration::from_secs(60), 4),
            Err(Duration::from_secs(240))
        );
        assert_eq!(governor.admit(t0 + COOLDOWN, 4), Ok(()));
    }

    /// 一轮没找到干净 IP 时冷却翻倍，成功一次后恢复；最长不超过 1 小时。
    #[test]
    fn failed_rounds_back_off_exponentially() {
        let mut governor = RotationGovernor::default();
        let mut now = Instant::now();
        let mut waits = Vec::new();
        for _ in 0..6 {
            governor.record(now, false, COOLDOWN, Duration::ZERO);
            // 用一个很大的每小时上限，只观察退避本身。
            let wait = governor.admit(now, 1_000).unwrap_err();
            waits.push(wait.as_secs());
            now += wait;
        }
        assert_eq!(waits, vec![300, 600, 1200, 2400, 3600, 3600]);

        governor.record(now, true, COOLDOWN, Duration::ZERO);
        assert_eq!(governor.admit(now, 1_000), Err(COOLDOWN));
        governor.record(now + COOLDOWN, false, COOLDOWN, Duration::ZERO);
        assert_eq!(
            governor.admit(now + COOLDOWN, 1_000),
            Err(COOLDOWN),
            "成功之后退避应当从头算起"
        );
    }

    /// 连续 N 轮换不到非中国大陆出口就暂停；暂停期满只给一轮机会。
    #[test]
    fn region_guard_pauses_after_repeated_failures() {
        const PAUSE: Duration = Duration::from_secs(12 * 60 * 60);
        let mut guard = RegionGuard::default();
        let t0 = Instant::now();
        assert_eq!(guard.paused(t0), None);
        assert!(!guard.record_failure(t0, 3, PAUSE));
        assert!(!guard.record_failure(t0, 3, PAUSE));
        assert_eq!(guard.paused(t0), None, "前两轮失败还不该暂停");
        assert!(guard.record_failure(t0, 3, PAUSE), "第三轮失败后进入暂停");
        assert_eq!(
            guard.paused(t0 + Duration::from_secs(60 * 60)),
            Some(Duration::from_secs(11 * 60 * 60))
        );

        // 暂停期满：放行一轮；这一轮再失败就立刻重新暂停。
        let resumed = t0 + PAUSE;
        assert_eq!(guard.paused(resumed), None);
        assert!(guard.record_failure(resumed, 3, PAUSE));
        assert_eq!(guard.paused(resumed), Some(PAUSE));
    }

    #[test]
    fn region_guard_resets_after_a_successful_rotation() {
        const PAUSE: Duration = Duration::from_secs(60 * 60);
        let mut guard = RegionGuard::default();
        let t0 = Instant::now();
        assert!(!guard.record_failure(t0, 3, PAUSE));
        assert!(!guard.record_failure(t0, 3, PAUSE));
        guard.record_success();
        // 成功之后从头数起：再失败两轮仍不暂停。
        assert!(!guard.record_failure(t0, 3, PAUSE));
        assert!(!guard.record_failure(t0, 3, PAUSE));
        assert_eq!(guard.paused(t0), None);
        assert!(guard.record_failure(t0, 3, PAUSE));

        // `give_up_after = 1`：第一轮失败就暂停。
        let mut strict = RegionGuard::default();
        assert!(strict.record_failure(t0, 1, PAUSE));
        assert_eq!(strict.paused(t0), Some(PAUSE));
    }

    /// 哪些轮次计入地区止损：只看「有没有候选仍被当成中国大陆 IP」。
    #[test]
    fn region_guard_only_counts_rounds_that_say_something_about_the_region() {
        const PAUSE: Duration = Duration::from_secs(60 * 60);
        let now = Instant::now();
        let failed = |cn_region_rejects| RotationRound {
            switched: false,
            cn_region_rejects,
            flagged_rejects: 0,
        };
        let switched = RotationRound {
            switched: true,
            cn_region_rejects: 1,
            flagged_rejects: 0,
        };
        let observe = |guard: &mut RegionGuard, round, tolerated| {
            guard.observe(round, tolerated, now, 2, PAUSE)
        };

        // 候选隧道都没建起来、或者候选是被人机验证拦下的（没有任何候选被地区
        // 检测拒绝）：不计数。
        let mut guard = RegionGuard::default();
        for _ in 0..5 {
            assert!(!observe(&mut guard, failed(0), false));
        }
        assert_eq!(guard.paused(now), None);

        // 候选仍是中国大陆 IP：第二轮进入暂停。
        assert!(!observe(&mut guard, failed(4), false));
        assert!(observe(&mut guard, failed(1), false));
        assert_eq!(guard.paused(now), Some(PAUSE));

        // 暂停期内放宽标准换来的出口不清除止损状态。
        assert!(!observe(&mut guard, switched, true));
        assert_eq!(guard.paused(now), Some(PAUSE));

        // 按完整标准换成功：从头数起。
        let mut guard = RegionGuard::default();
        assert!(!observe(&mut guard, failed(4), false));
        assert!(!observe(&mut guard, switched, false));
        assert!(!observe(&mut guard, failed(4), false));
        assert_eq!(guard.paused(now), None);
    }

    fn families(family: FamilyMode) -> FamilySelector {
        FamilySelector::new(
            &crate::config::EgressConfig {
                family,
                strict_family: false,
                ..Default::default()
            },
            true,
        )
    }

    fn exit(v4: Verdict, v6: Verdict) -> reputation::ExitCheck {
        reputation::ExitCheck { v4, v6: Some(v6) }
    }

    fn china() -> Verdict {
        Verdict::ChinaRegion("HTTP 302 跳转到 www.google.com.hk".into())
    }

    fn captcha() -> Verdict {
        Verdict::Flagged("HTTP 302 → /sorry/".into())
    }

    /// 走一轮换 IP 的候选筛选：返回这一轮的结果，以及被采用的候选（如果有）。
    fn rotation_round(
        families: &FamilySelector,
        candidates: &[reputation::ExitCheck],
        tolerate_cn_region: bool,
    ) -> (RotationRound, Option<reputation::ExitCheck>) {
        let mut round = RotationRound::default();
        for candidate in candidates {
            let verdict = families.assess(candidate).verdict;
            if round.consider(&verdict, tolerate_cn_region) {
                round.switched = true;
                return (round, Some(candidate.clone()));
            }
        }
        (round, None)
    }

    /// 现场遇到的情形：每个账户的 IPv4 出口都被当成中国大陆 IP，IPv6 出口
    /// 有的被人机验证拦着、有的正常。v0.5.2 把两族合在一起判，候选全部不合格，
    /// 三轮之后暂停 12 小时；现在 IPv6 正常的候选就是合格的，IPv6 被拦的候选
    /// 也不算「地区」原因。
    #[test]
    fn china_ipv4_does_not_trip_the_region_guard_while_ipv6_is_usable() {
        const PAUSE: Duration = Duration::from_secs(12 * 60 * 60);
        let now = Instant::now();
        let families = families(FamilyMode::Auto);
        let mut guard = RegionGuard::default();

        // 当前出口：IPv4 中国大陆，IPv6 首页要人机验证。只用 IPv6，并且是按
        // 「被拦截」申请换 IP，不是按「地区」。
        let seen = families.observe(&exit(china(), captcha()));
        assert_eq!(seen.policy, FamilyPolicy::Only(Family::V6));
        assert!(matches!(seen.verdict, Verdict::Flagged(_)));

        // 连着几轮，候选的 IPv6 也都被拦：没换成，但不计入地区止损。
        let blocked = vec![exit(china(), captcha()); 4];
        for _ in 0..5 {
            let (round, adopted) = rotation_round(&families, &blocked, false);
            assert_eq!(adopted, None);
            assert_eq!(round.cn_region_rejects, 0);
            assert!(!guard.observe(round, false, now, 3, PAUSE));
        }
        assert_eq!(guard.paused(now), None);

        // 出现一个 IPv6 正常的候选：采用它，哪怕它的 IPv4 仍然是中国大陆 IP。
        let candidates = [exit(china(), captcha()), exit(china(), Verdict::Clean)];
        let (round, adopted) = rotation_round(&families, &candidates, false);
        assert!(round.switched);
        let adopted = adopted.expect("IPv6 正常的候选应当被采用");
        families.adopt(&adopted);
        assert_eq!(families.policy(), FamilyPolicy::Only(Family::V6));
        assert_eq!(families.observe(&adopted).verdict, Verdict::Clean);
    }

    /// 两族都被当成中国大陆 IP 时，地区止损照旧生效。
    #[test]
    fn region_guard_still_applies_when_every_family_is_treated_as_china() {
        const PAUSE: Duration = Duration::from_secs(12 * 60 * 60);
        let now = Instant::now();
        let families = families(FamilyMode::Auto);
        let mut guard = RegionGuard::default();
        assert!(matches!(
            families.observe(&exit(china(), china())).verdict,
            Verdict::ChinaRegion(_)
        ));

        let candidates = vec![exit(china(), china()); 4];
        for round_no in 1..=3 {
            let (round, adopted) = rotation_round(&families, &candidates, false);
            assert_eq!(adopted, None);
            assert_eq!(round.cn_region_rejects, 4);
            assert_eq!(guard.observe(round, false, now, 3, PAUSE), round_no == 3);
        }
        assert_eq!(guard.paused(now), Some(PAUSE));

        // 暂停期内因人机验证换 IP 时放宽标准，这样的候选可以接受。
        let (round, adopted) = rotation_round(&families, &candidates, true);
        assert!(round.switched && adopted.is_some());
    }

    /// 「只用 IPv6」：候选的 IPv4 是什么状态完全不看。`dual` 则保持老行为，任意
    /// 一族有问题的候选都不要。
    #[test]
    fn candidates_are_judged_by_the_configured_family() {
        let candidates = [exit(china(), Verdict::Clean)];

        let (round, adopted) = rotation_round(&families(FamilyMode::Ipv6), &candidates, false);
        assert!(round.switched && adopted.is_some());

        let (round, adopted) = rotation_round(&families(FamilyMode::Ipv4), &candidates, false);
        assert_eq!(adopted, None);
        assert_eq!(round.cn_region_rejects, 1);

        let (round, adopted) = rotation_round(&families(FamilyMode::Dual), &candidates, false);
        assert_eq!(adopted, None);
        assert_eq!(round.cn_region_rejects, 1);
    }

    /// 默认连续 2 轮探测失败才停止接新连接；恢复动作不受影响，第一轮失败就开始。
    #[test]
    fn one_failed_round_no_longer_stops_new_connections() {
        let recovery = recovery();
        // 第一轮失败：原地重连，但还在接新连接。
        assert_eq!(action_for(&recovery, 1), RecoveryAction::Reconnect);
        assert!(!marks_unhealthy(1, 2));
        // 第二轮还失败：摘出去。
        assert!(marks_unhealthy(2, 2));
        assert!(marks_unhealthy(3, 2));
        // `unhealthy_after = 1` 是 v0.6.0 及之前的行为。
        assert!(marks_unhealthy(1, 1));
        assert!(marks_unhealthy(1, 0), "0 当作 1，不会变成永远健康");
        assert!(!marks_unhealthy(0, 1));
    }

    /// 每小时的换 IP 轮数按几条隧道的总数算；冷却则是每条隧道各算各的。
    #[test]
    fn hourly_rotation_cap_is_shared_between_tunnels() {
        let rounds = RotationRounds::default();
        let mut first = RotationGovernor::sharing(rounds.clone());
        let mut second = RotationGovernor::sharing(rounds.clone());
        let mut third = RotationGovernor::sharing(rounds);
        let t0 = Instant::now();

        // 上限 2 轮：两条隧道各换一轮之后，第三条这一小时内不能再换。
        assert_eq!(first.admit(t0, 2), Ok(()));
        first.record(t0, true, COOLDOWN, Duration::ZERO);
        assert_eq!(second.admit(t0, 2), Ok(()), "第一条的冷却不挡第二条");
        second.record(t0, true, COOLDOWN, Duration::ZERO);
        assert_eq!(third.admit(t0, 2), Err(ROTATION_WINDOW));
        // 第一条自己的冷却过了也一样：总数已经到上限。
        assert_eq!(
            first.admit(t0 + COOLDOWN, 2),
            Err(ROTATION_WINDOW - COOLDOWN)
        );
        // 最早的两轮滑出窗口后重新放行。
        assert_eq!(third.admit(t0 + ROTATION_WINDOW, 2), Ok(()));
    }

    /// 同一个账号同一时间只能登记给一条隧道。
    #[test]
    fn an_account_is_claimed_by_one_tunnel_at_a_time() {
        let dir = tempfile::tempdir().unwrap();
        let shared = Shared::new(IdentityPool::load(dir.path()).unwrap());
        assert_eq!(shared.claim(0, "device-a"), Ok(()));
        assert_eq!(shared.claim(1, "device-b"), Ok(()));
        assert_eq!(shared.claim(1, "device-a"), Err(0), "第 0 条正在用");
        assert_eq!(shared.used_elsewhere(1, "device-a"), Some(0));
        assert_eq!(shared.used_elsewhere(0, "device-a"), None, "自己占的不算");
        // 重复登记自己的账号没有问题（启动重试时会这样）。
        assert_eq!(shared.claim(0, "device-a"), Ok(()));

        // 第 0 条换了号之后，原来的账号被释放。
        assert_eq!(shared.claim(0, "device-c"), Ok(()));
        assert_eq!(shared.used_elsewhere(1, "device-a"), None);
        assert_eq!(shared.claim(1, "device-a"), Ok(()));
        assert_eq!(
            shared.used_elsewhere(0, "device-b"),
            None,
            "第 1 条已经不用它了"
        );
    }

    #[test]
    fn rotations_are_capped_per_hour() {
        let short = Duration::from_secs(30);
        let mut governor = RotationGovernor::default();
        let t0 = Instant::now();
        for i in 0..3u64 {
            let now = t0 + Duration::from_secs(i * 60);
            assert_eq!(governor.admit(now, 3), Ok(()));
            governor.record(now, true, short, Duration::ZERO);
        }
        // 第 4 轮：冷却早就过了，但 1 小时内已经 3 轮。
        let now = t0 + Duration::from_secs(10 * 60);
        assert_eq!(governor.admit(now, 3), Err(Duration::from_secs(50 * 60)));
        // 最早的一轮滑出窗口后重新放行。
        assert_eq!(governor.admit(t0 + ROTATION_WINDOW, 3), Ok(()));
    }

    const DWELL: Duration = Duration::from_secs(30 * 60);
    const MINUTE: Duration = Duration::from_secs(60);

    /// 换成功之后至少停留 `min_exit_dwell`；新出口很快又不行时停留时间翻倍，
    /// 封顶 2 小时；撑得够久就恢复。
    #[test]
    fn a_new_exit_is_kept_for_a_while_and_longer_when_exits_keep_failing() {
        let mut governor = RotationGovernor::default();
        let mut now = Instant::now();
        assert_eq!(governor.admit(now, 1_000), Ok(()), "第一次换不用等");
        governor.record(now, true, COOLDOWN, DWELL);

        // 每个新出口都是一到时间就又要换。
        let mut waits = Vec::new();
        for _ in 0..5 {
            let wait = governor.admit(now, 1_000).unwrap_err();
            waits.push(wait.as_secs() / 60);
            now += wait;
            assert_eq!(governor.admit(now, 1_000), Ok(()));
            governor.record(now, true, COOLDOWN, DWELL);
        }
        assert_eq!(waits, vec![30, 60, 120, 120, 120]);

        // 这个出口撑了 5 小时才要换：恢复到 30 分钟。
        now += Duration::from_secs(5 * 60 * 60);
        governor.record(now, true, COOLDOWN, DWELL);
        assert_eq!(governor.admit(now, 1_000), Err(DWELL));
    }

    /// 没换成的一轮不影响现有连接，按冷却时间重试，不套用停留时间。
    #[test]
    fn a_failed_round_retries_after_the_cooldown_not_the_dwell() {
        let mut governor = RotationGovernor::default();
        let now = Instant::now();
        governor.record(now, false, COOLDOWN, DWELL);
        assert_eq!(governor.admit(now, 1_000), Err(COOLDOWN));
    }

    /// 候选里有的被当成中国大陆、有的是别的问题：出口池是混着的，不计入地区止损。
    #[test]
    fn a_mixed_pool_does_not_trip_the_region_guard() {
        const PAUSE: Duration = Duration::from_secs(12 * 60 * 60);
        let now = Instant::now();
        let families = families(FamilyMode::Auto);
        let mut guard = RegionGuard::default();
        let mixed = vec![
            exit(china(), china()),
            exit(captcha(), captcha()),
            exit(china(), china()),
        ];
        for _ in 0..5 {
            let (round, adopted) = rotation_round(&families, &mixed, false);
            assert_eq!(adopted, None);
            assert_eq!((round.cn_region_rejects, round.flagged_rejects), (2, 1));
            assert!(!guard.observe(round, false, now, 3, PAUSE));
        }
        assert_eq!(guard.paused(now), None);
    }

    /// 一次回放的结果。
    #[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
    struct Replay {
        switches: usize,
        /// 第一次申请换 IP 的时刻（从头算的分钟数）。
        first_request: Option<u64>,
    }

    /// 2026-12-25 晚上一台线上机器（v0.7.2）的真实记录：19:49 换到的出口
    /// IPv6 要人机验证、IPv4 在中国和美国之间跳。数字是从 19:49 起的秒数，每次查到
    /// 问题之后 20 秒的复查都碰巧正常，直到最后一次。
    const FLAPPING_EXIT: [u64; 12] = [
        596, 1521, 2144, 2768, 3392, 3714, 5844, 7369, 7691, 8013, 9540, 9561,
    ];

    /// 用真实记录回放：旧规则 2 小时 39 分才申请换，新规则 25 分钟。
    #[test]
    fn a_flapping_exit_is_reported_without_consecutive_sightings() {
        let t0 = Instant::now();
        let mut window = reputation::SightingWindow::new(DWELL, 2);
        let mut replay = Replay::default();
        for at in FLAPPING_EXIT {
            if window.sighted(t0 + Duration::from_secs(at)) && replay.first_request.is_none() {
                replay.first_request = Some(at / 60);
            }
        }
        assert_eq!(replay.first_request, Some(25));

        // 旧规则：要连续两次，也就是两次之间只隔 20 秒左右。
        let old = FLAPPING_EXIT
            .windows(2)
            .find(|pair| pair[1] - pair[0] < 60)
            .map(|pair| pair[1] / 60);
        assert_eq!(old, Some(159));
    }

    /// 最坏的出口池：每个出口都时好时坏，查到问题的概率是一半。一整天里换的次数
    /// 有上限，两次之间不少于 30 分钟。
    #[test]
    fn a_hopeless_pool_does_not_cause_constant_switching() {
        let t0 = Instant::now();
        let day = Duration::from_secs(24 * 60 * 60);
        let mut governor = RotationGovernor::default();
        let mut window = reputation::SightingWindow::new(DWELL, 2);
        let mut switched_at: Vec<Duration> = Vec::new();
        let (mut at, mut tick) = (Duration::ZERO, 0u32);
        while at < day {
            // 5 分钟一查，一次坏一次好交替。
            tick += 1;
            if tick % 2 == 1 && window.sighted(t0 + at) && governor.admit(t0 + at, 4).is_ok() {
                governor.record(t0 + at, true, COOLDOWN, DWELL);
                window.clear();
                switched_at.push(at);
            }
            at += 5 * MINUTE;
        }
        assert!(switched_at.len() <= 14, "{switched_at:?}");
        assert!(
            switched_at
                .windows(2)
                .all(|pair| pair[1] - pair[0] >= DWELL),
            "{switched_at:?}"
        );
    }
}

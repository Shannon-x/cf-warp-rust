//! 多条隧道，以及新连接分给哪一条。
//!
//! # 为什么要多条隧道（v0.7.0）
//!
//! 现场两台机器各用一条隧道带 4000 到 6000 条连接时，新建连接有 16% 到 20% 拨号
//! 超时，而同一时间隧道在正常收发、程序内部没有任何丢包：握手包是在 Cloudflare
//! 一侧丢的。给每台机器多注册一个账号、把一部分新连接挪到第二条隧道上之后，
//! 两条隧道的超时都降到了 0——其中一条仍然带着 4600 条连接。也就是说，卡的是
//! **单条隧道每秒新建连接的数量**，不是连接总数。（Cloudflare 没有公布这样的
//! 限制，这是从现场对比推断出来的。）
//!
//! 所以这里做的事情很具体：一个进程同时用几个 WARP 账号、几条隧道，把新建
//! 连接在它们之间摊开。每条隧道是一个 [`TunnelSlot`]：自己的账号、自己的健康
//! 状态、自己的地址族选择、自己的恢复流程，互不牵连。[`TunnelPool`] 只负责
//! 一件事——新连接来了交给谁。
//!
//! # 怎么分
//!
//! 默认（`tunnel_select = "least_new_conns"`）交给健康的隧道里「最近 1 秒内新
//! 发起的拨号 + 还没连上的请求」最少的那一条：
//!
//! - 「最近 1 秒内新发起的拨号」就是要压低的那个量。它按实际发出去的拨号计，
//!   一个请求试了第二个地址就算两次。
//! - 「还没连上的请求」让一条正在丢握手包的隧道自动少接活：它上面的请求迟迟
//!   连不上，这个数就涨上去，新连接随之流向别的隧道，不必等到健康探针下结论。
//!
//! 已经建好的连接不搬。几条隧道的出口 IP 可能不同，同一个客户端先后的两条
//! 连接可能从不同的 IP 出去。
//!
//! # 一条隧道出问题时
//!
//! 每条隧道单独探测，被判为不健康的那一条不再接新连接，由它自己的 supervisor
//! 单独重连；其余的照常。全部不健康时才拒绝新连接（`reject_when`）。
//!
//! 健康探针下结论要几十秒（一轮探测加复查，连续两轮）。这段时间里不能让一条
//! 已经不通的隧道继续分到三分之一的新连接，所以分配时还看业务拨号本身：一条
//! 隧道连续 [`SUSPECT_AFTER_FAILURES`] 个请求拨不通、中间没有一个成功，就先
//! 靠后——只要还有别的隧道可用，它每 [`SUSPECT_TRIAL_INTERVAL`] 只分到一个
//! 请求，用来发现它恢复了；有一个请求连上，它就回到正常的分配里。几条隧道都
//! 这样时（多半是客户端在拨一批本来就不通的目标）不区别对待。

use crate::config::{Config, RejectWhen, TunnelSelect};
use crate::egress::EgressStats;
use crate::family::FamilySelector;
use crate::metrics::{
    M_BYTES_DOWN, M_BYTES_UP, M_CONNS_CLOSED, M_CONNS_OPENED, M_DIAL_ATTEMPT, M_DIAL_FAILURE,
    M_DIAL_TIMEOUT, M_TUNNELS, M_TUNNEL_ASSIGNED, M_TUNNEL_CONNECTIONS, M_TUNNEL_HEALTHY,
    M_TUNNEL_PENDING_DIALS, M_TUNNEL_SUSPECT,
};
use crate::tunnel::Tunnel;
use metrics::{counter, gauge, Counter, Gauge};
use parking_lot::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tracing::{info, warn};

/// 「最近新建」统计窗口的格数与每格的长度：10 × 100ms = 1 秒。
const METER_BUCKETS: usize = 10;
const METER_BUCKET: Duration = Duration::from_millis(100);

/// 连续这么多个请求拨号失败（中间没有一个成功），这条隧道在分配时就先靠后。
const SUSPECT_AFTER_FAILURES: u32 = 3;
/// 靠后的隧道每隔这么久仍然分到一个请求，用来发现它恢复了。
const SUSPECT_TRIAL_INTERVAL: Duration = Duration::from_secs(1);

/// 最近 1 秒内新发起的拨号数，按 100ms 一格滑动。
#[derive(Debug)]
struct NewConnMeter {
    epoch: Instant,
    window: Mutex<MeterWindow>,
}

#[derive(Debug, Default)]
struct MeterWindow {
    buckets: [u32; METER_BUCKETS],
    /// `buckets` 已经推进到的格号（自 `epoch` 起第几个 100ms）。
    tick: u64,
}

impl MeterWindow {
    /// 推进到 `tick`，把中间滑出窗口的格清零。
    fn roll(&mut self, tick: u64) {
        if tick <= self.tick {
            return;
        }
        let steps = (tick - self.tick).min(METER_BUCKETS as u64);
        for step in 1..=steps {
            self.buckets[((self.tick + step) % METER_BUCKETS as u64) as usize] = 0;
        }
        self.tick = tick;
    }

    fn add(&mut self, tick: u64) {
        self.roll(tick);
        let bucket = &mut self.buckets[(tick % METER_BUCKETS as u64) as usize];
        *bucket = bucket.saturating_add(1);
    }

    fn sum(&mut self, tick: u64) -> u32 {
        self.roll(tick);
        self.buckets
            .iter()
            .fold(0u32, |total, bucket| total.saturating_add(*bucket))
    }
}

impl NewConnMeter {
    fn new() -> Self {
        Self {
            epoch: Instant::now(),
            window: Mutex::new(MeterWindow::default()),
        }
    }

    fn tick(&self) -> u64 {
        (self.epoch.elapsed().as_millis() / METER_BUCKET.as_millis()) as u64
    }

    fn note(&self) {
        let tick = self.tick();
        self.window.lock().add(tick);
    }

    fn recent(&self) -> u32 {
        let tick = self.tick();
        self.window.lock().sum(tick)
    }
}

/// 一条隧道按编号预先建好的指标句柄。连接和字节计数在转发的热路径上，
/// 每次都按标签去查一遍太贵。
struct SlotMetrics {
    assigned: Counter,
    conns_opened: Counter,
    conns_closed: Counter,
    bytes_up: Counter,
    bytes_down: Counter,
    dial_attempt: Counter,
    dial_failure: Counter,
    dial_timeout: Counter,
    healthy: Gauge,
    suspect: Gauge,
    connections: Gauge,
    pending_dials: Gauge,
}

impl SlotMetrics {
    fn new(label: &str) -> Self {
        let tunnel = || label.to_owned();
        Self {
            assigned: counter!(M_TUNNEL_ASSIGNED, "tunnel" => tunnel()),
            conns_opened: counter!(M_CONNS_OPENED, "tunnel" => tunnel()),
            conns_closed: counter!(M_CONNS_CLOSED, "tunnel" => tunnel()),
            bytes_up: counter!(M_BYTES_UP, "tunnel" => tunnel()),
            bytes_down: counter!(M_BYTES_DOWN, "tunnel" => tunnel()),
            dial_attempt: counter!(M_DIAL_ATTEMPT, "tunnel" => tunnel()),
            dial_failure: counter!(M_DIAL_FAILURE, "tunnel" => tunnel()),
            dial_timeout: counter!(M_DIAL_TIMEOUT, "tunnel" => tunnel()),
            healthy: gauge!(M_TUNNEL_HEALTHY, "tunnel" => tunnel()),
            suspect: gauge!(M_TUNNEL_SUSPECT, "tunnel" => tunnel()),
            connections: gauge!(M_TUNNEL_CONNECTIONS, "tunnel" => tunnel()),
            pending_dials: gauge!(M_TUNNEL_PENDING_DIALS, "tunnel" => tunnel()),
        }
    }
}

/// 一条隧道以及只属于它的状态。
pub struct TunnelSlot {
    index: usize,
    label: String,
    /// 这一条的 WireGuard 隧道。账号还没准备好时是空的，拨号返回
    /// `TunnelNotReady`。
    pub tunnel: Arc<Tunnel>,
    healthy: AtomicBool,
    /// 是否曾经通过过健康探针（只用来区分「刚启动」和「恢复了」两种日志）。
    ever_healthy: AtomicBool,
    /// 这条隧道上业务拨号的成败，喂给它自己的健康探针。
    pub egress: Arc<EgressStats>,
    /// 这条隧道上新连接走 IPv4 出口还是 IPv6 出口。
    pub families: Arc<FamilySelector>,
    meter: NewConnMeter,
    /// 已经分给这条隧道、还没连上（也没失败）的请求数。
    pending: AtomicUsize,
    /// 最近连续有多少个请求拨号失败（有一个成功就清零）。
    failed_in_a_row: AtomicU32,
    /// 靠后期间上一次分到请求的时刻。
    last_trial: Mutex<Option<Instant>>,
    /// 池子里一共有几条隧道（只用来决定日志怎么写）。
    siblings: usize,
    metrics: SlotMetrics,
}

impl TunnelSlot {
    fn new(index: usize, siblings: usize, cfg: &Config) -> Arc<Self> {
        let label = index.to_string();
        let slot = Self {
            index,
            tunnel: Tunnel::empty(index),
            healthy: AtomicBool::new(false),
            ever_healthy: AtomicBool::new(false),
            egress: Arc::new(EgressStats::new()),
            families: Arc::new(FamilySelector::for_tunnel(
                index,
                cfg.family_for_tunnel(index),
                cfg.egress.strict_family,
                cfg.reputation.enabled,
            )),
            meter: NewConnMeter::new(),
            pending: AtomicUsize::new(0),
            failed_in_a_row: AtomicU32::new(0),
            last_trial: Mutex::new(None),
            siblings,
            metrics: SlotMetrics::new(&label),
            label,
        };
        slot.metrics.healthy.set(0.0);
        slot.metrics.suspect.set(0.0);
        Arc::new(slot)
    }

    /// 隧道编号，从 0 起。
    pub fn index(&self) -> usize {
        self.index
    }

    /// 写进指标 `tunnel` 标签的编号。
    pub fn label(&self) -> &str {
        &self.label
    }

    pub fn is_healthy(&self) -> bool {
        self.healthy.load(Ordering::Acquire)
    }

    /// 由这条隧道的 supervisor 调用：是否还给它分配新连接。
    pub fn set_healthy(&self, healthy: bool) {
        let was = self.healthy.swap(healthy, Ordering::AcqRel);
        self.metrics.healthy.set(if healthy { 1.0 } else { 0.0 });
        if was == healthy {
            return;
        }
        if healthy {
            // 刚通过探测：之前记的连续失败说的是恢复之前的事。
            self.clear_suspicion();
            let first = !self.ever_healthy.swap(true, Ordering::AcqRel);
            if self.siblings > 1 {
                if first {
                    info!(tunnel = self.index, "隧道就绪，开始接新连接");
                } else {
                    info!(tunnel = self.index, "隧道恢复，重新接新连接");
                }
            }
        } else if self.siblings > 1 {
            warn!(
                tunnel = self.index,
                "隧道被判为不健康：不再给它分配新连接，其余隧道照常；它上面已有的连接不动"
            );
        } else {
            warn!("隧道被判为不健康：恢复之前新连接会被拒绝");
        }
    }

    /// 一个请求在这条隧道上的拨号有了结果（`ok` = 连上了）。因配置而没有发出
    /// 拨号的请求不算。
    pub fn note_dial_result(&self, ok: bool) {
        self.note_dial_result_at(ok, Instant::now());
    }

    fn note_dial_result_at(&self, ok: bool, now: Instant) {
        if ok {
            self.clear_suspicion();
            return;
        }
        let failures = self.failed_in_a_row.fetch_add(1, Ordering::AcqRel) + 1;
        if failures >= SUSPECT_AFTER_FAILURES {
            // 刚失败的这个请求就算一次试探：下一次试探从现在起再等一个间隔。
            *self.last_trial.lock() = Some(now);
        }
        if failures == SUSPECT_AFTER_FAILURES {
            self.metrics.suspect.set(1.0);
            if self.siblings > 1 {
                warn!(
                    tunnel = self.index,
                    failures, "隧道上连续几个请求都拨不通：有别的隧道可用时，新连接先分给它们"
                );
            }
        }
    }

    fn clear_suspicion(&self) {
        let failures = self.failed_in_a_row.swap(0, Ordering::AcqRel);
        if failures >= SUSPECT_AFTER_FAILURES {
            self.metrics.suspect.set(0.0);
            if self.siblings > 1 {
                info!(tunnel = self.index, "隧道上的请求又能拨通了，恢复正常分配");
            }
        }
    }

    /// 最近的请求是否连续拨不通。
    fn is_suspect(&self) -> bool {
        self.failed_in_a_row.load(Ordering::Acquire) >= SUSPECT_AFTER_FAILURES
    }

    /// 靠后期间是否轮到它分一个请求；是的话记下这一次。
    fn claim_trial(&self, now: Instant) -> bool {
        let mut last = self.last_trial.lock();
        let due = last.is_none_or(|at| now.saturating_duration_since(at) >= SUSPECT_TRIAL_INTERVAL);
        if due {
            *last = Some(now);
        }
        due
    }

    /// 选隧道时比较的量：最近 1 秒内新发起的拨号，加上还没连上的请求。
    fn load(&self) -> u64 {
        u64::from(self.meter.recent()) + self.pending.load(Ordering::Relaxed) as u64
    }

    /// 一个新请求分给了这条隧道。
    fn begin(self: &Arc<Self>) -> PendingDial {
        self.meter.note();
        self.pending.fetch_add(1, Ordering::Relaxed);
        self.metrics.assigned.increment(1);
        self.metrics.pending_dials.increment(1.0);
        PendingDial { slot: self.clone() }
    }

    /// 向这条隧道发起了一次拨号。`extra`：同一个请求的第二个及以后的地址——
    /// 它在隧道里同样是一条新连接，要计入「最近新建」。
    pub fn note_dial_attempt(&self, extra: bool) {
        self.metrics.dial_attempt.increment(1);
        if extra {
            self.meter.note();
        }
    }

    pub fn note_dial_failure(&self) {
        self.metrics.dial_failure.increment(1);
    }

    pub fn note_dial_timeout(&self) {
        self.metrics.dial_timeout.increment(1);
    }

    /// 一条连接在这条隧道上建好了；返回值在连接结束时 drop。
    pub fn connection_opened(self: &Arc<Self>) -> ActiveConnection {
        self.metrics.conns_opened.increment(1);
        self.metrics.connections.increment(1.0);
        ActiveConnection { slot: self.clone() }
    }
}

/// 一个已经分给某条隧道、正在建连的请求。drop 时不再计入那条隧道的「还没
/// 连上的请求」。
pub struct PendingDial {
    slot: Arc<TunnelSlot>,
}

impl PendingDial {
    pub fn slot(&self) -> &Arc<TunnelSlot> {
        &self.slot
    }
}

impl Drop for PendingDial {
    fn drop(&mut self) {
        self.slot.pending.fetch_sub(1, Ordering::Relaxed);
        self.slot.metrics.pending_dials.decrement(1.0);
    }
}

/// 一条正在转发的连接。drop 时从那条隧道的连接数里减掉。
pub struct ActiveConnection {
    slot: Arc<TunnelSlot>,
}

impl ActiveConnection {
    /// 连接正常结束：记下它传输的字节数。
    pub fn closed(self, bytes_up: u64, bytes_down: u64) {
        self.slot.metrics.bytes_up.increment(bytes_up);
        self.slot.metrics.bytes_down.increment(bytes_down);
        self.slot.metrics.conns_closed.increment(1);
    }
}

impl Drop for ActiveConnection {
    fn drop(&mut self) {
        self.slot.metrics.connections.decrement(1.0);
    }
}

/// 全部隧道。
pub struct TunnelPool {
    slots: Vec<Arc<TunnelSlot>>,
    select: TunnelSelect,
    reject_when: RejectWhen,
    /// 每次挑选从哪一条开始看，轮转：几条隧道分数相同时不会总落在第 0 条上。
    cursor: AtomicUsize,
    /// 启动时暂不分配新连接（见 [`Self::hold_new_connections`]）。
    holding: AtomicBool,
}

impl TunnelPool {
    /// 按配置建好 `[warp] tunnels` 条隧道的位置。隧道本身之后由各自的
    /// supervisor 建起来。
    pub fn new(cfg: &Config) -> Arc<Self> {
        let count = cfg.warp.tunnels.max(1);
        gauge!(M_TUNNELS).set(count as f64);
        Arc::new(Self {
            slots: (0..count)
                .map(|index| TunnelSlot::new(index, count, cfg))
                .collect(),
            select: cfg.warp.tunnel_select,
            reject_when: cfg.health.reject_when,
            cursor: AtomicUsize::new(0),
            holding: AtomicBool::new(false),
        })
    }

    /// 启动时用：先不分配新连接，等 [`Self::accept_new_connections`]。
    ///
    /// 重启之后客户端会一起重连。几条隧道不是同时就绪的，不等的话这一波重连
    /// 会全部落在最先就绪的那一条上——正是多条隧道要避免的「一条隧道上每秒
    /// 新建太多」。等待期间新连接和隧道还没通过第一次探测时一样，被快速拒绝。
    pub fn hold_new_connections(&self) {
        self.holding.store(true, Ordering::Release);
    }

    pub fn accept_new_connections(&self) {
        self.holding.store(false, Ordering::Release);
    }

    pub fn slots(&self) -> &[Arc<TunnelSlot>] {
        &self.slots
    }

    pub fn len(&self) -> usize {
        self.slots.len()
    }

    /// 是否有隧道能接新连接。`/healthz` 用它。
    pub fn any_healthy(&self) -> bool {
        !self.holding.load(Ordering::Acquire) && self.slots.iter().any(|slot| slot.is_healthy())
    }

    /// 给一个新请求挑一条隧道。`None` = 现在不该接（全部不健康，或者一条都
    /// 没建起来）。
    pub fn pick(&self) -> Option<PendingDial> {
        self.choose().map(TunnelSlot::begin)
    }

    /// 给一个 UDP ASSOCIATE 挑一条隧道。挑法和 [`Self::pick`] 一样，但 UDP 在
    /// 隧道里不建连接，不计入那条隧道的「最近新建」。
    pub fn pick_for_udp(&self) -> Option<Arc<TunnelSlot>> {
        self.choose().cloned()
    }

    fn choose(&self) -> Option<&Arc<TunnelSlot>> {
        if self.holding.load(Ordering::Acquire) {
            return None;
        }
        let start = self.cursor.fetch_add(1, Ordering::Relaxed);
        let healthy = self.choose_among(start, Instant::now(), |slot| {
            slot.is_healthy() && slot.tunnel.is_ready()
        });
        match (healthy, self.reject_when) {
            (Some(slot), _) => Some(slot),
            (None, RejectWhen::AllUnhealthy) => None,
            // 不因为健康状态拒绝：退而求其次，挑一条至少建起来了的。
            (None, RejectWhen::Never) => self.least_loaded(start, |slot| slot.tunnel.is_ready()),
        }
    }

    /// 在 `eligible` 的隧道里挑一条：最近的请求连续拨不通的先靠后（见模块
    /// 文档「一条隧道出问题时」）。
    fn choose_among(
        &self,
        start: usize,
        now: Instant,
        eligible: impl Fn(&TunnelSlot) -> bool,
    ) -> Option<&Arc<TunnelSlot>> {
        let Some(trusted) = self.least_loaded(start, |slot| eligible(slot) && !slot.is_suspect())
        else {
            // 没有一条是拨得通的：不区别对待。
            return self.least_loaded(start, eligible);
        };
        // 靠后的隧道隔一阵分到一个请求，用来发现它恢复了。
        let trial = self
            .slots
            .iter()
            .find(|slot| eligible(slot) && slot.is_suspect() && slot.claim_trial(now));
        Some(trial.unwrap_or(trusted))
    }

    fn least_loaded(
        &self,
        start: usize,
        eligible: impl Fn(&TunnelSlot) -> bool,
    ) -> Option<&Arc<TunnelSlot>> {
        let count = self.slots.len();
        let mut best: Option<(&Arc<TunnelSlot>, u64)> = None;
        for offset in 0..count {
            let slot = &self.slots[(start + offset) % count];
            if !eligible(slot) {
                continue;
            }
            let load = match self.select {
                TunnelSelect::LeastNewConns => slot.load(),
                // 分数都一样：轮转的起点决定选谁。
                TunnelSelect::RoundRobin => 0,
            };
            if best.is_none_or(|(_, least)| load < least) {
                best = Some((slot, load));
            }
        }
        best.map(|(slot, _)| slot)
    }

    /// 隧道内 DNS 用哪一条：健康的几条轮着用，没有健康的就用建起来了的，都
    /// 没有就第 0 条（它会如实报「隧道未就绪」）。
    pub fn dns_tunnel(&self) -> Arc<Tunnel> {
        let start = self.cursor.fetch_add(1, Ordering::Relaxed);
        let count = self.slots.len();
        let rotated = || (0..count).map(|offset| &self.slots[(start + offset) % count]);
        rotated()
            .find(|slot| slot.is_healthy() && slot.tunnel.is_ready())
            .or_else(|| rotated().find(|slot| slot.tunnel.is_ready()))
            .unwrap_or(&self.slots[0])
            .tunnel
            .clone()
    }

    /// 停机时释放全部隧道。
    pub fn clear(&self) {
        for slot in &self.slots {
            slot.tunnel.clear();
        }
    }

    /// 等 `indices` 这几条隧道都通过健康探针，最多等 `limit`。返回是否等齐了。
    pub async fn wait_healthy(&self, indices: &[usize], limit: Duration) -> bool {
        let all_healthy = || {
            indices
                .iter()
                .all(|index| self.slots.get(*index).is_none_or(|slot| slot.is_healthy()))
        };
        let deadline = tokio::time::Instant::now() + limit;
        while !all_healthy() {
            if tokio::time::Instant::now() >= deadline {
                return false;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        true
    }
}

#[cfg(test)]
impl TunnelPool {
    /// 仅供测试：`count` 条隧道的位置，隧道本身是空的（都还没有通过探测）。
    pub(crate) fn for_tests(count: usize, cfg: &Config) -> Arc<Self> {
        let mut cfg = cfg.clone();
        cfg.warp.tunnels = count;
        Self::new(&cfg)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn meter_counts_the_last_second_only() {
        let mut window = MeterWindow::default();
        for tick in 0..10 {
            window.add(tick);
        }
        assert_eq!(window.sum(9), 10);
        // 每过 100ms 滑出一格。
        assert_eq!(window.sum(10), 9);
        assert_eq!(window.sum(14), 5);
        window.add(14);
        window.add(14);
        assert_eq!(window.sum(14), 7);
        // 隔了很久：整个窗口清空，不会把旧数当成新数。
        assert_eq!(window.sum(1_000), 0);
        window.add(1_000);
        assert_eq!(window.sum(1_009), 1);
        assert_eq!(window.sum(1_010), 0);
    }

    /// 让挑选逻辑把 `slot` 当成可用：健康，并且隧道「已建好」。测试里没有真
    /// 隧道，所以直接比较负载，不经过 `pick`。
    fn loads(pool: &TunnelPool) -> Vec<u64> {
        pool.slots().iter().map(|slot| slot.load()).collect()
    }

    fn pool(count: usize, select: TunnelSelect) -> Arc<TunnelPool> {
        let mut cfg = Config::default();
        cfg.warp.tunnel_select = select;
        let pool = TunnelPool::for_tests(count, &cfg);
        for slot in pool.slots() {
            slot.set_healthy(true);
        }
        pool
    }

    /// 挑一条健康的隧道（忽略隧道是否真的建好）。
    fn pick(pool: &TunnelPool) -> Option<PendingDial> {
        pick_at(pool, Instant::now())
    }

    fn pick_at(pool: &TunnelPool, now: Instant) -> Option<PendingDial> {
        let start = pool.cursor.fetch_add(1, Ordering::Relaxed);
        pool.choose_among(start, now, |slot| slot.is_healthy())
            .map(TunnelSlot::begin)
    }

    /// 新连接在几条隧道之间摊平：连着来 300 个请求（都很快连上），每条 100 个。
    #[test]
    fn new_connections_are_spread_evenly() {
        let pool = pool(3, TunnelSelect::LeastNewConns);
        let mut assigned = [0usize; 3];
        for _ in 0..300 {
            let dial = pick(&pool).expect("three healthy tunnels");
            assigned[dial.slot().index()] += 1;
        }
        assert_eq!(assigned, [100, 100, 100]);
    }

    /// 一条隧道上的请求迟迟连不上（它在丢握手包）：新连接自动流向别的隧道，
    /// 不必等健康探针下结论。
    #[test]
    fn a_tunnel_with_stuck_dials_gets_fewer_new_connections() {
        let pool = pool(3, TunnelSelect::LeastNewConns);
        // 第 1 条上有 50 个请求卡着没连上。
        let stuck: Vec<PendingDial> = (0..50).map(|_| pool.slots()[1].begin()).collect();
        let mut assigned = [0usize; 3];
        for _ in 0..60 {
            let dial = pick(&pool).expect("healthy tunnels");
            assigned[dial.slot().index()] += 1;
        }
        assert_eq!(assigned[1], 0, "卡住的那一条不该再接：{assigned:?}");
        assert_eq!(assigned[0] + assigned[2], 60);
        assert!(assigned[0].abs_diff(assigned[2]) <= 1, "{assigned:?}");
        // 卡住的请求结束（超时）之后不再计入。
        drop(stuck);
        assert_eq!(pool.slots()[1].pending.load(Ordering::Relaxed), 0);
    }

    /// 同一个请求多拨的地址也算在那条隧道的「最近新建」里。
    #[test]
    fn extra_dial_attempts_count_as_new_connections() {
        let pool = pool(2, TunnelSelect::LeastNewConns);
        let slot = &pool.slots()[0];
        let dial = slot.begin();
        slot.note_dial_attempt(false);
        assert_eq!(loads(&pool), vec![2, 0], "1 次拨号 + 1 个还没连上的请求");
        slot.note_dial_attempt(true);
        assert_eq!(loads(&pool), vec![3, 0]);
        drop(dial);
        assert_eq!(loads(&pool), vec![2, 0], "连上之后只剩最近 1 秒的拨号数");
    }

    /// 不健康的隧道不接新连接；全部不健康时一条都不给。
    #[test]
    fn unhealthy_tunnels_are_skipped() {
        let pool = pool(3, TunnelSelect::LeastNewConns);
        pool.slots()[0].set_healthy(false);
        let mut assigned = [0usize; 3];
        for _ in 0..40 {
            assigned[pick(&pool).unwrap().slot().index()] += 1;
        }
        assert_eq!(assigned, [0, 20, 20]);
        assert!(pool.any_healthy());

        pool.slots()[1].set_healthy(false);
        pool.slots()[2].set_healthy(false);
        assert!(pick(&pool).is_none());
        assert!(!pool.any_healthy());

        // 恢复一条就够了。
        pool.slots()[2].set_healthy(true);
        assert_eq!(pick(&pool).unwrap().slot().index(), 2);
    }

    /// 一条隧道不通了、健康探针还没下结论：连续 3 个请求拨不通之后它就靠后，
    /// 每秒只分到一个请求；有一个连上就恢复。
    #[test]
    fn a_tunnel_that_keeps_failing_dials_is_set_aside() {
        let pool = pool(3, TunnelSelect::LeastNewConns);
        let broken = &pool.slots()[1];
        let t0 = Instant::now();
        let mut assigned = [0usize; 3];
        // 每个请求立刻有结果：第 1 条上的全部失败，其余成功。
        let request = |now: Instant, assigned: &mut [usize; 3]| {
            let dial = pick_at(&pool, now).expect("healthy tunnels");
            let index = dial.slot().index();
            assigned[index] += 1;
            dial.slot().note_dial_result_at(index != 1, now);
        };
        for _ in 0..9 {
            request(t0, &mut assigned);
        }
        assert_eq!(assigned, [3, 3, 3], "头 3 个失败之前照常分");
        assert!(broken.is_suspect());

        // 之后的 1 秒里：靠后的那一条一个都不分，其余平分。
        assigned = [0; 3];
        for _ in 0..300 {
            request(t0 + Duration::from_millis(100), &mut assigned);
        }
        assert_eq!(assigned, [150, 0, 150]);
        // 每过 1 秒给它一个请求试探。
        assigned = [0; 3];
        for second in 1..=5 {
            for _ in 0..100 {
                request(
                    t0 + Duration::from_millis(100) + Duration::from_secs(second),
                    &mut assigned,
                );
            }
        }
        assert_eq!(assigned[1], 5, "{assigned:?}");

        // 试探的请求连上了：恢复正常分配。
        broken.note_dial_result(true);
        assert!(!broken.is_suspect());
        assigned = [0; 3];
        for _ in 0..300 {
            let dial = pick_at(&pool, t0 + Duration::from_secs(60)).unwrap();
            assigned[dial.slot().index()] += 1;
        }
        assert!(assigned[1] >= 99, "{assigned:?}");
    }

    /// 几条隧道上的请求都在失败（客户端在拨不通的目标）：不区别对待，照常平分。
    #[test]
    fn failing_dials_everywhere_change_nothing() {
        let pool = pool(3, TunnelSelect::LeastNewConns);
        for slot in pool.slots() {
            for _ in 0..10 {
                slot.note_dial_result(false);
            }
        }
        let mut assigned = [0usize; 3];
        for _ in 0..300 {
            assigned[pick(&pool).unwrap().slot().index()] += 1;
        }
        assert_eq!(assigned, [100, 100, 100]);
    }

    /// 通过健康探针（恢复）之后，之前记的连续失败不再算数。
    #[test]
    fn passing_the_health_probe_clears_the_failure_streak() {
        let pool = pool(2, TunnelSelect::LeastNewConns);
        let slot = &pool.slots()[0];
        for _ in 0..5 {
            slot.note_dial_result(false);
        }
        assert!(slot.is_suspect());
        slot.set_healthy(false);
        slot.set_healthy(true);
        assert!(!slot.is_suspect());
    }

    #[test]
    fn round_robin_ignores_load() {
        let pool = pool(3, TunnelSelect::RoundRobin);
        let _stuck: Vec<PendingDial> = (0..50).map(|_| pool.slots()[1].begin()).collect();
        let mut assigned = [0usize; 3];
        for _ in 0..30 {
            assigned[pick(&pool).unwrap().slot().index()] += 1;
        }
        assert_eq!(assigned, [10, 10, 10]);
    }

    /// 真正的 `pick`：隧道一条都没建起来时，不管健康标志和 `reject_when`
    /// 怎么设，都没有可用的隧道。
    #[test]
    fn nothing_is_picked_before_any_tunnel_is_connected() {
        for reject_when in [RejectWhen::AllUnhealthy, RejectWhen::Never] {
            let mut cfg = Config::default();
            cfg.health.reject_when = reject_when;
            let pool = TunnelPool::for_tests(2, &cfg);
            for slot in pool.slots() {
                slot.set_healthy(true);
            }
            assert!(pool.pick().is_none(), "{reject_when:?}");
        }
    }

    /// 启动时等其余隧道就绪的这段时间里不分配新连接，`/healthz` 也不报就绪。
    #[test]
    fn nothing_is_picked_while_holding() {
        let pool = pool(2, TunnelSelect::LeastNewConns);
        assert!(pool.any_healthy());
        pool.hold_new_connections();
        assert!(!pool.any_healthy());
        assert!(pool.pick().is_none());
        assert!(pool.pick_for_udp().is_none());
        pool.accept_new_connections();
        assert!(pool.any_healthy());
    }

    /// 每条隧道按 `family_per_tunnel` 各有各的地址族设置。
    #[test]
    fn each_tunnel_gets_its_own_family_setting() {
        use crate::config::FamilyMode;
        use crate::family::{Family, FamilyPolicy};

        let mut cfg = Config::default();
        cfg.egress.family = FamilyMode::Dual;
        cfg.egress.family_per_tunnel = vec![FamilyMode::Auto, FamilyMode::Auto, FamilyMode::Ipv4];
        let pool = TunnelPool::for_tests(4, &cfg);
        let modes: Vec<FamilyMode> = pool
            .slots()
            .iter()
            .map(|slot| slot.families.mode())
            .collect();
        assert_eq!(
            modes,
            vec![
                FamilyMode::Auto,
                FamilyMode::Auto,
                FamilyMode::Ipv4,
                FamilyMode::Dual
            ]
        );
        assert_eq!(
            pool.slots()[2].families.policy(),
            FamilyPolicy::Only(Family::V4)
        );
    }

    #[tokio::test(start_paused = true)]
    async fn waiting_for_tunnels_is_bounded() {
        let pool = TunnelPool::for_tests(3, &Config::default());
        pool.slots()[0].set_healthy(true);
        assert!(pool.wait_healthy(&[0], Duration::from_secs(15)).await);

        let started = tokio::time::Instant::now();
        assert!(!pool.wait_healthy(&[0, 1], Duration::from_secs(15)).await);
        assert_eq!(started.elapsed(), Duration::from_secs(15));

        let waiter = tokio::spawn({
            let pool = pool.clone();
            async move { pool.wait_healthy(&[0, 1], Duration::from_secs(15)).await }
        });
        tokio::time::sleep(Duration::from_secs(2)).await;
        pool.slots()[1].set_healthy(true);
        assert!(waiter.await.unwrap());
    }
}

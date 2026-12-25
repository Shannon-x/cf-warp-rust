//! 出口地址族的选择：新连接走 IPv4 出口还是 IPv6 出口。
//!
//! WARP 给每个账户一个 IPv4 出口和一个 IPv6 出口。这是两个不同的 IP，Google 对
//! 它们的判断经常不一样：现场有 IPv4 出口被当成中国大陆 IP、同一个账户的 IPv6
//! 出口却完全正常的机器。v0.5.2 及之前在这种机器上有两个问题：
//!
//! - 拨号是 Happy Eyeballs：IPv6 先发，稍慢一点 IPv4 就并行发出、谁先连上用谁，
//!   于是总有一部分连接落到有问题的 IPv4 出口上；
//! - 信誉检测把两族的结果合成一个结论：IPv4 有问题就要换 IP，而地区问题换不掉，
//!   最后进入长时间的暂停——其实 IPv6 一直能用。
//!
//! 这里把「用哪一族」变成一个明确的决定（[`FamilyPolicy`]），拨号和信誉检测都
//! 按它来：
//!
//! - 拨号：选定某一族后，有这一族地址的目标**只**走这一族，不再和另一族竞速，
//!   也不会因为慢而退回另一族；
//! - 检测：只看实际在用的那一族，另一族再糟也不触发换 IP。
//!
//! 决定从哪里来由 `[egress] family` 指定：`ipv6` / `ipv4` 是固定的，`dual` 是
//! 老行为，`auto`（默认）按每一轮信誉检测的结果自动选。
//!
//! # `auto` 怎么选
//!
//! 每一族的状态按好坏排序：正常 < 被拦截（要求人机验证）< 被当成中国大陆 IP。
//! 两族的状态都已知而且不一样时，只用较好的那一族；一样，或者有一族还不知道
//! 时，两族都用。
//!
//! 「被当成中国大陆 IP」排在「被拦截」后面：前者用户自己没有任何办法（Gemini
//! 这类按地区开放的服务直接不可用），换 IP 多半也换不掉；后者往往只影响部分
//! 页面，换一个 IP 就好。
//!
//! 对每一族的印象只在探测有结论时更新。某一轮探不出结论（超时之类）不会让已经
//! 选好的那一族立刻作废，但连续 [`FORGET_AFTER_MISSES`] 轮都没有结论就不再相信
//! 之前的印象——否则选中的那一族真的不通了，连接也不会回到另一族上。
//!
//! # 只有一族地址的目标
//!
//! 选定 IPv6 之后，只有 IPv4 地址的网站（这样的网站很多）默认仍然走 IPv4，
//! 否则它们会全部打不开。`[egress] strict_family = true` 时改为直接拒绝。
//!
//! # 两族都用时先拨哪一族（v0.7.0）
//!
//! 两族都用（`dual`，或者 `auto` 认为两族一样好）时，此前每个请求都是 Happy
//! Eyeballs：IPv6 先发，200ms 没连上就并行发 IPv4。握手稍慢一点，一个请求就在
//! 隧道里开出两条新连接——而隧道丢握手包的时候所有握手都慢，新建连接的数量
//! 正好在最不该多的时候翻倍。
//!
//! 现在每条隧道记住最近哪一族拨得通（[`DialMemory`]）：先只拨那一族，它明确
//! 失败了、或者过了 `[limits] family_fallback_delay`（默认 2 秒）还没连上，才拨
//! 另一族。一开始先拨 IPv6，和原来的优先顺序一样；先拨的那一族最近的成功率
//! 明显低于另一族（或者自己已经不到一半、而另一族还没有数据）时换过来，换了
//! 之后至少保持一分钟。只统计两族地址都有的目标，两族面对的是同一批目标，
//! 成功率才有可比性。
//!
//! # 多条隧道（v0.7.0）
//!
//! 每条隧道是不同的账号、不同的出口 IP，所以每条隧道有自己的一个
//! [`FamilySelector`]：各自按自己的检测结果选地址族，各自记自己的拨号成功率。

use crate::config::FamilyMode;
use crate::error::{Error, Result};
use crate::reputation::{ExitCheck, Verdict};
use metrics::gauge;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};
use tokio::sync::watch;
use tracing::info;

/// 某一族当前是否用来承载「两族地址都有」的目标，带 `tunnel` 和 `family` 标签
/// （`ipv4` / `ipv6`）：1 = 在用，0 = 不用。
pub const M_EGRESS_FAMILY_ACTIVE: &str = "warp_rust_egress_family_active";
/// 最近一次探测对每一族出口的判定，带 `tunnel` 和 `family` 标签：0 = 正常，
/// 1 = 被拦截，2 = 被当成中国大陆 IP，-1 = 不知道。
pub const M_REPUTATION_FAMILY_STATUS: &str = "warp_rust_reputation_family_status";

/// 两族都用时先拨哪一族，带 `tunnel` 和 `family` 标签：1 = 先拨这一族。
pub const M_EGRESS_FAMILY_FIRST: &str = "warp_rust_egress_family_first";

/// 某一族连续这么多轮探不出结论，就不再相信之前对它的印象。
pub const FORGET_AFTER_MISSES: u32 = 3;

/// 每一族记最近这么多次拨号的结果。
const MEMORY_WINDOW: u8 = 32;
/// 一族至少有这么多次结果，才拿它的成功率做判断。
const MEMORY_MIN_SAMPLES: u8 = 8;
/// 一族这么久没有新的结果，之前记的就作废。
const MEMORY_STALE_AFTER: Duration = Duration::from_secs(10 * 60);
/// 另一族的成功率比先拨的那一族高出这么多才换。
const MEMORY_SWITCH_MARGIN: f64 = 0.25;
/// 另一族还没有数据时，先拨的那一族成功率低到这个数就换过去试试。
const MEMORY_BAD_RATE: f64 = 0.5;
/// 换了之后至少保持这么久，不来回摆。
const MEMORY_HOLD: Duration = Duration::from_secs(60);

/// `auto` 模式下，启动后第一次检测出结果之前，新连接最多等这么久。
///
/// 不等的话，启动后头几秒的连接只能两族都用，其中的长连接会一直留在有问题的
/// 那一族上；「重启后马上测」也正好落在这个窗口里。
///
/// 这个上限从第一条连接开始等的那一刻算起，所有连接共用：检测迟迟没有结果
/// （Google 连不上时每个探测请求都要等到超时）也只耽误这几秒，之后的连接不再等。
pub const FIRST_DECISION_WAIT: Duration = Duration::from_secs(5);

/// 统计「客户端直接给 IPv4 地址」的占比时，一格的长度；看的是当前格加上一格。
const LITERAL_BUCKET: Duration = Duration::from_secs(10 * 60);
/// 至少有这么多个请求才拿占比下结论。
const LITERAL_MIN_SAMPLES: u32 = 20;
/// 占比达到这个数，才算「IPv4 出口虽然没被选中，但确实在承载流量」。
const LITERAL_IN_USE_SHARE: f64 = 0.10;

/// 最近的请求里，有多少是客户端直接给了 IPv4 地址的，带 `tunnel` 标签（0 到 1；
/// -1 = 请求太少，不知道）。
pub const M_IPV4_LITERAL_SHARE: &str = "warp_rust_ipv4_literal_share";

/// 地址族。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Family {
    V4,
    V6,
}

impl Family {
    pub fn of(addr: &SocketAddr) -> Self {
        if addr.is_ipv4() {
            Self::V4
        } else {
            Self::V6
        }
    }

    /// 写进日志和错误信息的名字。
    pub fn name(self) -> &'static str {
        match self {
            Self::V4 => "IPv4",
            Self::V6 => "IPv6",
        }
    }

    /// 指标标签。
    fn label(self) -> &'static str {
        match self {
            Self::V4 => "ipv4",
            Self::V6 => "ipv6",
        }
    }

    /// 另一族。
    pub fn other(self) -> Self {
        match self {
            Self::V4 => Self::V6,
            Self::V6 => Self::V4,
        }
    }

    fn encode(self) -> u8 {
        match self {
            Self::V4 => 4,
            Self::V6 => 6,
        }
    }

    fn decode(raw: u8) -> Self {
        match raw {
            4 => Self::V4,
            _ => Self::V6,
        }
    }
}

/// 一次拨号要试的地址，分成先后两组。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DialPlan {
    /// 先拨的地址。
    pub first: Vec<SocketAddr>,
    /// 另一族的地址：先拨的那一族明确失败、或者迟迟连不上之后才拨。只有两族
    /// 都用、而且目标两族的地址都有时才非空。
    pub fallback: Vec<SocketAddr>,
}

impl DialPlan {
    /// 只有一组、没有后备的计划。
    pub fn single(first: Vec<SocketAddr>) -> Self {
        Self {
            first,
            fallback: Vec::new(),
        }
    }

    /// 这一次拨号是否在两族之间做了取舍；是的话，先拨的是哪一族。
    pub fn choice(&self) -> Option<Family> {
        if self.fallback.is_empty() {
            None
        } else {
            self.first.first().map(Family::of)
        }
    }

    /// 去掉重复的地址，再把总数截到 `max`。有后备组时至少给它留一个名额。
    pub fn dedup_and_truncate(&mut self, max: usize) {
        let mut seen = std::collections::HashSet::new();
        self.first.retain(|addr| seen.insert(*addr));
        self.fallback.retain(|addr| seen.insert(*addr));
        let max = max.max(1);
        let reserved = usize::from(!self.fallback.is_empty() && max > 1);
        self.first.truncate(max - reserved);
        self.fallback.truncate(max - self.first.len());
    }

    /// 全部地址，先拨的在前。
    #[cfg(test)]
    pub fn into_ordered(self) -> Vec<SocketAddr> {
        let mut all = self.first;
        all.extend(self.fallback);
        all
    }
}

/// 一次「两族之间做了取舍」的拨号的结果，用来更新 [`DialMemory`]。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DialOutcome {
    /// 先拨的是哪一族。
    pub first: Family,
    /// 最后连上的是哪一族；整个请求失败时为 `None`。
    pub winner: Option<Family>,
    /// 另一族有没有被拨过。
    pub fallback_tried: bool,
    /// 另一族有没有拨号明确失败（出错，而不是因为别人先连上而被取消）。
    pub fallback_failed: bool,
}

/// 一族最近若干次拨号的成败。
#[derive(Debug, Default, Clone, Copy)]
struct Tally {
    /// 最近的结果，最低位是最新一次，1 = 连上了。
    bits: u32,
    /// `bits` 里有多少位有效。
    len: u8,
    last: Option<Instant>,
}

impl Tally {
    fn is_stale(&self, now: Instant) -> bool {
        self.last
            .is_some_and(|last| now.saturating_duration_since(last) > MEMORY_STALE_AFTER)
    }

    fn push(&mut self, ok: bool, now: Instant) {
        if self.is_stale(now) {
            *self = Self::default();
        }
        self.bits = (self.bits << 1) | u32::from(ok);
        self.len = (self.len + 1).min(MEMORY_WINDOW);
        self.last = Some(now);
    }

    /// 成功率；结果太少或者太旧时为 `None`。
    fn success_rate(&self, now: Instant) -> Option<f64> {
        if self.len < MEMORY_MIN_SAMPLES || self.is_stale(now) {
            return None;
        }
        let mask = u32::MAX >> (u32::from(MEMORY_WINDOW) - u32::from(self.len));
        Some(f64::from((self.bits & mask).count_ones()) / f64::from(self.len))
    }
}

/// 一条隧道上两族各自最近的拨号成败。
#[derive(Debug, Default)]
struct DialMemory {
    v4: Tally,
    v6: Tally,
    /// 上一次换过先拨的那一族之后，在这个时刻之前不再换。
    hold_until: Option<Instant>,
}

impl DialMemory {
    fn tally(&mut self, family: Family) -> &mut Tally {
        match family {
            Family::V4 => &mut self.v4,
            Family::V6 => &mut self.v6,
        }
    }

    fn record(&mut self, outcome: DialOutcome, now: Instant) {
        let other = outcome.first.other();
        match outcome.winner {
            Some(winner) if winner == outcome.first => {
                self.tally(outcome.first).push(true, now);
                if outcome.fallback_failed {
                    self.tally(other).push(false, now);
                }
            }
            Some(_) => {
                // 另一族连上了：先拨的那一族要么失败了，要么迟迟没连上。
                self.tally(other).push(true, now);
                self.tally(outcome.first).push(false, now);
            }
            None => {
                self.tally(outcome.first).push(false, now);
                if outcome.fallback_tried {
                    self.tally(other).push(false, now);
                }
            }
        }
    }

    /// 现在先拨 `first`；该不该换成另一族。
    fn should_switch(&self, first: Family, now: Instant) -> bool {
        if self.hold_until.is_some_and(|until| now < until) {
            return false;
        }
        let (current, other) = match first {
            Family::V4 => (&self.v4, &self.v6),
            Family::V6 => (&self.v6, &self.v4),
        };
        match (current.success_rate(now), other.success_rate(now)) {
            (Some(current), Some(other)) => other - current >= MEMORY_SWITCH_MARGIN,
            (Some(current), None) => current <= MEMORY_BAD_RATE,
            _ => false,
        }
    }
}

/// 最近的请求里有多少是客户端直接给了 IPv4 地址的。
///
/// 选定只用 IPv6 之后，域名目标全部走 IPv6；还会从 IPv4 出口出去的 Google 流量
/// 只剩「上游先把域名解析成 IPv4 再交过来」的那些。IPv4 出口被标记时要不要为它
/// 换 IP，就看这部分到底有多少。
#[derive(Debug, Default)]
struct LiteralUse {
    bucket_started: Option<Instant>,
    /// （总数，其中直接给 IPv4 地址的）：当前这一格和上一格。
    current: (u32, u32),
    previous: (u32, u32),
}

impl LiteralUse {
    fn roll(&mut self, now: Instant) {
        let Some(started) = self.bucket_started else {
            self.bucket_started = Some(now);
            return;
        };
        let age = now.saturating_duration_since(started);
        if age < LITERAL_BUCKET {
            return;
        }
        self.previous = if age < LITERAL_BUCKET * 2 {
            self.current
        } else {
            (0, 0)
        };
        self.current = (0, 0);
        self.bucket_started = Some(now);
    }

    fn note(&mut self, ipv4_literal: bool, now: Instant) {
        self.roll(now);
        self.current.0 = self.current.0.saturating_add(1);
        self.current.1 = self.current.1.saturating_add(u32::from(ipv4_literal));
    }

    /// 占比；请求太少时为 `None`。
    fn share(&mut self, now: Instant) -> Option<f64> {
        self.roll(now);
        let total = self.current.0.saturating_add(self.previous.0);
        let literal = self.current.1.saturating_add(self.previous.1);
        (total >= LITERAL_MIN_SAMPLES).then(|| f64::from(literal) / f64::from(total))
    }
}

/// 当前生效的选择。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FamilyPolicy {
    /// 两族都用：IPv6 优先，Happy Eyeballs 竞速。
    Dual,
    /// 有这一族地址的目标只走这一族。
    Only(Family),
}

impl FamilyPolicy {
    /// 选定的那一族；两族都用时为 `None`。
    pub fn family(self) -> Option<Family> {
        match self {
            Self::Dual => None,
            Self::Only(family) => Some(family),
        }
    }

    fn encode(self) -> u8 {
        match self {
            Self::Dual => 0,
            Self::Only(Family::V4) => 1,
            Self::Only(Family::V6) => 2,
        }
    }

    fn decode(raw: u8) -> Self {
        match raw {
            1 => Self::Only(Family::V4),
            2 => Self::Only(Family::V6),
            _ => Self::Dual,
        }
    }

    fn describe(self) -> &'static str {
        match self {
            Self::Dual => "IPv4 和 IPv6 出口都用（IPv6 优先）",
            Self::Only(Family::V4) => "有 IPv4 地址的目标只走 IPv4 出口",
            Self::Only(Family::V6) => "有 IPv6 地址的目标只走 IPv6 出口",
        }
    }
}

/// 一族出口的状态，按好坏排序（越靠后越糟）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Standing {
    Clean,
    Flagged,
    ChinaRegion,
}

impl Standing {
    /// 探测没有结论时为 `None`。
    fn of(verdict: &Verdict) -> Option<Self> {
        match verdict {
            Verdict::Clean => Some(Self::Clean),
            Verdict::Flagged(_) => Some(Self::Flagged),
            Verdict::ChinaRegion(_) => Some(Self::ChinaRegion),
            Verdict::Inconclusive(_) => None,
        }
    }

    fn describe(standing: Option<Self>) -> &'static str {
        match standing {
            Some(Self::Clean) => "正常",
            Some(Self::Flagged) => "被 Google 拦截",
            Some(Self::ChinaRegion) => "被 Google 当成中国大陆 IP",
            None => "不知道",
        }
    }

    fn gauge_value(standing: Option<Self>) -> f64 {
        match standing {
            Some(Self::Clean) => 0.0,
            Some(Self::Flagged) => 1.0,
            Some(Self::ChinaRegion) => 2.0,
            None => -1.0,
        }
    }
}

/// 对一族出口的印象。
#[derive(Debug, Clone, Copy, Default)]
struct Impression {
    standing: Option<Standing>,
    /// 连续多少轮没有结论。
    misses: u32,
}

impl Impression {
    /// `verdict` 为 `None` 表示这条隧道根本没有这一族的出口。
    fn update(&mut self, verdict: Option<&Verdict>) {
        let Some(verdict) = verdict else {
            *self = Self::default();
            return;
        };
        match Standing::of(verdict) {
            Some(standing) => {
                self.standing = Some(standing);
                self.misses = 0;
            }
            None => {
                self.misses = self.misses.saturating_add(1);
                if self.misses >= FORGET_AFTER_MISSES {
                    self.standing = None;
                }
            }
        }
    }
}

#[derive(Debug, Default)]
struct Memory {
    v4: Impression,
    v6: Impression,
    /// 是否已经报告过一次选择结果（第一次无论结果如何都写一条日志）。
    announced: bool,
}

/// `auto` 的选择规则：两族状态都已知且不一样时只用较好的那一族。
fn auto_policy(v4: Option<Standing>, v6: Option<Standing>) -> FamilyPolicy {
    match (v4, v6) {
        (Some(v4), Some(v6)) if v4 < v6 => FamilyPolicy::Only(Family::V4),
        (Some(v4), Some(v6)) if v6 < v4 => FamilyPolicy::Only(Family::V6),
        _ => FamilyPolicy::Dual,
    }
}

/// 两族各自的判定按 `order` 给出的先后取第一个出现的状态，依据合并在一起。
/// 两族都没有结论时结果也是没有结论。
fn pick(check: &ExitCheck, order: [Standing; 3]) -> Verdict {
    let verdicts = || std::iter::once(&check.v4).chain(check.v6.as_ref());
    let reasons = |wanted: Option<Standing>| {
        verdicts()
            .filter(|verdict| Standing::of(verdict) == wanted)
            .filter_map(|verdict| match verdict {
                Verdict::Clean => None,
                Verdict::Flagged(reason)
                | Verdict::ChinaRegion(reason)
                | Verdict::Inconclusive(reason) => Some(reason.as_str()),
            })
            .collect::<Vec<_>>()
            .join("; ")
    };
    let found = order
        .into_iter()
        .find(|standing| verdicts().any(|verdict| Standing::of(verdict) == Some(*standing)));
    match found {
        Some(Standing::Clean) => Verdict::Clean,
        Some(Standing::Flagged) => Verdict::Flagged(reasons(found)),
        Some(Standing::ChinaRegion) => Verdict::ChinaRegion(reasons(found)),
        None => Verdict::Inconclusive(reasons(None)),
    }
}

/// 按「实际在用的那一族」给出口下结论。
///
/// `ipv4_literal_share`：最近的请求里客户端直接给 IPv4 地址的占比（见
/// [`LiteralUse`]）；请求太少、说不准时为 `None`。
fn judge(
    mode: FamilyMode,
    strict: bool,
    policy: FamilyPolicy,
    ipv4_literal_share: Option<f64>,
    check: &ExitCheck,
) -> Verdict {
    // IPv4 出口没被选中时，它的问题还要不要管：看有没有流量真的从那里出去。
    let ipv4_matters = match &check.v4 {
        // 说不准时按「有」处理，和以前一样：宁可多换一次，不漏掉被标记的出口。
        Verdict::Flagged(_) => ipv4_literal_share.is_none_or(|share| share >= LITERAL_IN_USE_SHARE),
        // 地区问题换 IP 不一定换得掉，要确实看到流量才换。
        Verdict::ChinaRegion(_) => {
            ipv4_literal_share.is_some_and(|share| share >= LITERAL_IN_USE_SHARE)
        }
        Verdict::Clean | Verdict::Inconclusive(_) => false,
    };
    match policy {
        FamilyPolicy::Only(Family::V4) => check.v4.clone(),
        FamilyPolicy::Only(Family::V6) => match &check.v6 {
            // `auto` 只挑了 IPv6，但目标给的是 IPv4 地址时（上游代理常先把域名解析成
            // IPv4 再交过来）连接照样从 IPv4 出口出去，光看 IPv6 正常就不换 IP 的话，
            // 这部分连接会一直被判错地区，所以 IPv4 出口有问题也要换。
            //
            // 前提是这样的连接真的有。上游按域名交过来时，Google 流量全在 IPv6 上，
            // 为一个没人用的 IPv4 出口换 IP 只会白白打断正常的连接：现场一台机器
            // 4 天半换了 60 次，其中 56 次 IPv6 出口是正常的。
            Some(_) if mode == FamilyMode::Auto && !strict && ipv4_matters => check.v4.clone(),
            Some(verdict) => verdict.clone(),
            None if strict => Verdict::Inconclusive("隧道没有 IPv6 地址".into()),
            // 隧道没有 IPv6 出口时，流量实际走的是 IPv4。
            None => check.v4.clone(),
        },
        // 自己能挑的时候按较好的一族算：只要有一族正常，连接就会被引到那一族上。
        // 都不正常时先报「被拦截」，它换 IP 能解决；地区问题多半换不掉。
        FamilyPolicy::Dual if mode == FamilyMode::Auto => pick(
            check,
            [Standing::Clean, Standing::Flagged, Standing::ChinaRegion],
        ),
        // `dual`：连接落到哪一族由竞速决定，任意一族有问题都算有问题（老行为）。
        FamilyPolicy::Dual => pick(
            check,
            [Standing::Flagged, Standing::ChinaRegion, Standing::Clean],
        ),
    }
}

/// 一轮探测之后的结论。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Observation {
    /// 实际在用的那一族的判定；要不要换 IP 只看它。
    pub verdict: Verdict,
    /// 这一轮之后生效的选择。
    pub policy: FamilyPolicy,
    /// `auto` 选定了某一族，但这一轮对它探不出结论：应当尽快复查，免得它其实
    /// 已经不通了而连接还被留在上面。
    pub recheck_soon: bool,
}

/// 出口地址族的选择器。拨号一侧读（[`FamilySelector::select`]），信誉监测和
/// supervisor 写（[`FamilySelector::observe`] / [`FamilySelector::adopt`]）。
#[derive(Debug)]
pub struct FamilySelector {
    /// 所属隧道的编号，写进指标标签和日志。
    tunnel: String,
    mode: FamilyMode,
    strict: bool,
    policy: AtomicU8,
    memory: Mutex<Memory>,
    /// 两族都用时先拨哪一族（[`Family::encode`]）。
    first_choice: AtomicU8,
    dials: Mutex<DialMemory>,
    literal_use: Mutex<LiteralUse>,
    /// 第一次选择是否已经做出（或者根本不需要等、已经等够了）。
    settled: watch::Sender<bool>,
    /// 第一条连接是什么时候开始等第一次选择的。
    first_wait: OnceLock<tokio::time::Instant>,
}

impl FamilySelector {
    /// 仅供测试：第 0 条隧道的选择器，地址族按 `[egress] family`。
    #[cfg(test)]
    pub fn new(cfg: &crate::config::EgressConfig, detection_enabled: bool) -> Self {
        Self::for_tunnel(0, cfg.family, cfg.strict_family, detection_enabled)
    }

    /// 第 `tunnel` 条隧道的选择器，按 `mode` 选地址族。
    ///
    /// `detection_enabled`：信誉监测是否开启。`auto` 没有检测结果可依，等同于
    /// `dual`，也就不需要让新连接等第一次检测。
    pub fn for_tunnel(
        tunnel: usize,
        mode: FamilyMode,
        strict: bool,
        detection_enabled: bool,
    ) -> Self {
        let policy = match mode {
            FamilyMode::Auto | FamilyMode::Dual => FamilyPolicy::Dual,
            FamilyMode::Ipv4 => FamilyPolicy::Only(Family::V4),
            FamilyMode::Ipv6 => FamilyPolicy::Only(Family::V6),
        };
        let waits_for_detection = mode == FamilyMode::Auto && detection_enabled;
        let selector = Self {
            tunnel: tunnel.to_string(),
            mode,
            strict,
            policy: AtomicU8::new(policy.encode()),
            memory: Mutex::new(Memory::default()),
            // 一开始先拨 IPv6，和 v0.6.0 及之前的优先顺序一样。
            first_choice: AtomicU8::new(Family::V6.encode()),
            dials: Mutex::new(DialMemory::default()),
            literal_use: Mutex::new(LiteralUse::default()),
            settled: watch::Sender::new(!waits_for_detection),
            first_wait: OnceLock::new(),
        };
        selector.publish(policy);
        selector.publish_first_choice(Family::V6);
        selector
    }

    pub fn mode(&self) -> FamilyMode {
        self.mode
    }

    /// 当前生效的选择。
    pub fn policy(&self) -> FamilyPolicy {
        FamilyPolicy::decode(self.policy.load(Ordering::Acquire))
    }

    /// 两族都用时先拨哪一族。
    pub fn first_choice(&self) -> Family {
        Family::decode(self.first_choice.load(Ordering::Acquire))
    }

    /// 按当前选择把拨号候选排成先后两组。
    ///
    /// 选定了某一族时：候选里有这一族的地址就只留这一族，没有后备；一个都没有
    /// 的话，非严格模式原样返回（目标只有另一族的地址），严格模式报
    /// [`Error::FamilyNotAllowed`]。
    ///
    /// 两族都用时：先拨的是这条隧道上最近拨得通的那一族（[`Self::first_choice`]），
    /// 另一族的地址作为后备。目标只有一族的地址时没有取舍可做，也就没有后备。
    pub fn plan(&self, candidates: Vec<SocketAddr>) -> Result<DialPlan> {
        if candidates.is_empty() {
            return Ok(DialPlan::single(candidates));
        }
        match self.policy() {
            FamilyPolicy::Only(family) => {
                let (wanted, other): (Vec<_>, Vec<_>) = candidates
                    .into_iter()
                    .partition(|addr| Family::of(addr) == family);
                if !wanted.is_empty() {
                    Ok(DialPlan::single(wanted))
                } else if self.strict {
                    Err(Error::FamilyNotAllowed(family.name()))
                } else {
                    Ok(DialPlan::single(other))
                }
            }
            FamilyPolicy::Dual => {
                let preferred = self.first_choice();
                let (first, fallback): (Vec<_>, Vec<_>) = candidates
                    .into_iter()
                    .partition(|addr| Family::of(addr) == preferred);
                if first.is_empty() {
                    Ok(DialPlan::single(fallback))
                } else {
                    Ok(DialPlan { first, fallback })
                }
            }
        }
    }

    /// 解析结果够不够做决定。
    ///
    /// 选定了只用某一族、候选里却没有这一族的地址时，要分清两种情况：服务器明确
    /// 回答没有（目标只有另一族的地址，按 [`Self::plan`] 的规则处理），还是这
    /// 一族的查询没有得到回答（超时之类）。后一种不知道目标有没有这一族的地址，
    /// 改走另一族就可能把本该走 IPv6 的连接发到 IPv4 出口上，所以报
    /// [`Error::FamilyLookupFailed`]，让客户端重试。
    ///
    /// `v4_unknown` / `v6_unknown`：这一族的查询是否没有得到回答。
    pub fn require_answer(
        &self,
        candidates: &[SocketAddr],
        v4_unknown: bool,
        v6_unknown: bool,
    ) -> Result<()> {
        let FamilyPolicy::Only(family) = self.policy() else {
            return Ok(());
        };
        let unknown = match family {
            Family::V4 => v4_unknown,
            Family::V6 => v6_unknown,
        };
        if unknown && !candidates.iter().any(|addr| Family::of(addr) == family) {
            return Err(Error::FamilyLookupFailed(family.name()));
        }
        Ok(())
    }

    /// 记下一个客户端请求：`ipv4_literal` = 目标是客户端直接给的 IPv4 地址（而不是
    /// 域名）。这样的目标无论选了哪一族都只能走 IPv4 出口。
    pub fn note_request(&self, ipv4_literal: bool) {
        self.note_request_at(ipv4_literal, Instant::now());
    }

    fn note_request_at(&self, ipv4_literal: bool, now: Instant) {
        self.literal_use
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .note(ipv4_literal, now);
    }

    /// 最近的请求里客户端直接给 IPv4 地址的占比；请求太少时为 `None`。
    fn ipv4_literal_share(&self) -> Option<f64> {
        let share = self
            .literal_use
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .share(Instant::now());
        gauge!(M_IPV4_LITERAL_SHARE, "tunnel" => self.tunnel.clone()).set(share.unwrap_or(-1.0));
        share
    }

    /// 记下一次「两族之间做了取舍」的拨号的结果，必要时换先拨的那一族。
    pub fn learn(&self, outcome: DialOutcome) {
        self.learn_at(outcome, Instant::now());
    }

    fn learn_at(&self, outcome: DialOutcome, now: Instant) {
        let mut dials = self
            .dials
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        dials.record(outcome, now);
        let first = self.first_choice();
        if !dials.should_switch(first, now) {
            return;
        }
        let next = first.other();
        let rate = |tally: &Tally| {
            tally.success_rate(now).map_or_else(
                || "没有数据".to_owned(),
                |rate| format!("{:.0}%", rate * 100.0),
            )
        };
        let (v4, v6) = (rate(&dials.v4), rate(&dials.v6));
        dials.hold_until = Some(now + MEMORY_HOLD);
        self.first_choice.store(next.encode(), Ordering::Release);
        drop(dials);
        info!(
            tunnel = %self.tunnel,
            ipv4_success = %v4,
            ipv6_success = %v6,
            "两族都用时改为先拨 {}：它最近的拨号成功率更高",
            next.name()
        );
        self.publish_first_choice(next);
    }

    /// 换了出口（新账号）：之前记的拨号成败说的是旧出口，从头记。
    fn forget_dials(&self) {
        *self
            .dials
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = DialMemory::default();
        self.first_choice
            .store(Family::V6.encode(), Ordering::Release);
        self.publish_first_choice(Family::V6);
    }

    fn publish_first_choice(&self, first: Family) {
        for family in [Family::V4, Family::V6] {
            gauge!(
                M_EGRESS_FAMILY_FIRST,
                "tunnel" => self.tunnel.clone(),
                "family" => family.label()
            )
            .set(if family == first { 1.0 } else { 0.0 });
        }
    }

    /// 第一次选择做出之前稍等一下；选择做出之后、或者等够了
    /// [`FIRST_DECISION_WAIT`] 之后，立即返回。
    pub async fn wait_until_settled(&self) {
        if self.is_settled() {
            return;
        }
        let deadline =
            *self.first_wait.get_or_init(tokio::time::Instant::now) + FIRST_DECISION_WAIT;
        let mut settled = self.settled.subscribe();
        let waited = tokio::time::timeout_at(deadline, settled.wait_for(|done| *done)).await;
        if waited.is_err() {
            // 等到上限还没有结果：之后的连接都不再等。
            self.settle();
        }
    }

    fn is_settled(&self) -> bool {
        *self.settled.borrow()
    }

    fn settle(&self) {
        self.settled.send_replace(true);
    }

    /// 记下对**当前出口**的一轮探测，更新选择，返回实际在用那一族的判定。
    pub fn observe(&self, check: &ExitCheck) -> Observation {
        let policy = self.remember(check, false);
        let verdict = judge(
            self.mode,
            self.strict,
            policy,
            self.ipv4_literal_share(),
            check,
        );
        let recheck_soon = self.mode == FamilyMode::Auto
            && policy != FamilyPolicy::Dual
            && matches!(verdict, Verdict::Inconclusive(_));
        Observation {
            verdict,
            policy,
            recheck_soon,
        }
    }

    /// 已经切换到一个新出口：丢掉对旧出口的印象，按新出口的探测结果重新选。
    pub fn adopt(&self, check: &ExitCheck) {
        self.forget_dials();
        self.remember(check, true);
    }

    /// 评估一个**候选出口**：假如切过去，会用哪一族、那一族的判定是什么。
    /// 不改变当前的选择。
    pub fn assess(&self, check: &ExitCheck) -> Observation {
        let policy = match self.mode {
            FamilyMode::Auto => auto_policy(
                Standing::of(&check.v4),
                check.v6.as_ref().and_then(Standing::of),
            ),
            _ => self.policy(),
        };
        Observation {
            verdict: judge(
                self.mode,
                self.strict,
                policy,
                self.ipv4_literal_share(),
                check,
            ),
            policy,
            recheck_soon: false,
        }
    }

    fn remember(&self, check: &ExitCheck, fresh: bool) -> FamilyPolicy {
        let mut memory = self
            .memory
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if fresh {
            memory.v4 = Impression::default();
            memory.v6 = Impression::default();
        }
        memory.v4.update(Some(&check.v4));
        memory.v6.update(check.v6.as_ref());
        let (v4, v6) = (memory.v4.standing, memory.v6.standing);
        for (family, standing) in [(Family::V4, v4), (Family::V6, v6)] {
            gauge!(
                M_REPUTATION_FAMILY_STATUS,
                "tunnel" => self.tunnel.clone(),
                "family" => family.label()
            )
            .set(Standing::gauge_value(standing));
        }

        let policy = match self.mode {
            FamilyMode::Auto => auto_policy(v4, v6),
            _ => self.policy(),
        };
        let previous = FamilyPolicy::decode(self.policy.swap(policy.encode(), Ordering::AcqRel));
        let first = !std::mem::replace(&mut memory.announced, true);
        drop(memory);

        if self.mode == FamilyMode::Auto && (first || previous != policy) {
            info!(
                ipv4 = Standing::describe(v4),
                ipv6 = Standing::describe(v6),
                "出口地址族：{}",
                policy.describe()
            );
        }
        self.publish(policy);
        self.settle();
        policy
    }

    fn publish(&self, policy: FamilyPolicy) {
        for family in [Family::V4, Family::V6] {
            let active = match policy {
                FamilyPolicy::Dual => true,
                FamilyPolicy::Only(only) => only == family,
            };
            gauge!(
                M_EGRESS_FAMILY_ACTIVE,
                "tunnel" => self.tunnel.clone(),
                "family" => family.label()
            )
            .set(if active { 1.0 } else { 0.0 });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::EgressConfig;

    fn selector(family: FamilyMode, strict_family: bool) -> FamilySelector {
        FamilySelector::new(
            &EgressConfig {
                family,
                strict_family,
                ..EgressConfig::default()
            },
            true,
        )
    }

    /// 按当前选择筛出来的全部地址，先拨的在前。
    fn select(selector: &FamilySelector, candidates: Vec<SocketAddr>) -> Result<Vec<SocketAddr>> {
        selector.plan(candidates).map(DialPlan::into_ordered)
    }

    fn check(v4: Verdict, v6: Verdict) -> ExitCheck {
        ExitCheck { v4, v6: Some(v6) }
    }

    fn clean() -> Verdict {
        Verdict::Clean
    }

    fn flagged(family: &str) -> Verdict {
        Verdict::Flagged(format!("{family} 被拦截"))
    }

    fn china(family: &str) -> Verdict {
        Verdict::ChinaRegion(format!("{family} 跳转到香港"))
    }

    fn unknown(family: &str) -> Verdict {
        Verdict::Inconclusive(format!("{family} 超时"))
    }

    fn addrs(list: &[&str]) -> Vec<SocketAddr> {
        list.iter().map(|addr| addr.parse().unwrap()).collect()
    }

    const V4_A: &str = "142.250.1.1:443";
    const V4_B: &str = "142.250.1.2:443";
    const V6_A: &str = "[2607:f8b0::1]:443";
    const V6_B: &str = "[2607:f8b0::2]:443";

    // ── auto：按检测结果选 ────────────────────────────────────────────────

    /// 现场的情形：IPv4 被当成中国大陆 IP，IPv6 正常。只用 IPv6，不换 IP。
    #[test]
    fn auto_uses_only_ipv6_when_ipv4_is_treated_as_china() {
        let selector = selector(FamilyMode::Auto, false);
        assert_eq!(selector.policy(), FamilyPolicy::Dual);

        let seen = selector.observe(&check(china("IPv4"), clean()));
        assert_eq!(seen.policy, FamilyPolicy::Only(Family::V6));
        assert_eq!(seen.verdict, Verdict::Clean, "在用的 IPv6 正常，不该换 IP");
        assert!(!seen.recheck_soon);
        assert_eq!(selector.policy(), FamilyPolicy::Only(Family::V6));
    }

    /// 现场的情形（12 月 21 日 loshome166）：IPv4 出口被 Google 判到俄罗斯，IPv6
    /// 正常。上游代理把域名解析成 IPv4 地址再交过来，这些连接照样走 IPv4 出口，
    /// 所以要换 IP，不能只看 IPv6。
    #[test]
    fn auto_rotates_when_ipv4_is_flagged_even_if_ipv6_is_clean() {
        let auto = selector(FamilyMode::Auto, false);
        let seen = auto.observe(&check(flagged("IPv4"), clean()));
        assert_eq!(seen.policy, FamilyPolicy::Only(Family::V6));
        assert_eq!(seen.verdict, flagged("IPv4"));

        // 严格模式下 IPv4 地址的目标根本不拨，IPv4 出口不在用，不必换。
        let strict = selector(FamilyMode::Auto, true);
        let seen = strict.observe(&check(flagged("IPv4"), clean()));
        assert_eq!(seen.verdict, Verdict::Clean);
    }

    #[test]
    fn auto_uses_only_ipv4_when_ipv6_is_blocked() {
        let selector = selector(FamilyMode::Auto, false);
        let seen = selector.observe(&check(clean(), flagged("IPv6")));
        assert_eq!(seen.policy, FamilyPolicy::Only(Family::V4));
        assert_eq!(seen.verdict, Verdict::Clean);
    }

    #[test]
    fn auto_uses_both_families_when_both_pass() {
        let selector = selector(FamilyMode::Auto, false);
        let seen = selector.observe(&check(clean(), clean()));
        assert_eq!(seen.policy, FamilyPolicy::Dual);
        assert_eq!(seen.verdict, Verdict::Clean);
    }

    /// 两族都不正常但程度不同：用较好的那一族，并按它的问题去换 IP。
    /// IPv4 被当成中国大陆、IPv6 只是被拦截时，报的是「被拦截」——这样换 IP 不会
    /// 被地区止损拦下。
    #[test]
    fn auto_prefers_the_blocked_family_over_the_china_one() {
        let selector = selector(FamilyMode::Auto, false);
        let seen = selector.observe(&check(china("IPv4"), flagged("IPv6")));
        assert_eq!(seen.policy, FamilyPolicy::Only(Family::V6));
        assert_eq!(seen.verdict, flagged("IPv6"));

        let seen = selector.observe(&check(flagged("IPv4"), china("IPv6")));
        assert_eq!(seen.policy, FamilyPolicy::Only(Family::V4));
        assert_eq!(seen.verdict, flagged("IPv4"));
    }

    #[test]
    fn auto_reports_the_shared_problem_when_both_families_have_it() {
        let selector = selector(FamilyMode::Auto, false);
        let seen = selector.observe(&check(china("IPv4"), china("IPv6")));
        assert_eq!(seen.policy, FamilyPolicy::Dual);
        assert_eq!(
            seen.verdict,
            Verdict::ChinaRegion("IPv4 跳转到香港; IPv6 跳转到香港".into())
        );

        let seen = selector.observe(&check(flagged("IPv4"), flagged("IPv6")));
        assert_eq!(seen.policy, FamilyPolicy::Dual);
        assert_eq!(
            seen.verdict,
            Verdict::Flagged("IPv4 被拦截; IPv6 被拦截".into())
        );
    }

    /// 只知道一族的状态时不做取舍：另一族没探出来不等于它能用。
    #[test]
    fn auto_does_not_pick_a_family_it_knows_nothing_about() {
        let selector = selector(FamilyMode::Auto, false);
        let seen = selector.observe(&check(china("IPv4"), unknown("IPv6")));
        assert_eq!(seen.policy, FamilyPolicy::Dual);
        assert_eq!(seen.verdict, china("IPv4"), "唯一探得出来的一族有问题");

        let selector = self::selector(FamilyMode::Auto, false);
        let seen = selector.observe(&check(unknown("IPv4"), clean()));
        assert_eq!(seen.policy, FamilyPolicy::Dual);
        assert_eq!(seen.verdict, Verdict::Clean);

        let selector = self::selector(FamilyMode::Auto, false);
        let seen = selector.observe(&check(unknown("IPv4"), unknown("IPv6")));
        assert_eq!(seen.policy, FamilyPolicy::Dual);
        assert_eq!(
            seen.verdict,
            Verdict::Inconclusive("IPv4 超时; IPv6 超时".into())
        );
    }

    /// 选定的那一族某一轮没探出来：选择不变，这一轮不下结论，尽快复查。
    /// 连续几轮都探不出来才放弃这一族。
    #[test]
    fn auto_keeps_its_choice_through_a_few_inconclusive_rounds() {
        let selector = selector(FamilyMode::Auto, false);
        selector.observe(&check(china("IPv4"), clean()));

        for round in 1..FORGET_AFTER_MISSES {
            let seen = selector.observe(&check(china("IPv4"), unknown("IPv6")));
            assert_eq!(
                seen.policy,
                FamilyPolicy::Only(Family::V6),
                "第 {round} 轮没结论"
            );
            assert_eq!(seen.verdict, unknown("IPv6"));
            assert!(seen.recheck_soon);
        }

        let seen = selector.observe(&check(china("IPv4"), unknown("IPv6")));
        assert_eq!(
            seen.policy,
            FamilyPolicy::Dual,
            "IPv6 多半不通了，放开 IPv4"
        );
        assert_eq!(seen.verdict, china("IPv4"));
        assert!(!seen.recheck_soon);

        // IPv6 恢复后重新只用 IPv6。
        let seen = selector.observe(&check(china("IPv4"), clean()));
        assert_eq!(seen.policy, FamilyPolicy::Only(Family::V6));
        assert_eq!(seen.verdict, Verdict::Clean);
    }

    /// 没在用的那一族探不出来不影响结论。
    #[test]
    fn auto_ignores_inconclusive_probes_of_the_unused_family() {
        let selector = selector(FamilyMode::Auto, false);
        selector.observe(&check(china("IPv4"), clean()));
        let seen = selector.observe(&check(unknown("IPv4"), clean()));
        assert_eq!(seen.policy, FamilyPolicy::Only(Family::V6));
        assert_eq!(seen.verdict, Verdict::Clean);
        assert!(!seen.recheck_soon);
    }

    #[test]
    fn auto_follows_the_exit_as_it_changes() {
        let selector = selector(FamilyMode::Auto, false);
        selector.observe(&check(china("IPv4"), clean()));
        assert_eq!(selector.policy(), FamilyPolicy::Only(Family::V6));
        selector.observe(&check(clean(), clean()));
        assert_eq!(selector.policy(), FamilyPolicy::Dual);
        selector.observe(&check(clean(), flagged("IPv6")));
        assert_eq!(selector.policy(), FamilyPolicy::Only(Family::V4));
    }

    #[test]
    fn auto_without_an_ipv6_exit_judges_ipv4() {
        let selector = selector(FamilyMode::Auto, false);
        let seen = selector.observe(&ExitCheck {
            v4: china("IPv4"),
            v6: None,
        });
        assert_eq!(seen.policy, FamilyPolicy::Dual);
        assert_eq!(seen.verdict, china("IPv4"));
    }

    // ── 固定模式 ──────────────────────────────────────────────────────────

    /// 「只用 IPv6」：IPv4 再糟也不算数，IPv6 的问题才算。
    #[test]
    fn ipv6_mode_judges_only_ipv6() {
        let selector = selector(FamilyMode::Ipv6, false);
        assert_eq!(selector.policy(), FamilyPolicy::Only(Family::V6));

        let seen = selector.observe(&check(china("IPv4"), clean()));
        assert_eq!(seen.verdict, Verdict::Clean);
        let seen = selector.observe(&check(clean(), flagged("IPv6")));
        assert_eq!(seen.verdict, flagged("IPv6"));
        assert_eq!(
            seen.policy,
            FamilyPolicy::Only(Family::V6),
            "固定模式不改选择"
        );
        let seen = selector.observe(&check(china("IPv4"), unknown("IPv6")));
        assert_eq!(seen.verdict, unknown("IPv6"));
        assert!(!seen.recheck_soon);
    }

    #[test]
    fn ipv4_mode_judges_only_ipv4() {
        let selector = selector(FamilyMode::Ipv4, false);
        let seen = selector.observe(&check(clean(), china("IPv6")));
        assert_eq!(seen.verdict, Verdict::Clean);
        let seen = selector.observe(&check(china("IPv4"), clean()));
        assert_eq!(seen.verdict, china("IPv4"));
    }

    /// 隧道没有 IPv6 地址时，「只用 IPv6」的流量实际走的是 IPv4，就按 IPv4 判；
    /// 严格模式下什么都发不出去，也就无从判断。
    #[test]
    fn ipv6_mode_without_an_ipv6_exit() {
        let no_v6 = ExitCheck {
            v4: flagged("IPv4"),
            v6: None,
        };
        let seen = selector(FamilyMode::Ipv6, false).observe(&no_v6);
        assert_eq!(seen.verdict, flagged("IPv4"));
        let seen = selector(FamilyMode::Ipv6, true).observe(&no_v6);
        assert!(matches!(seen.verdict, Verdict::Inconclusive(_)));
    }

    /// `dual` 保持老行为：任意一族有问题都算有问题，「被拦截」优先于地区。
    #[test]
    fn dual_mode_counts_a_problem_on_either_family() {
        let selector = selector(FamilyMode::Dual, false);
        let seen = selector.observe(&check(china("IPv4"), clean()));
        assert_eq!(seen.policy, FamilyPolicy::Dual);
        assert_eq!(seen.verdict, china("IPv4"));

        let seen = selector.observe(&check(china("IPv4"), flagged("IPv6")));
        assert_eq!(seen.verdict, flagged("IPv6"));
        let seen = selector.observe(&check(clean(), unknown("IPv6")));
        assert_eq!(seen.verdict, Verdict::Clean);
        let seen = selector.observe(&check(clean(), clean()));
        assert_eq!(seen.verdict, Verdict::Clean);
    }

    // ── 候选出口的评估 ────────────────────────────────────────────────────

    /// 换 IP 时：候选只要有一族正常就能用，不必两族都正常。
    #[test]
    fn auto_accepts_a_candidate_with_one_clean_family() {
        let selector = selector(FamilyMode::Auto, false);
        // 当前出口：IPv4 中国大陆，IPv6 被拦截。
        selector.observe(&check(china("IPv4"), flagged("IPv6")));

        let candidate = selector.assess(&check(china("IPv4"), clean()));
        assert_eq!(candidate.verdict, Verdict::Clean);
        assert_eq!(candidate.policy, FamilyPolicy::Only(Family::V6));

        let candidate = selector.assess(&check(china("IPv4"), flagged("IPv6")));
        assert_eq!(candidate.verdict, flagged("IPv6"), "不算地区问题");
        let candidate = selector.assess(&check(china("IPv4"), china("IPv6")));
        assert!(matches!(candidate.verdict, Verdict::ChinaRegion(_)));
        let candidate = selector.assess(&check(china("IPv4"), unknown("IPv6")));
        assert_eq!(candidate.verdict, china("IPv4"));

        // 评估不改变当前的选择。
        assert_eq!(selector.policy(), FamilyPolicy::Only(Family::V6));
    }

    /// 候选的评估不带对当前出口的印象：当前只用 IPv6，不代表候选也按 IPv6 算。
    #[test]
    fn assessing_a_candidate_ignores_what_is_known_about_the_current_exit() {
        let selector = selector(FamilyMode::Auto, false);
        selector.observe(&check(china("IPv4"), clean()));
        let candidate = selector.assess(&check(clean(), flagged("IPv6")));
        assert_eq!(candidate.verdict, Verdict::Clean);
        assert_eq!(candidate.policy, FamilyPolicy::Only(Family::V4));
    }

    #[test]
    fn fixed_modes_assess_candidates_by_their_own_family() {
        let ipv6 = selector(FamilyMode::Ipv6, false);
        assert_eq!(
            ipv6.assess(&check(china("IPv4"), clean())).verdict,
            Verdict::Clean
        );
        assert_eq!(
            ipv6.assess(&check(clean(), flagged("IPv6"))).verdict,
            flagged("IPv6")
        );
        let dual = selector(FamilyMode::Dual, false);
        assert_eq!(
            dual.assess(&check(china("IPv4"), clean())).verdict,
            china("IPv4")
        );
    }

    /// 切到新出口后按新出口的结果重新选，旧出口的印象不带过去。
    #[test]
    fn adopting_a_new_exit_starts_from_its_own_results() {
        let selector = selector(FamilyMode::Auto, false);
        selector.observe(&check(china("IPv4"), clean()));
        assert_eq!(selector.policy(), FamilyPolicy::Only(Family::V6));

        selector.adopt(&check(clean(), unknown("IPv6")));
        assert_eq!(
            selector.policy(),
            FamilyPolicy::Dual,
            "新出口的 IPv6 还没探出来，不能沿用旧出口「IPv6 正常」的印象"
        );
        selector.adopt(&check(china("IPv4"), clean()));
        assert_eq!(selector.policy(), FamilyPolicy::Only(Family::V6));
    }

    // ── 拨号候选的筛选 ────────────────────────────────────────────────────

    /// 两族都用：一个地址都不丢，但分成先后两组——先拨 IPv6，IPv4 是后备。
    #[test]
    fn dual_policy_keeps_every_candidate_and_dials_one_family_first() {
        let selector = selector(FamilyMode::Dual, true);
        let plan = selector.plan(addrs(&[V6_A, V4_A, V6_B, V4_B])).unwrap();
        assert_eq!(plan.first, addrs(&[V6_A, V6_B]));
        assert_eq!(plan.fallback, addrs(&[V4_A, V4_B]));
        assert_eq!(plan.choice(), Some(Family::V6));

        // 目标只有一族的地址：没有取舍可做，也没有后备。
        let plan = selector.plan(addrs(&[V4_A, V4_B])).unwrap();
        assert_eq!(plan, DialPlan::single(addrs(&[V4_A, V4_B])));
        assert_eq!(plan.choice(), None);
    }

    /// 「只用 IPv6」的核心：有 IPv6 地址的目标，候选里不留 IPv4——IPv6 再慢也
    /// 不会有 IPv4 的连接发出去。
    #[test]
    fn single_family_policy_drops_the_other_family() {
        let selector = selector(FamilyMode::Ipv6, false);
        let plan = selector.plan(addrs(&[V6_A, V4_A, V6_B, V4_B])).unwrap();
        assert_eq!(plan, DialPlan::single(addrs(&[V6_A, V6_B])));
        assert_eq!(plan.choice(), None, "选定一族时没有后备");
        let selector = self::selector(FamilyMode::Ipv4, false);
        assert_eq!(
            select(&selector, addrs(&[V6_A, V4_A, V6_B, V4_B])).unwrap(),
            addrs(&[V4_A, V4_B])
        );
    }

    /// 只有另一族地址的目标：默认照常放行，严格模式拒绝。
    #[test]
    fn targets_without_the_chosen_family() {
        let lenient = selector(FamilyMode::Ipv6, false);
        assert_eq!(
            select(&lenient, addrs(&[V4_A, V4_B])).unwrap(),
            addrs(&[V4_A, V4_B])
        );

        let strict = selector(FamilyMode::Ipv6, true);
        let error = strict.plan(addrs(&[V4_A, V4_B])).unwrap_err();
        assert!(matches!(error, Error::FamilyNotAllowed("IPv6")), "{error}");
        assert_eq!(
            select(&strict, addrs(&[V4_A, V6_A])).unwrap(),
            addrs(&[V6_A]),
            "严格模式不影响有 IPv6 地址的目标"
        );
        assert!(select(&strict, Vec::new()).unwrap().is_empty());
    }

    #[test]
    fn auto_selection_follows_the_detected_policy() {
        let selector = selector(FamilyMode::Auto, false);
        let candidates = addrs(&[V6_A, V4_A]);
        assert_eq!(select(&selector, candidates.clone()).unwrap(), candidates);

        selector.observe(&check(china("IPv4"), clean()));
        assert_eq!(
            selector.plan(candidates.clone()).unwrap(),
            DialPlan::single(addrs(&[V6_A]))
        );
        assert_eq!(
            select(&selector, addrs(&[V4_A])).unwrap(),
            addrs(&[V4_A]),
            "只有 IPv4 地址的网站仍然能打开"
        );

        selector.observe(&check(clean(), clean()));
        assert_eq!(select(&selector, candidates.clone()).unwrap(), candidates);
    }

    // ── 两族都用时先拨哪一族 ──────────────────────────────────────────────

    fn outcome(first: Family, winner: Option<Family>) -> DialOutcome {
        DialOutcome {
            first,
            winner,
            fallback_tried: winner != Some(first),
            fallback_failed: false,
        }
    }

    /// 两族都拨得通时一直先拨 IPv6：偶尔的失败不会让它换。
    #[test]
    fn a_working_first_family_stays_first() {
        let selector = selector(FamilyMode::Dual, false);
        let now = Instant::now();
        for round in 0..200 {
            // 每 20 次里有一次 IPv6 没连上、IPv4 接上（5% 失败）。
            let winner = if round % 20 == 19 {
                Family::V4
            } else {
                Family::V6
            };
            selector.learn_at(outcome(Family::V6, Some(winner)), now);
        }
        assert_eq!(selector.first_choice(), Family::V6);
    }

    /// 先拨的那一族坏了：几次之后换成另一族，之后的请求直接拨另一族。
    #[test]
    fn a_broken_first_family_is_replaced() {
        let selector = selector(FamilyMode::Dual, false);
        let now = Instant::now();
        let candidates = addrs(&[V6_A, V4_A]);
        assert_eq!(
            selector.plan(candidates.clone()).unwrap().first,
            addrs(&[V6_A])
        );

        // IPv6 不通，每次都是等到后备的 IPv4 才连上。
        for round in 1..MEMORY_MIN_SAMPLES {
            selector.learn_at(outcome(Family::V6, Some(Family::V4)), now);
            assert_eq!(
                selector.first_choice(),
                Family::V6,
                "第 {round} 次还不够下结论"
            );
        }
        selector.learn_at(outcome(Family::V6, Some(Family::V4)), now);
        assert_eq!(selector.first_choice(), Family::V4);
        let plan = selector.plan(candidates).unwrap();
        assert_eq!(plan.first, addrs(&[V4_A]));
        assert_eq!(plan.fallback, addrs(&[V6_A]));
    }

    /// 整个请求都失败（目标本身不通）时两族各记一次失败，不会因此偏向哪一族。
    #[test]
    fn dead_targets_do_not_shift_the_choice() {
        let selector = selector(FamilyMode::Dual, false);
        let now = Instant::now();
        for _ in 0..100 {
            selector.learn_at(
                DialOutcome {
                    first: Family::V6,
                    winner: None,
                    fallback_tried: true,
                    fallback_failed: true,
                },
                now,
            );
        }
        assert_eq!(selector.first_choice(), Family::V6);
    }

    /// 两族都差不多糟（隧道整体在丢握手包）时不来回换；换过一次之后至少保持
    /// 一分钟。
    #[test]
    fn the_choice_does_not_flap() {
        let selector = selector(FamilyMode::Dual, false);
        let mut now = Instant::now();
        // IPv6 全部失败 → 换成 IPv4。
        for _ in 0..MEMORY_MIN_SAMPLES {
            selector.learn_at(outcome(Family::V6, Some(Family::V4)), now);
        }
        assert_eq!(selector.first_choice(), Family::V4);

        // 接着 IPv4 也全部失败、IPv6 反而能连上：保持期内不换回去。
        for _ in 0..MEMORY_WINDOW {
            selector.learn_at(outcome(Family::V4, Some(Family::V6)), now);
        }
        assert_eq!(selector.first_choice(), Family::V4, "保持期内不换");

        // 保持期过后，IPv6 的成功率明显更高，才换回去。
        now += MEMORY_HOLD;
        selector.learn_at(outcome(Family::V4, Some(Family::V6)), now);
        assert_eq!(selector.first_choice(), Family::V6);
    }

    /// 很久以前的结果不算数：另一族的数据过期后，先拨的那一族变差了照样会换。
    #[test]
    fn old_results_expire() {
        let mut tally = Tally::default();
        let start = Instant::now();
        for _ in 0..MEMORY_MIN_SAMPLES {
            tally.push(false, start);
        }
        assert_eq!(tally.success_rate(start), Some(0.0));
        let later = start + MEMORY_STALE_AFTER + Duration::from_secs(1);
        assert_eq!(tally.success_rate(later), None);
        // 过期之后新的结果从头记。
        tally.push(true, later);
        assert_eq!(tally.len, 1);
    }

    #[test]
    fn success_rate_counts_only_the_recorded_results() {
        let mut tally = Tally::default();
        let now = Instant::now();
        for index in 0..MEMORY_MIN_SAMPLES {
            assert_eq!(
                tally.success_rate(now),
                None,
                "不到 {MEMORY_MIN_SAMPLES} 次不下结论"
            );
            tally.push(index % 4 != 0, now);
        }
        assert_eq!(tally.success_rate(now), Some(0.75));
        // 窗口满了之后只看最近 32 次。
        for _ in 0..MEMORY_WINDOW {
            tally.push(true, now);
        }
        assert_eq!(tally.success_rate(now), Some(1.0));
    }

    /// 换了出口之后，对旧出口记的拨号成败不带过去。
    #[test]
    fn adopting_a_new_exit_forgets_the_dial_history() {
        let selector = selector(FamilyMode::Auto, false);
        let now = Instant::now();
        selector.observe(&check(clean(), clean()));
        for _ in 0..MEMORY_MIN_SAMPLES {
            selector.learn_at(outcome(Family::V6, Some(Family::V4)), now);
        }
        assert_eq!(selector.first_choice(), Family::V4);
        selector.adopt(&check(clean(), clean()));
        assert_eq!(selector.first_choice(), Family::V6);
    }

    #[test]
    fn plan_keeps_room_for_the_fallback_family() {
        let mut plan = DialPlan {
            first: addrs(&[V6_A, V6_B, V6_A]),
            fallback: addrs(&[V4_A, V4_B]),
        };
        plan.dedup_and_truncate(2);
        assert_eq!(plan.first, addrs(&[V6_A]));
        assert_eq!(plan.fallback, addrs(&[V4_A]), "后备至少留一个名额");

        let mut plan = DialPlan {
            first: addrs(&[V6_A, V6_B]),
            fallback: addrs(&[V4_A, V4_B]),
        };
        plan.dedup_and_truncate(1);
        assert_eq!(plan.first, addrs(&[V6_A]));
        assert!(plan.fallback.is_empty(), "只取一个地址时取先拨的那一族");

        let mut plan = DialPlan::single(addrs(&[V4_A, V4_B, V4_A]));
        plan.dedup_and_truncate(8);
        assert_eq!(plan.first, addrs(&[V4_A, V4_B]));
    }

    // ── 启动后等第一次检测 ────────────────────────────────────────────────

    #[tokio::test(start_paused = true)]
    async fn first_connections_wait_for_the_first_decision() {
        let selector = std::sync::Arc::new(selector(FamilyMode::Auto, false));
        assert!(!selector.is_settled());

        let waiter = tokio::spawn({
            let selector = selector.clone();
            async move {
                let started = tokio::time::Instant::now();
                selector.wait_until_settled().await;
                (started.elapsed(), selector.policy())
            }
        });
        tokio::time::sleep(Duration::from_secs(2)).await;
        selector.observe(&check(china("IPv4"), clean()));

        let (waited, policy) = waiter.await.unwrap();
        assert_eq!(waited, Duration::from_secs(2));
        assert_eq!(policy, FamilyPolicy::Only(Family::V6));

        // 之后不再等。
        let started = tokio::time::Instant::now();
        selector.wait_until_settled().await;
        assert_eq!(started.elapsed(), Duration::ZERO);
    }

    /// 检测迟迟没有结果时：上限从第一条连接开始等的那一刻算起，所有连接共用，
    /// 到点之后谁都不再等。
    #[tokio::test(start_paused = true)]
    async fn the_wait_for_the_first_decision_is_bounded() {
        let selector = std::sync::Arc::new(selector(FamilyMode::Auto, false));
        let started = tokio::time::Instant::now();
        let wait = |delay: Duration| {
            let selector = selector.clone();
            tokio::spawn(async move {
                tokio::time::sleep(delay).await;
                selector.wait_until_settled().await;
                started.elapsed()
            })
        };
        let first = wait(Duration::ZERO);
        let later = wait(Duration::from_secs(3));
        let late = wait(Duration::from_secs(30));

        assert_eq!(first.await.unwrap(), FIRST_DECISION_WAIT);
        assert_eq!(
            later.await.unwrap(),
            FIRST_DECISION_WAIT,
            "不是各等各的 5 秒"
        );
        assert_eq!(
            late.await.unwrap(),
            Duration::from_secs(30),
            "到点之后不再等"
        );
        assert!(selector.is_settled());
        assert_eq!(selector.policy(), FamilyPolicy::Dual);

        // 迟到的检测结果照常生效。
        selector.observe(&check(china("IPv4"), clean()));
        assert_eq!(selector.policy(), FamilyPolicy::Only(Family::V6));
    }

    #[tokio::test(start_paused = true)]
    async fn nothing_waits_when_there_is_no_detection_to_wait_for() {
        let egress = |family| EgressConfig {
            family,
            strict_family: false,
            ..EgressConfig::default()
        };
        for selector in [
            FamilySelector::new(&egress(FamilyMode::Ipv6), true),
            FamilySelector::new(&egress(FamilyMode::Ipv4), true),
            FamilySelector::new(&egress(FamilyMode::Dual), true),
            // auto，但信誉监测关着：永远不会有检测结果。
            FamilySelector::new(&egress(FamilyMode::Auto), false),
        ] {
            assert!(selector.is_settled());
            let started = tokio::time::Instant::now();
            selector.wait_until_settled().await;
            assert_eq!(started.elapsed(), Duration::ZERO);
        }
    }

    /// 只用 IPv6 时，AAAA 查询没问到（超时）不等于目标没有 IPv6 地址：不能就此
    /// 改走 IPv4。明确没有 AAAA 的目标照旧。
    #[test]
    fn an_unanswered_lookup_is_not_treated_as_no_address() {
        let v4_only = addrs(&["192.0.2.1:443"]);
        let both = addrs(&["[2001:db8::1]:443", "192.0.2.1:443"]);

        let ipv6 = selector(FamilyMode::Ipv6, false);
        assert!(matches!(
            ipv6.require_answer(&v4_only, false, true),
            Err(Error::FamilyLookupFailed("IPv6"))
        ));
        assert!(ipv6.require_answer(&v4_only, false, false).is_ok());
        assert!(ipv6.require_answer(&both, false, false).is_ok());
        // 另一族没问到无所谓：反正不用它。
        assert!(ipv6.require_answer(&both[..1], true, false).is_ok());

        let ipv4 = selector(FamilyMode::Ipv4, false);
        assert!(matches!(
            ipv4.require_answer(&both[..1], true, false),
            Err(Error::FamilyLookupFailed("IPv4"))
        ));

        // 两族都用时，问到哪一族就用哪一族。
        let dual = selector(FamilyMode::Dual, false);
        assert!(dual.require_answer(&v4_only, false, true).is_ok());
    }

    /// 只用 IPv6 时，IPv4 出口的问题要不要管，看有没有流量真的从那里出去。
    #[test]
    fn an_idle_ipv4_exit_does_not_ask_for_a_new_ip() {
        let v4_flagged = check(flagged("IPv4"), clean());
        let v4_china = check(china("IPv4"), clean());

        // 现场的样子：96% 的请求给的是域名。IPv4 出口怎么样都不换。
        let by_domain = selector(FamilyMode::Auto, false);
        for n in 0..100 {
            by_domain.note_request(n % 25 == 0);
        }
        assert_eq!(by_domain.observe(&v4_flagged).verdict, Verdict::Clean);
        assert_eq!(by_domain.observe(&v4_china).verdict, Verdict::Clean);
        assert_eq!(by_domain.policy(), FamilyPolicy::Only(Family::V6));
        // 候选出口用同一把尺子。
        assert_eq!(by_domain.assess(&v4_flagged).verdict, Verdict::Clean);
        // IPv6 自己有问题照样要换。
        let v6_flagged = check(china("IPv4"), flagged("IPv6"));
        assert!(matches!(
            by_domain.observe(&v6_flagged).verdict,
            Verdict::Flagged(_)
        ));

        // 上游自己解析域名、直接给 IPv4 地址：流量确实在 IPv4 上，两种问题都要换。
        let by_address = selector(FamilyMode::Auto, false);
        for n in 0..100 {
            by_address.note_request(n % 2 == 0);
        }
        assert!(matches!(
            by_address.observe(&v4_flagged).verdict,
            Verdict::Flagged(_)
        ));
        assert!(matches!(
            by_address.observe(&v4_china).verdict,
            Verdict::ChinaRegion(_)
        ));

        // 请求太少，说不准：被标记照旧换，地区问题照旧不换。
        let idle = selector(FamilyMode::Auto, false);
        assert!(matches!(
            idle.observe(&v4_flagged).verdict,
            Verdict::Flagged(_)
        ));
        assert_eq!(idle.observe(&v4_china).verdict, Verdict::Clean);
    }

    /// 占比只看最近 10 到 20 分钟。
    #[test]
    fn literal_share_forgets_old_requests() {
        let t0 = Instant::now();
        let mut used = LiteralUse::default();
        for _ in 0..19 {
            used.note(true, t0);
        }
        assert_eq!(used.share(t0), None, "样本不够");
        used.note(true, t0);
        assert_eq!(used.share(t0), Some(1.0));

        // 下一格：上一格还算数。
        let later = t0 + LITERAL_BUCKET;
        for _ in 0..20 {
            used.note(false, later);
        }
        assert_eq!(used.share(later), Some(0.5));
        // 再下一格：最早那一格不算了。
        assert_eq!(used.share(later + LITERAL_BUCKET), Some(0.0));
        // 很久没有请求：全忘掉。
        assert_eq!(used.share(later + LITERAL_BUCKET * 5), None);
    }
}

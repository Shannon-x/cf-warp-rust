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

use crate::config::{EgressConfig, FamilyMode};
use crate::error::{Error, Result};
use crate::reputation::{ExitCheck, Verdict};
use metrics::gauge;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::Duration;
use tokio::sync::watch;
use tracing::info;

/// 某一族当前是否用来承载「两族地址都有」的目标，带 `family` 标签
/// （`ipv4` / `ipv6`）：1 = 在用，0 = 不用。
pub const M_EGRESS_FAMILY_ACTIVE: &str = "warp_rust_egress_family_active";
/// 最近一次探测对每一族出口的判定，带 `family` 标签：0 = 正常，1 = 被拦截，
/// 2 = 被当成中国大陆 IP，-1 = 不知道。
pub const M_REPUTATION_FAMILY_STATUS: &str = "warp_rust_reputation_family_status";

/// 某一族连续这么多轮探不出结论，就不再相信之前对它的印象。
pub const FORGET_AFTER_MISSES: u32 = 3;

/// `auto` 模式下，启动后第一次检测出结果之前，新连接最多等这么久。
///
/// 不等的话，启动后头几秒的连接只能两族都用，其中的长连接会一直留在有问题的
/// 那一族上；「重启后马上测」也正好落在这个窗口里。
///
/// 这个上限从第一条连接开始等的那一刻算起，所有连接共用：检测迟迟没有结果
/// （Google 连不上时每个探测请求都要等到超时）也只耽误这几秒，之后的连接不再等。
pub const FIRST_DECISION_WAIT: Duration = Duration::from_secs(5);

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
fn judge(mode: FamilyMode, strict: bool, policy: FamilyPolicy, check: &ExitCheck) -> Verdict {
    match policy {
        FamilyPolicy::Only(Family::V4) => check.v4.clone(),
        FamilyPolicy::Only(Family::V6) => match &check.v6 {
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
    mode: FamilyMode,
    strict: bool,
    policy: AtomicU8,
    memory: Mutex<Memory>,
    /// 第一次选择是否已经做出（或者根本不需要等、已经等够了）。
    settled: watch::Sender<bool>,
    /// 第一条连接是什么时候开始等第一次选择的。
    first_wait: OnceLock<tokio::time::Instant>,
}

impl FamilySelector {
    /// `detection_enabled`：信誉监测是否开启。`auto` 没有检测结果可依，等同于
    /// `dual`，也就不需要让新连接等第一次检测。
    pub fn new(cfg: &EgressConfig, detection_enabled: bool) -> Self {
        let policy = match cfg.family {
            FamilyMode::Auto | FamilyMode::Dual => FamilyPolicy::Dual,
            FamilyMode::Ipv4 => FamilyPolicy::Only(Family::V4),
            FamilyMode::Ipv6 => FamilyPolicy::Only(Family::V6),
        };
        let waits_for_detection = cfg.family == FamilyMode::Auto && detection_enabled;
        let selector = Self {
            mode: cfg.family,
            strict: cfg.strict_family,
            policy: AtomicU8::new(policy.encode()),
            memory: Mutex::new(Memory::default()),
            settled: watch::Sender::new(!waits_for_detection),
            first_wait: OnceLock::new(),
        };
        selector.publish(policy);
        selector
    }

    pub fn mode(&self) -> FamilyMode {
        self.mode
    }

    /// 当前生效的选择。
    pub fn policy(&self) -> FamilyPolicy {
        FamilyPolicy::decode(self.policy.load(Ordering::Acquire))
    }

    /// 按当前选择筛拨号候选。
    ///
    /// 选定了某一族时：候选里有这一族的地址就只留这一族；一个都没有的话，
    /// 非严格模式原样返回（目标只有另一族的地址），严格模式报
    /// [`Error::FamilyNotAllowed`]。
    pub fn select(&self, candidates: Vec<SocketAddr>) -> Result<Vec<SocketAddr>> {
        let FamilyPolicy::Only(family) = self.policy() else {
            return Ok(candidates);
        };
        if candidates.is_empty() {
            return Ok(candidates);
        }
        let (wanted, other): (Vec<_>, Vec<_>) = candidates
            .into_iter()
            .partition(|addr| Family::of(addr) == family);
        if !wanted.is_empty() {
            Ok(wanted)
        } else if self.strict {
            Err(Error::FamilyNotAllowed(family.name()))
        } else {
            Ok(other)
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
        let verdict = judge(self.mode, self.strict, policy, check);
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
            verdict: judge(self.mode, self.strict, policy, check),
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
        gauge!(M_REPUTATION_FAMILY_STATUS, "family" => Family::V4.label())
            .set(Standing::gauge_value(v4));
        gauge!(M_REPUTATION_FAMILY_STATUS, "family" => Family::V6.label())
            .set(Standing::gauge_value(v6));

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
            gauge!(M_EGRESS_FAMILY_ACTIVE, "family" => family.label()).set(if active {
                1.0
            } else {
                0.0
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn selector(family: FamilyMode, strict_family: bool) -> FamilySelector {
        FamilySelector::new(
            &EgressConfig {
                family,
                strict_family,
            },
            true,
        )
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

    #[test]
    fn dual_policy_keeps_every_candidate() {
        let selector = selector(FamilyMode::Dual, true);
        let candidates = addrs(&[V6_A, V4_A, V6_B, V4_B]);
        assert_eq!(selector.select(candidates.clone()).unwrap(), candidates);
    }

    /// 「只用 IPv6」的核心：有 IPv6 地址的目标，候选里不留 IPv4——IPv6 再慢也
    /// 不会有 IPv4 的连接发出去。
    #[test]
    fn single_family_policy_drops_the_other_family() {
        let selector = selector(FamilyMode::Ipv6, false);
        assert_eq!(
            selector.select(addrs(&[V6_A, V4_A, V6_B, V4_B])).unwrap(),
            addrs(&[V6_A, V6_B])
        );
        let selector = self::selector(FamilyMode::Ipv4, false);
        assert_eq!(
            selector.select(addrs(&[V6_A, V4_A, V6_B, V4_B])).unwrap(),
            addrs(&[V4_A, V4_B])
        );
    }

    /// 只有另一族地址的目标：默认照常放行，严格模式拒绝。
    #[test]
    fn targets_without_the_chosen_family() {
        let lenient = selector(FamilyMode::Ipv6, false);
        assert_eq!(
            lenient.select(addrs(&[V4_A, V4_B])).unwrap(),
            addrs(&[V4_A, V4_B])
        );

        let strict = selector(FamilyMode::Ipv6, true);
        let error = strict.select(addrs(&[V4_A, V4_B])).unwrap_err();
        assert!(matches!(error, Error::FamilyNotAllowed("IPv6")), "{error}");
        assert_eq!(
            strict.select(addrs(&[V4_A, V6_A])).unwrap(),
            addrs(&[V6_A]),
            "严格模式不影响有 IPv6 地址的目标"
        );
        assert!(strict.select(Vec::new()).unwrap().is_empty());
    }

    #[test]
    fn auto_selection_follows_the_detected_policy() {
        let selector = selector(FamilyMode::Auto, false);
        let candidates = addrs(&[V6_A, V4_A]);
        assert_eq!(selector.select(candidates.clone()).unwrap(), candidates);

        selector.observe(&check(china("IPv4"), clean()));
        assert_eq!(selector.select(candidates.clone()).unwrap(), addrs(&[V6_A]));
        assert_eq!(
            selector.select(addrs(&[V4_A])).unwrap(),
            addrs(&[V4_A]),
            "只有 IPv4 地址的网站仍然能打开"
        );

        selector.observe(&check(clean(), clean()));
        assert_eq!(selector.select(candidates.clone()).unwrap(), candidates);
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
}

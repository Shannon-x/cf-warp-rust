//! 出口 IP 信誉监测：发现 WARP 出口 IP 被 Google 当成「异常流量」，或者被当成
//! 中国大陆的 IP 时，通知 supervisor 换 IP。
//!
//! # 为什么需要主动探测
//!
//! 本程序是 SOCKS5 代理，转发的是 TLS 密文，看不到 Google 回给客户端的内容——
//! 「客户端被要求做人机验证」这件事在代理这一层没有任何可观测的信号。唯一的
//! 办法是自己经同一个出口去问一次 Google。
//!
//! # 判定依据
//!
//! 默认探两个地址：Google 首页和搜索页。两者的拦截是分开判断的——实际出现过首页
//! 要求人机验证而搜索页照常返回结果的情况，所以不能只探搜索页。
//!
//! Google 拦截一个 IP 时的 HTTP 行为很稳定：请求被 `302` 到
//! `/sorry/index?continue=...`，该页面本身返回 `429`，正文里有
//! "Our systems have detected unusual traffic from your computer network"。
//! 判定只看**状态码和跳转地址**，外加正文里那句完整的提示语：
//!
//! - 跳转到 `/sorry/` → 被标记；
//! - 状态码 `429` → 被标记；
//! - `403` / `503` 且正文里出现那句提示语 → 被标记；
//! - 跳转到 `google.com.hk` / `google.cn` → 被当成中国大陆 IP（见下一节）；
//! - Google 把出口判到 `[reputation] flag_countries` 里的国家（默认俄罗斯、
//!   伊朗、中国）→ 俄罗斯、伊朗算被标记，换 IP；中国算「被当成中国大陆 IP」，
//!   走地区规则（见「被判到指定国家」一节）；
//! - `200`、跳转到别处（同意页、其他地区域名）→ 干净；
//! - 其余（连不上、TLS 失败、超时、5xx）→ **无法判断**，不当作被标记。
//!
//! 不能只在正文里找 `/sorry/` 之类的片段：正常的结果页脚本里也会出现这些
//! 字符串。「无法判断」不触发换 IP 这一点同样重要——否则 Google 自己的一次
//! 抖动，或者隧道短暂不通，都会白白消耗一个新账户。
//!
//! IPv4 和 IPv6 出口是两个不同的地址，会被分别标记，所以两个地址族各探一次，
//! 并且**分开下结论**（[`ExitCheck`]）。要不要换 IP 只看实际在用的那一族：
//! IPv4 被当成中国大陆 IP 而 IPv6 正常的机器，把新连接引到 IPv6 上就行了，不必
//! 换 IP（见 `crate::family`）。
//!
//! # 被当成中国大陆 IP（俗称「送中」）
//!
//! Google 自己的 IP 定位库有时会把一个海外 IP 归到中国大陆。此时搜索不弹人机
//! 验证，但 `www.google.com` 的请求会被 `302` 到
//! `https://www.google.com.hk/url?sa=p&hl=zh-CN&pref=hkredirect&pval=yes&q=...`，
//! Gemini、YouTube Premium 等按地区开放的服务也随之不可用。这个跳转发生在不带
//! Cookie、不跟随跳转的第一跳上，正好是本模块探测请求的形态，所以不需要额外的
//! 请求：看同一个响应的 `Location` 即可。
//!
//! 判定为「中国大陆」的依据是跳转目标的**主机名**是 `google.com.hk` /
//! `google.cn`（或其子域名），或者跳转地址里带有 `pref=hkredirect`。其他国家的
//! 地区域名（`google.de` 之类）不算。
//!
//! # 被判到指定国家（俄罗斯、伊朗）
//!
//! WARP 出口是很多人共用的地址池。Cloudflare 自己的 `cdn-cgi/trace` 会报
//! `loc=US`，但 Google 按地址的实际使用人群给它定位，常把美国机器上的 WARP
//! 出口判成俄罗斯或伊朗，Gemini、AI Studio、Antigravity 随之报「所在地区不受
//! 支持」。这类判定既不弹人机验证，也不跳转，只会体现在页面里。
//!
//! 默认多探一个 `https://policies.google.com/terms?hl=en`：未登录时这页会写
//! 「Country version: <国家>」，就是 Google 按 IP 给出的判定。国家名落在
//! `[reputation] flag_countries` 里（默认 `["Russia", "Iran"]`，不分大小写）
//! 即判为被标记，走和人机验证一样的换 IP 流程。另外，跳转到 `google.ru` /
//! `google.co.ir` 之类这些国家的 Google 域名同样算被标记。
//!
//! 这一页有几百 KB，国家名在比较靠后的位置，所以只对它放宽读取上限，并且读到
//! 国家名就停。其他国家（包括所有非美国的国家）不受影响。
//!
//! 换 IP 对这种情况不一定有用：Cloudflare 让 WARP 出口 IP 的地理位置跟随本机
//! 的真实位置，本机 IP 自己被归到中国大陆时，换多少个账户拿到的都还是同一类
//! 地址。所以 supervisor 对「因地区换 IP」另有止损（见
//! `supervisor::RegionGuard`）。

use crate::config::ReputationConfig;
use crate::dns::Resolver;
use crate::family::Family;
use crate::pool::TunnelSlot;
use crate::supervisor::SupervisorEvent;
use crate::tunnel::ProbeDialer;
use metrics::{counter, gauge};
use std::collections::VecDeque;
use std::net::SocketAddr;
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;
use tokio_util::task::AbortOnDropHandle;
use tracing::{debug, info, warn};
use wireguard_netstack::TcpConnection as NetstackTcpConnection;

/// 探测结果计数，带 `tunnel` 标签和 `result` 标签：`clean` / `flagged` /
/// `cn_region` / `inconclusive`。
pub const M_REPUTATION_CHECK: &str = "warp_rust_reputation_check_total";
/// 这条隧道当前的出口 IP 是否被标记（1 = 被标记），带 `tunnel` 标签。
pub const M_REPUTATION_FLAGGED: &str = "warp_rust_reputation_flagged";
/// 这条隧道当前的出口 IP 是否被 Google 当成中国大陆 IP（1 = 是），带 `tunnel`
/// 标签。
pub const M_REPUTATION_CN_REGION: &str = "warp_rust_reputation_cn_region";

/// 读响应时最多保留这么多字节。拦截页只有几 KB；正常结果页可能有几百 KB，
/// 但判定只需要状态行、响应头和正文开头。
const MAX_RESPONSE_BYTES: usize = 64 * 1024;

/// Google 拦截页正文里的提示语（取其中最稳定的一段）。
const BLOCK_PHRASE: &str = "detected unusual traffic";

/// Google 把中国大陆访问者引去的域名。
const CHINA_REDIRECT_DOMAINS: [&str; 2] = ["google.com.hk", "google.cn"];

/// `policies.google.com/terms` 页面里 Google 按 IP 给出的国家判定，紧跟在这段
/// 文字后面，直到下一个 `<`。
const COUNTRY_MARKER: &str = "Country version:</a>";

/// 为了读到 [`COUNTRY_MARKER`]，对 `policies.google.com` 放宽的读取上限。
const COUNTRY_SCAN_LIMIT: usize = 1024 * 1024;

/// 读到 [`COUNTRY_MARKER`] 之后再多读这么多字节，保证国家名完整。
const COUNTRY_TAIL_BYTES: usize = 256;

/// 被判到这些国家时，跳转目标的 Google 域名（`flag_countries` 默认值对应的那几个）。
fn country_redirect_domains(country: &str) -> &'static [&'static str] {
    match country.to_ascii_lowercase().as_str() {
        "russia" => &["google.ru"],
        "iran" => &["google.co.ir", "google.ir"],
        _ => &[],
    }
}

/// 「大陆 → 香港」跳转地址里的标记参数。
const CHINA_REDIRECT_MARKER: &str = "pref=hkredirect";

/// 写进日志的跳转地址最多保留这么多字符（完整地址带一长串签名参数）。
const MAX_LOGGED_LOCATION_CHARS: usize = 120;

/// 第一次探测之前，每隔这么久看一次隧道是否已经通过健康探针；通过了就立刻探。
///
/// v0.5.2 及之前是固定等 20 秒。`[egress] family = "auto"` 要靠第一次探测的
/// 结果决定新连接走哪一族，启动后的新连接在等它（见
/// `FamilySelector::wait_until_settled`），等不了那么久。
const STARTUP_POLL: Duration = Duration::from_millis(250);

/// `{q}` 的替换词：普通人会搜的日常词，避免每次探测都是同一条请求。
const QUERIES: [&str; 12] = [
    "weather",
    "news",
    "time",
    "calculator",
    "translate",
    "maps",
    "currency+converter",
    "calendar",
    "timer",
    "dictionary",
    "world+clock",
    "unit+converter",
];

/// 对一个出口的判定。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    /// 至少有一次探测明确通过，且没有任何一次被拦截。
    Clean,
    /// 被 Google 标记；附带依据。
    Flagged(String),
    /// 没被拦截，但 Google 把这个出口当成中国大陆的 IP；附带依据。
    ChinaRegion(String),
    /// 没能得到结论；附带原因。
    Inconclusive(String),
}

/// 一轮探测对一个出口的两个地址族各自的判定。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExitCheck {
    /// IPv4 出口。
    pub v4: Verdict,
    /// IPv6 出口；`None` 表示这条隧道没有 IPv6 地址，不存在 IPv6 出口。
    pub v6: Option<Verdict>,
}

impl ExitCheck {
    /// 同一个出口的两遍探测合成一个结论，每一族各取较差的那一次。
    pub fn worst(self, other: Self) -> Self {
        fn rank(verdict: &Verdict) -> u8 {
            match verdict {
                Verdict::Clean => 0,
                Verdict::Inconclusive(_) => 1,
                Verdict::Flagged(_) => 2,
                Verdict::ChinaRegion(_) => 3,
            }
        }
        let pick = |a: Verdict, b: Verdict| if rank(&b) > rank(&a) { b } else { a };
        Self {
            v4: pick(self.v4, other.v4),
            v6: match (self.v6, other.v6) {
                (Some(a), Some(b)) => Some(pick(a, b)),
                (a, b) => a.or(b),
            },
        }
    }
}

/// 当前出口最近一段时间的探测结果，用来判断问题是不是真的。
///
/// v0.7.3 及之前要求**连续** `confirm_checks` 次有问题，中间碰巧正常一次就从头数。
/// 而 Google 对一个 WARP 出口的判断会来回跳：现场一个出口 2 小时里有 10 次
/// 查到问题，每次 20 秒后复查又碰巧正常，于是一直没换。现在数的是最近
/// `window` 之内的次数，中间正常几次不清零。
#[derive(Debug)]
pub struct SightingWindow {
    window: Duration,
    needed: u32,
    /// 有问题的那几次的时刻。
    sightings: VecDeque<Instant>,
}

impl SightingWindow {
    pub fn new(window: Duration, needed: u32) -> Self {
        Self {
            window,
            needed,
            sightings: VecDeque::new(),
        }
    }

    /// 记下一次发现问题。返回 `true` 表示次数够了，应当申请换 IP。
    ///
    /// 够了之后不清零：没换成（冷却中、没有合格的候选）时，下一次再发现问题就
    /// 直接再申请，不必从头确认。
    pub fn sighted(&mut self, now: Instant) -> bool {
        self.sightings.push_back(now);
        self.count(now) >= self.needed
    }

    /// 窗口内有问题的次数。
    pub fn count(&mut self, now: Instant) -> u32 {
        while self
            .sightings
            .front()
            .is_some_and(|at| now.saturating_duration_since(*at) > self.window)
        {
            self.sightings.pop_front();
        }
        u32::try_from(self.sightings.len()).unwrap_or(u32::MAX)
    }

    /// 换了出口：以前的记录说的是旧出口。
    pub fn clear(&mut self) {
        self.sightings.clear();
    }
}

/// 出口 IP 需要更换的原因。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExitProblem {
    /// 被 Google 当成异常流量（要求人机验证）。
    Flagged,
    /// 被 Google 当成中国大陆的 IP。
    ChinaRegion,
}

impl ExitProblem {
    /// 第一次发现、还没到确认次数时的日志。
    fn sighted(self) -> &'static str {
        match self {
            Self::Flagged => "Google 拦截了当前出口 IP，稍后复核",
            Self::ChinaRegion => "Google 把当前出口 IP 当成中国大陆 IP，稍后复核",
        }
    }

    /// 确认之后上报 supervisor 时的日志。
    fn confirmed(self) -> &'static str {
        match self {
            Self::Flagged => "Google 判定当前出口 IP 为异常流量，申请更换出口 IP",
            Self::ChinaRegion => "Google 把当前出口 IP 当成中国大陆 IP，申请更换出口 IP",
        }
    }

    /// 上报之后问题依旧时的日志。
    fn persisting(self) -> &'static str {
        match self {
            Self::Flagged => "当前出口 IP 仍被 Google 判为异常流量",
            Self::ChinaRegion => "当前出口 IP 仍被 Google 当成中国大陆 IP",
        }
    }
}

/// 解析后的探测 URL。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProbeUrl {
    pub host: String,
    pub port: u16,
    /// 含查询串；可能带 `{q}` 占位符。
    pub path: String,
}

impl ProbeUrl {
    /// 只接受 `https://host[:port][/path]`。
    pub fn parse(url: &str) -> Result<Self, String> {
        let rest = url
            .strip_prefix("https://")
            .ok_or_else(|| "必须以 https:// 开头".to_owned())?;
        let (authority, path) = match rest.find('/') {
            Some(idx) => (&rest[..idx], &rest[idx..]),
            None => (rest, "/"),
        };
        if authority.contains('@') {
            return Err("不支持带用户名的 URL".into());
        }
        let (host, port) = match authority.rsplit_once(':') {
            Some((host, port)) => (
                host,
                port.parse::<u16>()
                    .ok()
                    .filter(|port| *port != 0)
                    .ok_or_else(|| format!("端口 {port:?} 无效"))?,
            ),
            None => (authority, 443),
        };
        let valid_host = !host.is_empty()
            && host
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-');
        if !valid_host {
            return Err(format!("主机名 {host:?} 无效（需要域名）"));
        }
        if path.bytes().any(|b| b.is_ascii_control() || b == b' ') {
            return Err("路径里不能有空白或控制字符".into());
        }
        Ok(Self {
            host: host.to_ascii_lowercase(),
            port,
            path: path.to_owned(),
        })
    }

    /// 日志里对这个探测目标的称呼：主机名加路径，不带查询串。同一个主机上探多个
    /// 地址时（默认是首页和搜索页），靠它分清是哪一个出了问题。
    fn label(&self) -> String {
        let path = self.path.split(['?', '#']).next().unwrap_or("/");
        format!("{}{path}", self.host)
    }

    /// 把 `{q}` 换成一个随机的常见搜索词。
    fn request_path(&self) -> String {
        if !self.path.contains("{q}") {
            return self.path.clone();
        }
        let query = QUERIES[rand::random::<u32>() as usize % QUERIES.len()];
        self.path.replace("{q}", query)
    }
}

/// 一次 HTTP 探测拿到的、判定所需的全部信息。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpResponse {
    pub status: u16,
    pub location: Option<String>,
    /// 页面里 Google 按 IP 给出的国家（`Country version: ...`），没有则为 `None`。
    pub country: Option<String>,
    /// 正文开头（有上限），按 UTF-8 宽松解码。
    pub body: String,
}

/// 把一次 HTTP 响应归类。纯函数，判定规则见模块文档。
pub fn classify(response: &HttpResponse) -> Verdict {
    let location = response.location.as_deref().unwrap_or("");
    let status = response.status;
    if (300..400).contains(&status) {
        return if location.contains("/sorry/") {
            Verdict::Flagged(format!("HTTP {status} 跳转到人机验证页 {location}"))
        } else if is_china_redirect(location) {
            Verdict::ChinaRegion(format!(
                "HTTP {status} 跳转到 {}",
                shorten(location, MAX_LOGGED_LOCATION_CHARS)
            ))
        } else {
            // 同意页（consent.google.com）、其他国家的地区域名跳转都不是问题。
            Verdict::Clean
        };
    }
    if status == 429 {
        return Verdict::Flagged("HTTP 429（请求被限流 / 要求人机验证）".into());
    }
    let has_block_phrase = response.body.contains(BLOCK_PHRASE);
    match status {
        200..=299 => Verdict::Clean,
        403 | 503 if has_block_phrase => {
            Verdict::Flagged(format!("HTTP {status}，正文为异常流量提示"))
        }
        _ => Verdict::Inconclusive(format!("HTTP {status}")),
    }
}

/// 按配置归类：关掉地区检测时，「被当成中国大陆 IP」的跳转和其他地区域名跳转
/// 一样不算问题。
fn classify_for(response: &HttpResponse, cfg: &ReputationConfig) -> Verdict {
    let verdict =
        flagged_country(response, &cfg.flag_countries).unwrap_or_else(|| classify(response));
    match verdict {
        Verdict::ChinaRegion(_) if !cfg.detect_cn_region => Verdict::Clean,
        verdict => verdict,
    }
}

/// 判到中国大陆是地区问题，不是这个 IP 被标记：Cloudflare 的 WARP 出口按机房分池，
/// 同一机房的新账号拿到的还是同一池地址，换号换不掉（新加坡 SIN 的 IPv4 池就整体
/// 被 Google 判成中国）。归成 [`Verdict::ChinaRegion`]，交给地区止损和「只看在用
/// 那一族」的规则处理，而不是当成被标记无限换号。
fn is_china(country: &str) -> bool {
    let c = country.trim();
    c.eq_ignore_ascii_case("China") || c.eq_ignore_ascii_case("Mainland China")
}

fn country_verdict(country: &str, reason: String) -> Verdict {
    if is_china(country) {
        Verdict::ChinaRegion(reason)
    } else {
        Verdict::Flagged(reason)
    }
}

/// Google 把出口判到了 `countries` 里的某个国家：页面写明的国家，或者跳转到
/// 那个国家的 Google 域名。纯函数。
pub fn flagged_country(response: &HttpResponse, countries: &[String]) -> Option<Verdict> {
    if let Some(found) = response.country.as_deref() {
        if let Some(country) = countries
            .iter()
            .find(|c| c.trim().eq_ignore_ascii_case(found.trim()))
        {
            return Some(country_verdict(
                country,
                format!("Google 把出口判到 {country}"),
            ));
        }
    }
    let location = response.location.as_deref()?.trim().to_ascii_lowercase();
    let host = location_host(&location)?;
    countries.iter().find_map(|country| {
        country_redirect_domains(country.trim())
            .iter()
            .any(|domain| {
                host.strip_suffix(domain)
                    .is_some_and(|prefix| prefix.is_empty() || prefix.ends_with('.'))
            })
            .then(|| {
                country_verdict(
                    country,
                    format!(
                        "跳转到 {}（Google 把出口判到 {country}）",
                        shorten(&location, MAX_LOGGED_LOCATION_CHARS)
                    ),
                )
            })
    })
}

/// 从页面里取出 [`COUNTRY_MARKER`] 后面的国家名。
fn parse_country(body: &[u8]) -> Option<String> {
    let start = find_subslice(body, COUNTRY_MARKER.as_bytes())? + COUNTRY_MARKER.len();
    let rest = &body[start..];
    let end = rest.iter().position(|b| *b == b'<')?;
    let name = String::from_utf8_lossy(&rest[..end]).trim().to_owned();
    (!name.is_empty() && name.len() <= 64).then_some(name)
}

/// 取跳转地址里的主机名（不含端口）。入参须已转成小写；相对地址没有主机名。
fn location_host(location: &str) -> Option<&str> {
    let rest = location
        .strip_prefix("https://")
        .or_else(|| location.strip_prefix("http://"))
        .or_else(|| location.strip_prefix("//"))?;
    let authority = rest.split(['/', '?', '#']).next()?;
    let host = authority
        .rsplit_once('@')
        .map_or(authority, |(_, host)| host);
    let host = host.split(':').next()?;
    (!host.is_empty()).then_some(host)
}

/// 这个跳转是不是 Google 把访问者当成中国大陆用户时的那一跳。
fn is_china_redirect(location: &str) -> bool {
    let location = location.trim().to_ascii_lowercase();
    if location.contains(CHINA_REDIRECT_MARKER) {
        return true;
    }
    location_host(&location).is_some_and(|host| {
        CHINA_REDIRECT_DOMAINS.iter().any(|domain| {
            // 必须是这个域名本身或它的子域名：`notgoogle.cn` 不算。
            host.strip_suffix(domain)
                .is_some_and(|prefix| prefix.is_empty() || prefix.ends_with('.'))
        })
    })
}

/// 截短过长的文本，供日志使用。
fn shorten(text: &str, max_chars: usize) -> String {
    match text.char_indices().nth(max_chars) {
        Some((end, _)) => format!("{}…", &text[..end]),
        None => text.to_owned(),
    }
}

/// 汇总同一个地址族上的多次探测：任何一次被标记即被标记；其次，任何一次被
/// 当成中国大陆 IP 即算中国大陆 IP；否则只要有一次通过就算干净。
pub fn combine(verdicts: Vec<(String, Verdict)>) -> Verdict {
    let mut flagged = Vec::new();
    let mut china = Vec::new();
    let mut inconclusive = Vec::new();
    let mut clean = 0usize;
    for (probe, verdict) in verdicts {
        match verdict {
            Verdict::Clean => clean += 1,
            Verdict::Flagged(reason) => flagged.push(format!("{probe}: {reason}")),
            Verdict::ChinaRegion(reason) => china.push(format!("{probe}: {reason}")),
            Verdict::Inconclusive(reason) => inconclusive.push(format!("{probe}: {reason}")),
        }
    }
    if !flagged.is_empty() {
        Verdict::Flagged(flagged.join("; "))
    } else if !china.is_empty() {
        Verdict::ChinaRegion(china.join("; "))
    } else if clean > 0 {
        Verdict::Clean
    } else if inconclusive.is_empty() {
        Verdict::Inconclusive("没有可用的探测目标".into())
    } else {
        Verdict::Inconclusive(inconclusive.join("; "))
    }
}

fn tls_config() -> Arc<rustls::ClientConfig> {
    static CONFIG: OnceLock<Arc<rustls::ClientConfig>> = OnceLock::new();
    CONFIG
        .get_or_init(|| {
            let roots = rustls::RootCertStore {
                roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
            };
            // 与 WARP API 客户端（vendor/warp-wireguard-gen）用同一个 ring provider。
            // 较新的 rustls 把它标成 deprecated（不含后量子密钥交换），功能不受
            // 影响；换 provider 需要对真实线路实测，两处要一起换。
            #[allow(deprecated)]
            let provider = rustls::crypto::ring::default_provider();
            let mut config = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
                .with_safe_default_protocol_versions()
                .expect("ring provider supports the default TLS versions")
                .with_root_certificates(roots)
                .with_no_client_auth();
            config.alpn_protocols = vec![b"http/1.1".to_vec()];
            Arc::new(config)
        })
        .clone()
}

/// 在一条已经建立好的（TLS）流上发一个 GET 并读回判定所需的部分。
async fn http_get<S>(
    stream: &mut S,
    host: &str,
    path: &str,
    user_agent: &str,
    max_bytes: usize,
) -> std::io::Result<HttpResponse>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let request = format!(
        "GET {path} HTTP/1.1\r\n\
         Host: {host}\r\n\
         User-Agent: {user_agent}\r\n\
         Accept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8\r\n\
         Accept-Language: en-US,en;q=0.9\r\n\
         Accept-Encoding: identity\r\n\
         Connection: close\r\n\
         \r\n"
    );
    stream.write_all(request.as_bytes()).await?;
    stream.flush().await?;

    let mut raw = Vec::with_capacity(8 * 1024);
    let mut chunk = [0u8; 4096];
    let mut header_end = None;
    let mut content_length: Option<usize> = None;
    // 只在放宽了上限的请求里找国家名；`scanned` 之前的部分已经找过。
    let wants_country = max_bytes > MAX_RESPONSE_BYTES;
    let mut scanned = 0usize;
    let mut marker_at: Option<usize> = None;
    loop {
        if let Some(end) = header_end {
            let body_len = raw.len() - end;
            if content_length.is_some_and(|expected| body_len >= expected) {
                break;
            }
            if wants_country && marker_at.is_none() {
                let from = scanned.max(end);
                if let Some(pos) = find_subslice(&raw[from..], COUNTRY_MARKER.as_bytes()) {
                    marker_at = Some(from + pos);
                }
                scanned = raw.len().saturating_sub(COUNTRY_MARKER.len());
            }
            if marker_at
                .is_some_and(|at| raw.len() >= at + COUNTRY_MARKER.len() + COUNTRY_TAIL_BYTES)
            {
                break;
            }
        }
        if raw.len() >= max_bytes {
            break;
        }
        let n = match stream.read(&mut chunk).await {
            Ok(0) => break,
            Ok(n) => n,
            // 对端不发 close_notify 就断开是常态；已经拿到响应头就不算失败。
            Err(e) if header_end.is_some() => {
                debug!(error = %e, "probe response ended abruptly after headers");
                break;
            }
            Err(e) => return Err(e),
        };
        raw.extend_from_slice(&chunk[..n]);
        if header_end.is_none() {
            if let Some(idx) = find_subslice(&raw, b"\r\n\r\n") {
                header_end = Some(idx + 4);
                content_length = header_value(&raw[..idx], "content-length")
                    .and_then(|value| value.parse().ok());
            }
        }
    }

    let header_end = header_end.ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "connection closed before a complete HTTP response header",
        )
    })?;
    let head = &raw[..header_end - 4];
    let status = parse_status(head).ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "malformed HTTP status line",
        )
    })?;
    let body = &raw[header_end..];
    let country = wants_country.then(|| parse_country(body)).flatten();
    // 判定只需要正文开头；放宽上限读进来的其余部分不保留。
    let body = &body[..body.len().min(MAX_RESPONSE_BYTES)];
    Ok(HttpResponse {
        status,
        location: header_value(head, "location"),
        country,
        body: String::from_utf8_lossy(body).into_owned(),
    })
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

fn parse_status(head: &[u8]) -> Option<u16> {
    let line = head.split(|b| *b == b'\n').next()?;
    let line = std::str::from_utf8(line).ok()?;
    let mut parts = line.split_ascii_whitespace();
    if !parts.next()?.starts_with("HTTP/") {
        return None;
    }
    parts.next()?.parse().ok()
}

/// 取响应头里某个字段的值（大小写不敏感，取第一次出现）。
fn header_value(head: &[u8], name: &str) -> Option<String> {
    let head = String::from_utf8_lossy(head);
    head.lines().skip(1).find_map(|line| {
        let (key, value) = line.split_once(':')?;
        key.trim()
            .eq_ignore_ascii_case(name)
            .then(|| value.trim().to_owned())
    })
}

/// 把 netstack 的 TCP 连接接成一个 `AsyncRead + AsyncWrite`，供 TLS 使用。
///
/// netstack 的连接只有 `async fn read / write`，没有 poll 风格接口。这里用一对
/// 内存管道加一个转发任务桥接；返回的句柄被 drop 时转发任务随之终止。
fn bridge(conn: NetstackTcpConnection) -> (tokio::io::DuplexStream, AbortOnDropHandle<()>) {
    let (local, remote) = tokio::io::duplex(16 * 1024);
    let (mut remote_r, mut remote_w) = tokio::io::split(remote);
    let conn = Arc::new(conn);
    let pump = tokio::spawn(async move {
        let upstream = conn.clone();
        let up = async move {
            let mut buf = vec![0u8; 8 * 1024];
            loop {
                match remote_r.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if upstream.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                }
            }
            upstream.shutdown();
        };
        let down = async move {
            let mut buf = vec![0u8; 8 * 1024];
            loop {
                match conn.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if remote_w.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                }
            }
            let _ = remote_w.shutdown().await;
        };
        tokio::join!(up, down);
    });
    (local, AbortOnDropHandle::new(pump))
}

/// 经 `dialer` 对 `addr` 做一次 HTTPS GET。
async fn fetch(
    dialer: &ProbeDialer,
    addr: SocketAddr,
    url: &ProbeUrl,
    path: &str,
    user_agent: &str,
    timeout: Duration,
) -> Result<HttpResponse, String> {
    let attempt = async {
        let conn = dialer.dial(addr).await.map_err(|e| e.to_string())?;
        let (stream, _pump) = bridge(conn);
        let server_name = rustls::pki_types::ServerName::try_from(url.host.clone())
            .map_err(|e| format!("invalid TLS server name: {e}"))?;
        let mut tls = tokio_rustls::TlsConnector::from(tls_config())
            .connect(server_name, stream)
            .await
            .map_err(|e| format!("TLS handshake failed: {e}"))?;
        // 只有 policies.google.com 需要往后读到国家名；其他页面照旧只读开头。
        let max_bytes = if url.host == "policies.google.com" {
            COUNTRY_SCAN_LIMIT
        } else {
            MAX_RESPONSE_BYTES
        };
        http_get(&mut tls, &url.host, path, user_agent, max_bytes)
            .await
            .map_err(|e| format!("HTTP exchange failed: {e}"))
    };
    tokio::time::timeout(timeout, attempt)
        .await
        .map_err(|_| format!("timed out after {timeout:?}"))?
}

/// 经 `family` 那一族的出口探测一次 `url`。`addr` 为 `None`（域名没有这一族的
/// 地址，或者隧道没有这一族的出口）时不探。
async fn probe(
    dialer: &ProbeDialer,
    url: &ProbeUrl,
    family: Family,
    addr: Option<SocketAddr>,
    cfg: &ReputationConfig,
) -> Option<(String, Verdict)> {
    let addr = addr?;
    let path = url.request_path();
    let verdict = match fetch(dialer, addr, url, &path, &cfg.user_agent, cfg.timeout).await {
        Ok(response) => {
            debug!(
                host = %url.host,
                path = %path,
                family = family.name(),
                status = response.status,
                location = response.location.as_deref().unwrap_or(""),
                "reputation probe response"
            );
            classify_for(&response, cfg)
        }
        Err(e) => Verdict::Inconclusive(e),
    };
    Some((format!("{} ({})", url.label(), family.name()), verdict))
}

/// 经 `dialer` 所绑定的那条隧道探测一遍全部 URL，对它的 IPv4 出口和 IPv6 出口
/// 分别给出判定。
pub async fn check(dialer: &ProbeDialer, resolver: &Resolver, cfg: &ReputationConfig) -> ExitCheck {
    let mut v4 = Vec::new();
    let mut v6 = Vec::new();
    for raw in &cfg.urls {
        let url = match ProbeUrl::parse(raw) {
            Ok(url) => url,
            Err(e) => {
                v4.push((raw.clone(), Verdict::Inconclusive(e.clone())));
                v6.push((raw.clone(), Verdict::Inconclusive(e)));
                continue;
            }
        };
        let addrs = match resolver.resolve_dual(&url.host, url.port).await {
            Ok(addrs) => addrs,
            Err(e) => {
                let verdict = Verdict::Inconclusive(format!("DNS 解析失败: {e}"));
                v4.push((url.label(), verdict.clone()));
                v6.push((url.label(), verdict));
                continue;
            }
        };
        // 每个地址族各探一个地址：v4 / v6 出口是两个不同的 IP。两族同时探——
        // 它们互不相干，而启动后的第一轮有新连接在等结果。
        let v4_addr = addrs.iter().copied().find(SocketAddr::is_ipv4);
        let v6_addr = addrs
            .iter()
            .copied()
            .find(SocketAddr::is_ipv6)
            .filter(|_| dialer.has_ipv6());
        let (on_v4, on_v6) = tokio::join!(
            probe(dialer, &url, Family::V4, v4_addr, cfg),
            probe(dialer, &url, Family::V6, v6_addr, cfg),
        );
        v4.extend(on_v4);
        v6.extend(on_v6);
    }
    ExitCheck {
        v4: combine(v4),
        v6: dialer.has_ipv6().then(|| combine(v6)),
    }
}

/// 出口的基本信息，来自 Cloudflare 的 `cdn-cgi/trace`。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ExitInfo {
    pub ip: Option<String>,
    pub colo: Option<String>,
    pub warp: Option<String>,
}

impl std::fmt::Display for ExitInfo {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{} (colo={}, warp={})",
            self.ip.as_deref().unwrap_or("unknown"),
            self.colo.as_deref().unwrap_or("?"),
            self.warp.as_deref().unwrap_or("?"),
        )
    }
}

fn parse_trace(body: &str) -> ExitInfo {
    let field = |name: &str| {
        body.lines().find_map(|line| {
            let (key, value) = line.split_once('=')?;
            (key.trim() == name).then(|| value.trim().to_owned())
        })
    };
    ExitInfo {
        ip: field("ip"),
        colo: field("colo"),
        warp: field("warp"),
    }
}

/// 查询 `dialer` 所绑定隧道的出口 IP（仅用于日志，失败时返回空信息）。
///
/// `in_use`：只用某一族时报告那一族的出口——日志里写一个没在用的 IP 只会误导。
/// 两族都用（`None`）时报告 IPv4 出口：各类 IP 库主要按 v4 地址说话。
pub async fn exit_info(
    dialer: &ProbeDialer,
    resolver: &Resolver,
    timeout: Duration,
    in_use: Option<Family>,
) -> ExitInfo {
    let url = ProbeUrl {
        host: "www.cloudflare.com".into(),
        port: 443,
        path: "/cdn-cgi/trace".into(),
    };
    let Ok(addrs) = resolver.resolve_dual(&url.host, url.port).await else {
        return ExitInfo::default();
    };
    let Some(addr) = trace_target(&addrs, in_use, dialer.has_ipv6()) else {
        return ExitInfo::default();
    };
    match fetch(dialer, addr, &url, &url.path, "warp-rust", timeout).await {
        Ok(response) if response.status == 200 => parse_trace(&response.body),
        Ok(response) => {
            debug!(status = response.status, "cdn-cgi/trace returned non-200");
            ExitInfo::default()
        }
        Err(e) => {
            debug!(error = %e, "cdn-cgi/trace lookup failed");
            ExitInfo::default()
        }
    }
}

/// 选一个地址去问出口 IP：优先 `in_use` 那一族，其次 IPv4，最后有什么用什么。
/// 隧道没有 IPv6 地址时不选 IPv6 地址。
fn trace_target(
    addrs: &[SocketAddr],
    in_use: Option<Family>,
    tunnel_has_ipv6: bool,
) -> Option<SocketAddr> {
    let reachable = |addr: &&SocketAddr| addr.is_ipv4() || tunnel_has_ipv6;
    let of = |family: Family| {
        addrs
            .iter()
            .filter(reachable)
            .find(|addr| Family::of(addr) == family)
            .copied()
    };
    in_use
        .and_then(of)
        .or_else(|| of(Family::V4))
        .or_else(|| addrs.iter().find(reachable).copied())
}

fn record(tunnel: &str, verdict: &Verdict) {
    let result = match verdict {
        Verdict::Clean => "clean",
        Verdict::Flagged(_) => "flagged",
        Verdict::ChinaRegion(_) => "cn_region",
        Verdict::Inconclusive(_) => "inconclusive",
    };
    counter!(M_REPUTATION_CHECK, "tunnel" => tunnel.to_owned(), "result" => result).increment(1);
}

/// 周期性探测 `slot` 这条隧道当前的出口；实际在用的那一族在最近 `confirm_window`
/// 之内有 `confirm_checks` 次有问题（被标记，或被当成中国大陆 IP）后通知它的
/// supervisor 换 IP，不要求连续（见 [`SightingWindow`]）。
///
/// 每条隧道是不同的账号、不同的出口 IP，所以各探各的：哪一条被拦就只换哪一条。
///
/// 这个任务只负责「发现」。新连接走哪一族由这条隧道的 `families` 根据每一轮的
/// 结果决定；要不要换、多久能换一次由 supervisor 决定——那里有冷却、每小时上限
/// 和地区止损，这里不必关心。
pub async fn monitor_loop(
    slot: Arc<TunnelSlot>,
    resolver: Arc<Resolver>,
    cfg: ReputationConfig,
    tx: mpsc::Sender<SupervisorEvent>,
    cancel: CancellationToken,
) {
    let families = slot.families.clone();
    let tunnel_label = slot.label().to_owned();
    let flagged_gauge = gauge!(M_REPUTATION_FLAGGED, "tunnel" => tunnel_label.clone());
    let cn_region_gauge = gauge!(M_REPUTATION_CN_REGION, "tunnel" => tunnel_label.clone());
    info!(
        interval = ?cfg.check_interval,
        confirm_checks = cfg.confirm_checks,
        confirm_window = ?cfg.confirm_window,
        detect_cn_region = cfg.detect_cn_region,
        family = ?families.mode(),
        urls = ?cfg.urls,
        "exit IP reputation monitor started"
    );
    // 第一次探测不等：隧道一通过健康探针就探。
    let mut delay = Duration::ZERO;
    let mut checked_once = false;
    let mut sightings = SightingWindow::new(cfg.confirm_window, cfg.confirm_checks);
    // 上一轮是不是有问题；探的是哪一个隧道代际。
    let mut troubled = false;
    let mut generation = None;
    // 上一次已经上报给 supervisor 的问题。同一个问题持续存在时只在第一次用 warn
    // 报告：之后每一轮「要不要换、为什么没换」由 supervisor 的日志说明。
    let mut reported: Option<ExitProblem> = None;
    loop {
        tokio::select! {
            biased;
            _ = cancel.cancelled() => {
                debug!("reputation monitor stopping");
                return;
            }
            _ = tokio::time::sleep(delay) => {}
        }
        delay = cfg.check_interval;

        // 隧道不健康时探测必然失败，结论也没有意义；恢复流程优先。
        let retry_delay = if checked_once {
            cfg.recheck_delay
        } else {
            STARTUP_POLL
        };
        if !slot.is_healthy() {
            delay = retry_delay;
            continue;
        }
        let Ok(dialer) = slot.tunnel.probe_dialer() else {
            delay = retry_delay;
            continue;
        };
        // 换过出口（换 IP，或者故障恢复时换了账号）：从头数。
        let current = slot.tunnel.generation_id();
        if generation != current {
            generation = current;
            sightings.clear();
            reported = None;
        }
        let observed_at = Instant::now();
        let exit = check(&dialer, &resolver, &cfg).await;
        checked_once = true;
        let seen = families.observe(&exit);
        debug!(
            ipv4 = ?exit.v4,
            ipv6 = ?exit.v6,
            policy = ?seen.policy,
            "exit IP reputation check"
        );
        record(&tunnel_label, &seen.verdict);
        let (problem, reason) = match seen.verdict {
            Verdict::Clean => {
                if std::mem::take(&mut troubled) {
                    info!(
                        recent_problems = sightings.count(observed_at),
                        confirm_checks = cfg.confirm_checks,
                        "exit IP passes the Google check again"
                    );
                }
                flagged_gauge.set(0.0);
                cn_region_gauge.set(0.0);
                continue;
            }
            Verdict::Inconclusive(reason) => {
                debug!(reason, "exit IP reputation check inconclusive");
                if seen.recheck_soon {
                    delay = cfg.recheck_delay;
                }
                continue;
            }
            Verdict::Flagged(reason) => (ExitProblem::Flagged, reason),
            Verdict::ChinaRegion(reason) => (ExitProblem::ChinaRegion, reason),
        };
        match problem {
            // 被拦截时请求到不了搜索那一步，地区是否正常这一轮看不出来，保持原值。
            ExitProblem::Flagged => flagged_gauge.set(1.0),
            ExitProblem::ChinaRegion => {
                flagged_gauge.set(0.0);
                cn_region_gauge.set(1.0);
            }
        }
        troubled = true;
        if !sightings.sighted(observed_at) {
            info!(
                reason,
                recent_problems = sightings.count(observed_at),
                confirm_checks = cfg.confirm_checks,
                "{}",
                problem.sighted()
            );
            delay = cfg.recheck_delay;
            continue;
        }
        if reported == Some(problem) {
            debug!(reason, "{}", problem.persisting());
        } else {
            warn!(reason, "{}", problem.confirmed());
        }
        reported = Some(problem);
        if tx
            .send(SupervisorEvent::ExitIpFlagged {
                problem,
                reason,
                observed_at,
            })
            .await
            .is_err()
        {
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn response(status: u16, location: Option<&str>, body: &str) -> HttpResponse {
        HttpResponse {
            status,
            location: location.map(str::to_owned),
            country: None,
            body: body.to_owned(),
        }
    }

    fn defaults() -> Vec<String> {
        crate::config::ReputationConfig::default().flag_countries
    }

    #[test]
    fn country_from_policies_page_is_flagged() {
        let page = b"<p><a href=\"#footnote-country-version\">Country version:</a> Russia</p><h2>";
        assert_eq!(parse_country(page).as_deref(), Some("Russia"));
        let mut r = response(200, None, "");
        r.country = parse_country(page);
        assert!(matches!(
            flagged_country(&r, &defaults()),
            Some(Verdict::Flagged(_))
        ));
        r.country = Some("iran".into());
        assert!(matches!(
            flagged_country(&r, &defaults()),
            Some(Verdict::Flagged(_))
        ));
        r.country = Some("China".into());
        assert!(
            matches!(
                flagged_country(&r, &defaults()),
                Some(Verdict::ChinaRegion(_))
            ),
            "判到中国是地区问题，不按被标记换号"
        );
    }

    #[test]
    fn china_country_follows_region_rules() {
        let mut cfg = ReputationConfig::default();
        let mut r = response(200, None, "");
        r.country = Some(" china ".into());
        assert!(matches!(classify_for(&r, &cfg), Verdict::ChinaRegion(_)));
        // 关掉地区检测时和 google.com.hk 跳转一样不算问题。
        cfg.detect_cn_region = false;
        assert_eq!(classify_for(&r, &cfg), Verdict::Clean);
        // 俄罗斯、伊朗仍然是被标记，照旧换号。
        r.country = Some("Russia".into());
        assert!(matches!(classify_for(&r, &cfg), Verdict::Flagged(_)));
    }

    #[test]
    fn other_countries_are_not_flagged() {
        for c in ["United States", "Germany", "Japan", "Hong Kong"] {
            let mut r = response(200, None, "");
            r.country = Some(c.into());
            assert_eq!(flagged_country(&r, &defaults()), None, "{c}");
        }
        let mut r = response(200, None, "");
        r.country = Some("Russia".into());
        assert_eq!(
            flagged_country(&r, &[]),
            None,
            "empty list disables the check"
        );
    }

    #[test]
    fn redirect_to_russian_or_iranian_google_is_flagged() {
        let ru = response(302, Some("https://www.google.ru/?gws_rd=cr"), "");
        assert!(matches!(
            flagged_country(&ru, &defaults()),
            Some(Verdict::Flagged(_))
        ));
        let ir = response(302, Some("https://www.google.co.ir/"), "");
        assert!(matches!(
            flagged_country(&ir, &defaults()),
            Some(Verdict::Flagged(_))
        ));
        let lookalike = response(302, Some("https://notgoogle.ru/"), "");
        assert_eq!(flagged_country(&lookalike, &defaults()), None);
        let de = response(302, Some("https://www.google.de/"), "");
        assert_eq!(flagged_country(&de, &defaults()), None);
    }

    #[test]
    fn parse_country_needs_marker_and_closing_tag() {
        assert_eq!(parse_country(b"no marker here"), None);
        assert_eq!(parse_country(b"Country version:</a> United States"), None);
        assert_eq!(parse_country(b"Country version:</a>   </p>"), None);
    }

    const SORRY_BODY: &str = "<html><body>Our systems have detected unusual traffic from your \
        computer network. This page checks to see if it's really you sending the requests, and \
        not a robot.<form id=\"captcha-form\" action=\"index\" method=\"post\"></form></body></html>";

    #[test]
    fn redirect_to_sorry_page_is_flagged() {
        let verdict = classify(&response(
            302,
            Some("https://www.google.com/sorry/index?continue=https://www.google.com/search%3Fq%3Dweather&q=EgQ"),
            "",
        ));
        assert!(matches!(verdict, Verdict::Flagged(_)), "{verdict:?}");
    }

    #[test]
    fn captcha_page_itself_is_flagged() {
        assert!(matches!(
            classify(&response(429, None, SORRY_BODY)),
            Verdict::Flagged(_)
        ));
        // 429 本身就足够，不依赖正文语言。
        assert!(matches!(
            classify(&response(
                429,
                None,
                "<html>我们的系统检测到异常流量</html>"
            )),
            Verdict::Flagged(_)
        ));
        assert!(matches!(
            classify(&response(403, None, SORRY_BODY)),
            Verdict::Flagged(_)
        ));
        assert!(matches!(
            classify(&response(503, None, SORRY_BODY)),
            Verdict::Flagged(_)
        ));
    }

    #[test]
    fn normal_responses_are_clean() {
        // 正常结果页。
        assert_eq!(
            classify(&response(200, None, "<div id=\"rso\">results</div>")),
            Verdict::Clean
        );
        // JS 墙：不是拦截。
        assert_eq!(
            classify(&response(
                200,
                None,
                "<meta content=\"0;url=/httpservice/retry/enablejs?sei=x\" http-equiv=\"refresh\">"
            )),
            Verdict::Clean
        );
        // 结果页的脚本里可能出现 /sorry/ 字样，不能因此误判。
        assert_eq!(
            classify(&response(
                200,
                None,
                "<script>var u='/sorry/index';var m='detected unusual traffic';</script>"
            )),
            Verdict::Clean
        );
        // 同意页、地区域名跳转。
        assert_eq!(
            classify(&response(
                302,
                Some("https://consent.google.com/ml?continue=https://www.google.com/search"),
                ""
            )),
            Verdict::Clean
        );
        assert_eq!(
            classify(&response(301, Some("https://www.google.de/search?q=x"), "")),
            Verdict::Clean
        );
    }

    /// Google 把出口当成中国大陆 IP 时的那一跳（俗称「送中」）。
    const HK_REDIRECT: &str =
        "https://www.google.com.hk/url?sa=p&hl=zh-CN&pref=hkredirect&pval=yes\
        &q=https://www.google.com.hk/search?q%3Dweather%26hl%3Den&ust=1765296000000000\
        &usg=AOvVaw0-example";

    #[test]
    fn redirect_to_hong_kong_or_cn_domain_is_china_region() {
        for location in [
            HK_REDIRECT,
            // 不带标记参数：只看主机名也够。
            "https://www.google.com.hk/search?q=weather&hl=en",
            "https://google.com.hk",
            "https://www.google.com.hk:443/",
            "http://www.google.cn/",
            "https://google.cn/search?q=x",
            "//www.google.com.hk/webhp",
            "HTTPS://WWW.GOOGLE.COM.HK/",
            // 标记参数出现在别的主机名上也算。
            "https://www.google.com/url?sa=p&pref=hkredirect&pval=yes&q=x",
        ] {
            for status in [301, 302, 307] {
                let verdict = classify(&response(status, Some(location), ""));
                assert!(
                    matches!(verdict, Verdict::ChinaRegion(_)),
                    "HTTP {status} -> {location:?} should be China region, got {verdict:?}"
                );
            }
        }
    }

    #[test]
    fn other_redirects_are_not_china_region() {
        for location in [
            // 其他国家 / 地区的域名。
            "https://www.google.de/search?q=x",
            "https://www.google.co.jp/",
            "https://www.google.com.tw/search?q=x",
            "https://www.google.com.sg/",
            "https://consent.google.com/ml?continue=https://www.google.com/search",
            // 只是长得像。
            "https://notgoogle.cn/",
            "https://www.google.cn.example.com/",
            "https://google.com.hk.example.net/search",
            // 域名出现在路径或查询串里，主机名并不是它。
            "https://www.google.com/search?q=google.com.hk",
            "https://www.google.com/url?q=https://www.google.cn/",
            // 相对跳转没有主机名。
            "/search?q=google.cn&gws_rd=ssl",
            "",
        ] {
            assert_eq!(
                classify(&response(302, Some(location), "")),
                Verdict::Clean,
                "{location:?}"
            );
        }
        // 没有 Location 头的 3xx。
        assert_eq!(classify(&response(302, None, "")), Verdict::Clean);
    }

    #[test]
    fn captcha_takes_precedence_over_china_region() {
        // 人机验证页挂在地区域名下时，先按被标记处理。
        let verdict = classify(&response(
            302,
            Some("https://www.google.com.hk/sorry/index?continue=https://www.google.com.hk/"),
            "",
        ));
        assert!(matches!(verdict, Verdict::Flagged(_)), "{verdict:?}");
    }

    #[test]
    fn china_region_reason_is_shortened_for_logs() {
        let Verdict::ChinaRegion(reason) = classify(&response(302, Some(HK_REDIRECT), "")) else {
            panic!("expected a China region verdict");
        };
        assert!(reason.starts_with("HTTP 302 跳转到 https://www.google.com.hk/url?"));
        assert!(reason.ends_with('…'), "{reason}");
        assert!(!reason.contains("usg="), "签名参数不该进日志：{reason}");

        assert_eq!(shorten("短文本", 120), "短文本");
        assert_eq!(shorten("abcdef", 6), "abcdef");
        assert_eq!(shorten("abcdefg", 6), "abcdef…");
        // 按字符而不是字节截断，多字节字符不会被切开。
        assert_eq!(shorten("中国大陆出口", 4), "中国大陆…");
    }

    #[test]
    fn china_region_detection_can_be_switched_off() {
        let redirect = response(302, Some(HK_REDIRECT), "");
        let mut cfg = ReputationConfig::default();
        assert!(cfg.detect_cn_region, "默认开启");
        assert!(matches!(
            classify_for(&redirect, &cfg),
            Verdict::ChinaRegion(_)
        ));

        cfg.detect_cn_region = false;
        assert_eq!(classify_for(&redirect, &cfg), Verdict::Clean);
        // 关掉地区检测不影响人机验证的判定。
        assert!(matches!(
            classify_for(&response(429, None, ""), &cfg),
            Verdict::Flagged(_)
        ));
        assert!(matches!(
            classify_for(
                &response(
                    302,
                    Some("https://www.google.com/sorry/index?continue=x"),
                    ""
                ),
                &cfg
            ),
            Verdict::Flagged(_)
        ));
    }

    #[test]
    fn ambiguous_responses_do_not_trigger_rotation() {
        for status in [403, 500, 502, 503] {
            let verdict = classify(&response(status, None, "<html>error</html>"));
            assert!(
                matches!(verdict, Verdict::Inconclusive(_)),
                "HTTP {status} without the block phrase must be inconclusive, got {verdict:?}"
            );
        }
    }

    #[test]
    fn combine_prefers_flagged_then_clean() {
        let flagged = || Verdict::Flagged("429".into());
        let unknown = || Verdict::Inconclusive("timeout".into());
        // v4 干净但 v6 被标记：客户端可能走 v6，所以整体算被标记。
        assert!(matches!(
            combine(vec![
                ("google (IPv4)".into(), Verdict::Clean),
                ("google (IPv6)".into(), flagged()),
            ]),
            Verdict::Flagged(reason) if reason.contains("IPv6")
        ));
        // 一个地址族探不通、另一个通过：算干净。
        assert_eq!(
            combine(vec![
                ("google (IPv4)".into(), Verdict::Clean),
                ("google (IPv6)".into(), unknown()),
            ]),
            Verdict::Clean
        );
        // 全都探不通：没有结论，不能触发换 IP。
        assert!(matches!(
            combine(vec![("google (IPv4)".into(), unknown())]),
            Verdict::Inconclusive(_)
        ));
        assert!(matches!(combine(Vec::new()), Verdict::Inconclusive(_)));
    }

    #[test]
    fn combine_ranks_china_region_between_flagged_and_clean() {
        let flagged = || Verdict::Flagged("429".into());
        let china = || Verdict::ChinaRegion("HTTP 302 跳转到 google.com.hk".into());
        let unknown = || Verdict::Inconclusive("timeout".into());
        // v4 正常但 v6 被当成中国大陆 IP（WARP 的 v6 出口更常见）：整体算中国大陆。
        assert!(matches!(
            combine(vec![
                ("google (IPv4)".into(), Verdict::Clean),
                ("google (IPv6)".into(), china()),
            ]),
            Verdict::ChinaRegion(reason) if reason.contains("IPv6") && !reason.contains("IPv4")
        ));
        // 一个地址族探不通：另一个的结论照样成立。
        assert!(matches!(
            combine(vec![
                ("google (IPv4)".into(), china()),
                ("google (IPv6)".into(), unknown()),
            ]),
            Verdict::ChinaRegion(_)
        ));
        // 同时有人机验证：先处理人机验证。
        assert!(matches!(
            combine(vec![
                ("google (IPv4)".into(), china()),
                ("google (IPv6)".into(), flagged()),
            ]),
            Verdict::Flagged(reason) if reason.contains("IPv6")
        ));
    }

    #[test]
    fn probe_url_parsing() {
        let url = ProbeUrl::parse("https://www.Google.com/search?q={q}&hl=en").unwrap();
        assert_eq!(url.host, "www.google.com");
        assert_eq!(url.port, 443);
        assert_eq!(url.path, "/search?q={q}&hl=en");
        let path = url.request_path();
        assert!(!path.contains("{q}"));
        assert!(path.starts_with("/search?q=") && path.ends_with("&hl=en"));

        let bare = ProbeUrl::parse("https://scholar.google.com").unwrap();
        assert_eq!((bare.port, bare.path.as_str()), (443, "/"));
        assert_eq!(bare.request_path(), "/");

        // 日志里的称呼带路径、不带查询串：默认的两个探测目标要能分得开。
        assert_eq!(url.label(), "www.google.com/search");
        assert_eq!(bare.label(), "scholar.google.com/");
        let labels: Vec<String> = ReputationConfig::default()
            .urls
            .iter()
            .map(|raw| ProbeUrl::parse(raw).unwrap().label())
            .collect();
        assert_eq!(
            labels,
            [
                "www.google.com/",
                "www.google.com/search",
                "policies.google.com/terms"
            ]
        );

        let custom = ProbeUrl::parse("https://example.com:8443/x").unwrap();
        assert_eq!(custom.port, 8443);

        for bad in [
            "http://www.google.com/",
            "www.google.com",
            "https:///search",
            "https://user@google.com/",
            "https://google.com:0/",
            "https://google.com:99999/",
            "https://goo gle.com/",
            "https://google.com/a b",
            "https://google.com/a\r\nX-Injected: 1",
        ] {
            assert!(ProbeUrl::parse(bad).is_err(), "{bad:?} should be rejected");
        }
    }

    /// 起一个只回固定响应的假服务器，验证 HTTP 客户端的收发与解析。
    async fn exchange(canned: &'static [u8]) -> (std::io::Result<HttpResponse>, String) {
        let (mut client, mut server) = tokio::io::duplex(64 * 1024);
        let server_task = tokio::spawn(async move {
            let mut request = Vec::new();
            let mut buf = [0u8; 1024];
            while find_subslice(&request, b"\r\n\r\n").is_none() {
                let n = server.read(&mut buf).await.unwrap();
                if n == 0 {
                    break;
                }
                request.extend_from_slice(&buf[..n]);
            }
            server.write_all(canned).await.unwrap();
            server.shutdown().await.unwrap();
            String::from_utf8(request).unwrap()
        });
        let result = http_get(
            &mut client,
            "www.google.com",
            "/search?q=weather",
            "test-agent",
            MAX_RESPONSE_BYTES,
        )
        .await;
        (result, server_task.await.unwrap())
    }

    #[tokio::test]
    async fn http_client_sends_browser_like_request_and_parses_redirect() {
        let (result, request) = exchange(
            b"HTTP/1.1 302 Found\r\nlocation: https://www.google.com/sorry/index?continue=x\r\n\
              Content-Length: 0\r\n\r\n",
        )
        .await;
        let response = result.unwrap();
        assert_eq!(response.status, 302);
        assert_eq!(
            response.location.as_deref(),
            Some("https://www.google.com/sorry/index?continue=x")
        );
        assert!(matches!(classify(&response), Verdict::Flagged(_)));

        assert!(request.starts_with("GET /search?q=weather HTTP/1.1\r\n"));
        assert!(request.contains("\r\nHost: www.google.com\r\n"));
        assert!(request.contains("\r\nUser-Agent: test-agent\r\n"));
        assert!(request.contains("\r\nAccept-Encoding: identity\r\n"));
        assert!(request.contains("\r\nConnection: close\r\n"));
    }

    #[tokio::test]
    async fn http_client_reports_the_hong_kong_redirect() {
        let (result, _) = exchange(
            b"HTTP/1.1 302 Found\r\n\
              Location: https://www.google.com.hk/url?sa=p&hl=zh-CN&pref=hkredirect&pval=yes&q=https://www.google.com.hk/search?q%3Dweather\r\n\
              Content-Type: text/html; charset=UTF-8\r\nContent-Length: 0\r\n\r\n",
        )
        .await;
        let response = result.unwrap();
        assert_eq!(response.status, 302);
        assert!(matches!(classify(&response), Verdict::ChinaRegion(_)));
    }

    #[tokio::test]
    async fn http_client_reads_body_until_close() {
        let (result, _) = exchange(
            b"HTTP/1.1 429 Too Many Requests\r\nContent-Type: text/html\r\n\r\n\
              <html>Our systems have detected unusual traffic from your computer network.</html>",
        )
        .await;
        let response = result.unwrap();
        assert_eq!(response.status, 429);
        assert!(response.body.contains(BLOCK_PHRASE));
        assert!(matches!(classify(&response), Verdict::Flagged(_)));
    }

    #[tokio::test]
    async fn http_client_rejects_garbage() {
        let (result, _) = exchange(b"not http at all\r\n\r\n").await;
        assert!(result.is_err());
        let (result, _) = exchange(b"HTTP/1.1 200 OK\r\nContent-Le").await;
        assert!(result.is_err(), "truncated header must not parse");
    }

    /// 日志里报告的出口 IP 要是实际在用的那一族的。
    #[test]
    fn exit_ip_lookup_targets_the_family_in_use() {
        let v4: SocketAddr = "104.16.1.1:443".parse().unwrap();
        let v6: SocketAddr = "[2606:4700::1]:443".parse().unwrap();
        let both = [v6, v4];

        assert_eq!(
            trace_target(&both, None, true),
            Some(v4),
            "两族都用时报 IPv4"
        );
        assert_eq!(trace_target(&both, Some(Family::V4), true), Some(v4));
        assert_eq!(trace_target(&both, Some(Family::V6), true), Some(v6));
        assert_eq!(
            trace_target(&both, Some(Family::V6), false),
            Some(v4),
            "隧道没有 IPv6 地址时问不到 IPv6 出口"
        );
        assert_eq!(trace_target(&[v6], None, true), Some(v6));
        assert_eq!(trace_target(&[v6], None, false), None);
        assert_eq!(trace_target(&[], Some(Family::V6), true), None);
    }

    #[test]
    fn trace_output_is_parsed() {
        let info = parse_trace(
            "fl=123f45\nh=www.cloudflare.com\nip=104.28.200.10\nts=1700000000.123\n\
             visit_scheme=https\nuag=warp-rust\ncolo=LAX\nloc=US\ntls=TLSv1.3\nwarp=on\n",
        );
        assert_eq!(info.ip.as_deref(), Some("104.28.200.10"));
        assert_eq!(info.colo.as_deref(), Some("LAX"));
        assert_eq!(info.warp.as_deref(), Some("on"));
        assert_eq!(info.to_string(), "104.28.200.10 (colo=LAX, warp=on)");
        assert_eq!(parse_trace("").to_string(), "unknown (colo=?, warp=?)");
    }

    /// 数的是窗口内的次数，不要求连续；够了之后不清零，直到换了出口。
    #[test]
    fn sightings_count_within_the_window_without_being_consecutive() {
        let minutes = |n: u64| Duration::from_secs(n * 60);
        let t0 = Instant::now();
        let mut window = SightingWindow::new(minutes(30), 2);
        assert!(!window.sighted(t0));
        // 中间正常几次不影响（正常的探测根本不进窗口）。
        assert!(window.sighted(t0 + minutes(25)));
        assert!(window.sighted(t0 + minutes(40)), "没换成时下一次直接再申请");

        // 隔得太远的两次不算。
        assert!(!window.sighted(t0 + minutes(80)));
        assert_eq!(window.count(t0 + minutes(80)), 1);
        assert!(!window.sighted(t0 + minutes(120)));

        window.clear();
        assert_eq!(window.count(t0 + minutes(120)), 0);
        // `confirm_checks = 1`：一次就换。
        assert!(SightingWindow::new(minutes(30), 1).sighted(t0));
    }

    /// 候选测几遍，每一族取最差的一次。
    #[test]
    fn repeated_checks_keep_the_worst_verdict_of_each_family() {
        let china = || Verdict::ChinaRegion("China".into());
        let captcha = || Verdict::Flagged("sorry".into());
        let first = ExitCheck {
            v4: Verdict::Clean,
            v6: Some(Verdict::Clean),
        };
        let second = ExitCheck {
            v4: china(),
            v6: Some(Verdict::Clean),
        };
        let third = ExitCheck {
            v4: captcha(),
            v6: Some(Verdict::Inconclusive("timeout".into())),
        };
        assert_eq!(first.clone().worst(second.clone()), second);
        assert_eq!(
            first.worst(second).worst(third),
            ExitCheck {
                v4: china(),
                v6: Some(Verdict::Inconclusive("timeout".into())),
            }
        );
    }
}

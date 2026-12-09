//! 出口 IP 信誉监测：发现 WARP 出口 IP 被 Google 当成「异常流量」时通知
//! supervisor 换 IP。
//!
//! # 为什么需要主动探测
//!
//! 本程序是 SOCKS5 代理，转发的是 TLS 密文，看不到 Google 回给客户端的内容——
//! 「客户端被要求做人机验证」这件事在代理这一层没有任何可观测的信号。唯一的
//! 办法是自己经同一个出口去问一次 Google。
//!
//! # 判定依据
//!
//! Google 拦截一个 IP 时的 HTTP 行为很稳定：搜索请求被 `302` 到
//! `/sorry/index?continue=...`，该页面本身返回 `429`，正文里有
//! "Our systems have detected unusual traffic from your computer network"。
//! 判定只看**状态码和跳转地址**，外加正文里那句完整的提示语：
//!
//! - 跳转到 `/sorry/` → 被标记；
//! - 状态码 `429` → 被标记；
//! - `403` / `503` 且正文里出现那句提示语 → 被标记；
//! - `200`、跳转到别处（同意页、地区域名）→ 干净；
//! - 其余（连不上、TLS 失败、超时、5xx）→ **无法判断**，不当作被标记。
//!
//! 不能只在正文里找 `/sorry/` 之类的片段：正常的结果页脚本里也会出现这些
//! 字符串。「无法判断」不触发换 IP 这一点同样重要——否则 Google 自己的一次
//! 抖动，或者隧道短暂不通，都会白白消耗一个新账户。
//!
//! IPv4 和 IPv6 出口是两个不同的地址，会被分别标记，所以两个地址族各探一次。

use crate::config::ReputationConfig;
use crate::dns::Resolver;
use crate::supervisor::SupervisorEvent;
use crate::tunnel::{ProbeDialer, Tunnel};
use metrics::{counter, gauge};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;
use tokio_util::task::AbortOnDropHandle;
use tracing::{debug, info, warn};
use wireguard_netstack::TcpConnection as NetstackTcpConnection;

/// 探测结果计数，带 `result` 标签：`clean` / `flagged` / `inconclusive`。
pub const M_REPUTATION_CHECK: &str = "warp_rust_reputation_check_total";
/// 当前出口 IP 是否被标记（1 = 被标记）。
pub const M_REPUTATION_FLAGGED: &str = "warp_rust_reputation_flagged";

/// 读响应时最多保留这么多字节。拦截页只有几 KB；正常结果页可能有几百 KB，
/// 但判定只需要状态行、响应头和正文开头。
const MAX_RESPONSE_BYTES: usize = 64 * 1024;

/// Google 拦截页正文里的提示语（取其中最稳定的一段）。
const BLOCK_PHRASE: &str = "detected unusual traffic";

/// 监测任务启动后先等这么久再做第一次探测，让隧道和 DNS 先稳定下来。
const STARTUP_DELAY: Duration = Duration::from_secs(20);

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
    /// 没能得到结论；附带原因。
    Inconclusive(String),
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
        } else {
            // 同意页（consent.google.com）、地区域名跳转等都不是拦截。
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

/// 汇总多次探测：任何一次被标记即被标记；否则只要有一次通过就算干净。
pub fn combine(verdicts: Vec<(String, Verdict)>) -> Verdict {
    let mut flagged = Vec::new();
    let mut inconclusive = Vec::new();
    let mut clean = 0usize;
    for (probe, verdict) in verdicts {
        match verdict {
            Verdict::Clean => clean += 1,
            Verdict::Flagged(reason) => flagged.push(format!("{probe}: {reason}")),
            Verdict::Inconclusive(reason) => inconclusive.push(format!("{probe}: {reason}")),
        }
    }
    if !flagged.is_empty() {
        Verdict::Flagged(flagged.join("; "))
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
    loop {
        if let Some(end) = header_end {
            let body_len = raw.len() - end;
            if content_length.is_some_and(|expected| body_len >= expected) {
                break;
            }
        }
        if raw.len() >= MAX_RESPONSE_BYTES {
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
    Ok(HttpResponse {
        status,
        location: header_value(head, "location"),
        body: String::from_utf8_lossy(&raw[header_end..]).into_owned(),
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
        http_get(&mut tls, &url.host, path, user_agent)
            .await
            .map_err(|e| format!("HTTP exchange failed: {e}"))
    };
    tokio::time::timeout(timeout, attempt)
        .await
        .map_err(|_| format!("timed out after {timeout:?}"))?
}

/// 经 `dialer` 所绑定的那条隧道探测一遍全部 URL，给出对它出口的判定。
pub async fn check(dialer: &ProbeDialer, resolver: &Resolver, cfg: &ReputationConfig) -> Verdict {
    let mut verdicts = Vec::new();
    for raw in &cfg.urls {
        let url = match ProbeUrl::parse(raw) {
            Ok(url) => url,
            Err(e) => {
                verdicts.push((raw.clone(), Verdict::Inconclusive(e)));
                continue;
            }
        };
        let addrs = match resolver.resolve_dual(&url.host, url.port).await {
            Ok(addrs) => addrs,
            Err(e) => {
                verdicts.push((
                    url.host.clone(),
                    Verdict::Inconclusive(format!("DNS 解析失败: {e}")),
                ));
                continue;
            }
        };
        // 每个地址族各探一个地址：v4 / v6 出口是两个不同的 IP。
        let v4 = addrs.iter().copied().find(SocketAddr::is_ipv4);
        let v6 = addrs
            .iter()
            .copied()
            .find(SocketAddr::is_ipv6)
            .filter(|_| dialer.has_ipv6());
        for addr in [v4, v6].into_iter().flatten() {
            let family = if addr.is_ipv4() { "IPv4" } else { "IPv6" };
            let path = url.request_path();
            let verdict = match fetch(dialer, addr, &url, &path, &cfg.user_agent, cfg.timeout).await
            {
                Ok(response) => {
                    debug!(
                        host = %url.host,
                        family,
                        status = response.status,
                        location = response.location.as_deref().unwrap_or(""),
                        "reputation probe response"
                    );
                    classify(&response)
                }
                Err(e) => Verdict::Inconclusive(e),
            };
            verdicts.push((format!("{} ({family})", url.host), verdict));
        }
    }
    combine(verdicts)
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
pub async fn exit_info(dialer: &ProbeDialer, resolver: &Resolver, timeout: Duration) -> ExitInfo {
    let url = ProbeUrl {
        host: "www.cloudflare.com".into(),
        port: 443,
        path: "/cdn-cgi/trace".into(),
    };
    let Ok(addrs) = resolver.resolve_dual(&url.host, url.port).await else {
        return ExitInfo::default();
    };
    // 优先报告 IPv4 出口：Google 的拦截和各类 IP 库主要按 v4 地址说话。
    let Some(addr) = addrs
        .iter()
        .copied()
        .find(SocketAddr::is_ipv4)
        .or_else(|| addrs.first().copied())
    else {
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

fn record(verdict: &Verdict) {
    let result = match verdict {
        Verdict::Clean => "clean",
        Verdict::Flagged(_) => "flagged",
        Verdict::Inconclusive(_) => "inconclusive",
    };
    counter!(M_REPUTATION_CHECK, "result" => result).increment(1);
}

/// 周期性探测当前出口；连续 `confirm_checks` 次被标记后通知 supervisor 换 IP。
///
/// 这个任务只负责「发现」。要不要换、多久能换一次由 supervisor 决定——那里有
/// 冷却与每小时上限，这里不必关心。
pub async fn monitor_loop(
    tunnel: Arc<Tunnel>,
    resolver: Arc<Resolver>,
    cfg: ReputationConfig,
    healthy: Arc<AtomicBool>,
    tx: mpsc::Sender<SupervisorEvent>,
    cancel: CancellationToken,
) {
    info!(
        interval = ?cfg.check_interval,
        confirm_checks = cfg.confirm_checks,
        urls = ?cfg.urls,
        "exit IP reputation monitor started"
    );
    let mut delay = STARTUP_DELAY.min(cfg.check_interval);
    let mut streak = 0u32;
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
        if !healthy.load(Ordering::Acquire) {
            delay = cfg.recheck_delay;
            continue;
        }
        let Ok(dialer) = tunnel.probe_dialer() else {
            delay = cfg.recheck_delay;
            continue;
        };
        let observed_at = std::time::Instant::now();
        let verdict = check(&dialer, &resolver, &cfg).await;
        record(&verdict);
        match verdict {
            Verdict::Clean => {
                if streak > 0 {
                    info!("exit IP no longer flagged by Google");
                }
                streak = 0;
                gauge!(M_REPUTATION_FLAGGED).set(0.0);
            }
            Verdict::Inconclusive(reason) => {
                debug!(reason, "exit IP reputation check inconclusive");
            }
            Verdict::Flagged(reason) => {
                streak += 1;
                gauge!(M_REPUTATION_FLAGGED).set(1.0);
                if streak < cfg.confirm_checks {
                    info!(
                        reason,
                        streak,
                        confirm_checks = cfg.confirm_checks,
                        "Google 拦截了当前出口 IP，稍后复核"
                    );
                    delay = cfg.recheck_delay;
                    continue;
                }
                warn!(reason, "Google 判定当前出口 IP 为异常流量，申请更换出口 IP");
                streak = 0;
                if tx
                    .send(SupervisorEvent::ExitIpFlagged {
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
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn response(status: u16, location: Option<&str>, body: &str) -> HttpResponse {
        HttpResponse {
            status,
            location: location.map(str::to_owned),
            body: body.to_owned(),
        }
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
}

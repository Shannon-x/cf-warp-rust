//! DNS 解析层。统一服务 SOCKS5 CONNECT（Domain ATYP）与 UDP ASSOCIATE。
//!
//! v0.2.1 起：
//! - 双栈解析：并发查 A 和 AAAA 记录，返回 v6 优先的 SocketAddr 列表
//! - 缓存按 (host, type) 分槽，v4/v6 独立 TTL
//! - 兼容旧 API：`resolve_v4` 保留作为快速 v4-only 通道（DNS、单栈调用）
//!
//! 两种 mode：
//! - `System`：走宿主 `tokio::net::lookup_host`（默认）；省心但 DNS 报文泄漏
//! - `Tunnel`：隧道内 UDP 拨 `[1.1.1.1:53, 1.0.0.1:53]`，手写 DNS wire format
//!
//! # 「查询失败」和「没有记录」是两回事（v0.7.0）
//!
//! 现场一台机器的本机 DNS 服务一阵一阵超时、最忙时拒绝新查询，24 小时里有两千
//! 多个连接因为「域名解析不出地址」失败。本机 DNS 坏了不是这里能修的，但此前
//! 的实现把它放大了：
//!
//! - **只问一处**。`System` 模式下本机 DNS 不回答，请求就失败——而隧道明明是
//!   通的，经它问 1.1.1.1 只要几十毫秒。
//! - **失败被当成「没有这个域名」缓存 5 秒**。一次超时之后，同一个域名 5 秒内
//!   的请求连查都不查，直接失败。
//! - **已经知道的地址用不上**。缓存 60 秒过期，过期后查询失败就没有地址可用，
//!   哪怕一分钟前刚解析出来过。
//! - `System` 模式下一次解析调两次 `getaddrinfo`（A、AAAA 各一次，每次它自己
//!   又各查一遍两种记录），本机 DNS 收到的查询量是需要的两倍。
//!
//! 现在一次查询的结论分三种（[`Answer`]）：有记录、服务器明确回答没有、没有
//! 得到回答。只有前两种是结论；第三种的处理是：
//!
//! 1. **换一条路再问**（`[dns] fallback`，默认开）：`System` 失败、或者 1 秒
//!    还没回答，就同时经隧道去问 `servers`，谁先给出明确的回答用谁的。只有这
//!    一个方向：`Tunnel` 模式不会回头问本机 DNS（选它就是为了域名不出现在本机
//!    DNS 的查询里）。隧道内查询 0.4 秒没有回答就向下一个服务器（多条隧道时也
//!    换一条隧道）再发一次，丢一个包不至于整次失败，也不用等满超时。
//! 2. **沿用刚过期的结果**（`stale_ttl`，默认 1 小时）：两条路都问不到，而这个
//!    域名不久前解析出来过，就继续用那一份地址。
//! 3. 都不行才失败，并且只缓存 `failure_ttl`（默认 1 秒），不是 5 秒。服务器
//!    明确回答「没有」的仍然缓存 `negative_ttl`。
//!
//! 另外，某一族的查询失败不等于目标没有那一族的地址：[`Resolved`] 把这一点
//! 交给调用方，选定了「只用 IPv6」时不会因为 AAAA 查询超时就改走 IPv4。

use crate::config::{DnsConfig, DnsMode};
use crate::error::{Error, Result};
use crate::metrics::{
    M_DNS_CACHE_HIT, M_DNS_FALLBACK, M_DNS_LOOKUP_FAILED, M_DNS_NEGATIVE_CACHE_HIT, M_DNS_QUERY,
    M_DNS_QUERY_FAIL, M_DNS_SINGLEFLIGHT_DEDUP, M_DNS_STALE_SERVED,
};
use crate::pool::TunnelPool;
use metrics::counter;
use parking_lot::Mutex;
use std::collections::HashMap;
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::pin::Pin;
use std::sync::Arc;
use std::task::Poll;
use std::time::{Duration, Instant};
use tokio::net::lookup_host;
use tokio::sync::watch;
use tracing::{debug, trace};

type RecordSet = Arc<Vec<IpAddr>>;

/// 一次查询（一个名字、一种记录）的结论。
#[derive(Debug, Clone)]
enum Answer {
    /// 有记录。
    Records(RecordSet),
    /// 服务器明确回答了：这个名字没有这一类记录（名字不存在，或者存在但没有
    /// 这类记录）。
    Empty,
    /// 没有得到回答：超时、服务器报错、网络不通。**不说明**这个名字没有记录。
    Failed,
}

impl Answer {
    fn records(&self) -> Option<&RecordSet> {
        match self {
            Self::Records(records) => Some(records),
            Self::Empty | Self::Failed => None,
        }
    }

    fn is_failed(&self) -> bool {
        matches!(self, Self::Failed)
    }
}

/// 一次双栈解析的结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Resolved {
    /// 候选地址，IPv6 在前、两族交错。非空。
    pub addrs: Vec<SocketAddr>,
    /// A 记录的查询没有得到回答：不知道目标有没有 IPv4 地址。
    pub v4_unknown: bool,
    /// AAAA 记录的查询没有得到回答：不知道目标有没有 IPv6 地址。
    pub v6_unknown: bool,
}

impl Resolved {
    /// 不需要查询就知道的地址（客户端直接给了 IP）。
    pub fn known(addrs: Vec<SocketAddr>) -> Self {
        Self {
            addrs,
            v4_unknown: false,
            v6_unknown: false,
        }
    }
}

/// 缓存项：同一类型的一次查询结论。
#[derive(Clone)]
struct CacheEntry {
    answer: Answer,
    /// 在这之前直接用，不再查询。
    expires: Instant,
    /// 有记录的条目过期之后还留到这个时刻：重新查询而查询失败时拿它顶上。
    /// 其余条目和 `expires` 相同。
    stale_until: Instant,
}

/// `in_flight` map value：leader 派生出的 Receiver 模板，waiter clone 后独立 await。
type SingleflightSlot = watch::Receiver<Option<Answer>>;

/// 一条查询路径。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Source {
    /// 本机的解析器（`getaddrinfo`）。
    System,
    /// 经隧道问 `[dns] servers`。
    Tunnel,
}

/// 解析器实例,跨 SOCKS5 连接 / UDP 会话共享（`Arc<Resolver>`）。
pub struct Resolver {
    mode: DnsMode,
    servers: Vec<SocketAddr>,
    timeout: Duration,
    cache_ttl: Duration,
    negative_ttl: Duration,
    failure_ttl: Duration,
    stale_ttl: Duration,
    /// 主路径问不到时是否换另一条路径再问。
    fallback: bool,
    max_cache_entries: usize,
    /// 隧道内 DNS 走哪条隧道由池子现挑（见 [`TunnelPool::dns_tunnel`]）。
    pool: Option<Arc<TunnelPool>>,
    /// 缓存按 (host, qtype) 分键。qtype=1 (A) / 28 (AAAA)
    cache: Mutex<HashMap<(String, u16), CacheEntry>>,
    /// Singleflight 去重：同一 (host, qtype) 的并发查询共用一次实际 DNS 请求。
    /// `qtype = 0`（[`QTYPE_BOTH`]）是 `System` 路径上「一次 `getaddrinfo` 查两种
    /// 记录」的那一次调用。
    ///
    /// map value 是 leader 持有的 `watch::Sender` 派生出的 `Receiver` 模板，**仅**
    /// 供 waiter clone 出独立 Receiver 使用；leader 自己另持 owned Sender 发布结果，
    /// 永远不从 map 回读 Receiver。watch 的 `wait_for` 保证：即使 leader 在 waiter
    /// clone Receiver *之前* 就 send，新 Receiver 仍能立刻读到当前值——这从根本上
    /// 消除了旧 `Arc<Notify>` 方案的丢通知窗口（`notify_waiters` 不保留 permit）。
    ///
    /// 持锁原则：**绝不**跨 await 持有此 Mutex（parking_lot 不可重入，跨 await
    /// 会死锁/阻塞 executor）。只在短临界区里 get/insert/remove，然后释放再 await。
    in_flight: Mutex<HashMap<(String, u16), SingleflightSlot>>,
    /// 测试 hook：若 Some，主路径走这个 mock，不再调用真实 DNS。
    #[cfg(test)]
    mock: Option<Arc<tests::MockBackend>>,
    /// 测试 hook：另一条路径（后备）走这个 mock。
    #[cfg(test)]
    mock_fallback: Option<Arc<tests::MockBackend>>,
}

const QTYPE_A: u16 = 1;
const QTYPE_AAAA: u16 = 28;
/// 不是真的记录类型：`System` 路径上两种记录一起查的那一次调用，只用作
/// singleflight 的键。
const QTYPE_BOTH: u16 = 0;

/// 隧道内查询：第一次发出去这么久还没有回答，就再问一次（换下一个服务器，
/// 多条隧道时也换一条隧道）。之后每次间隔加倍，到 [`TUNNEL_DNS_MAX_GAP`] 为止。
const TUNNEL_DNS_FIRST_RETRY: Duration = Duration::from_millis(400);
/// 隧道内查询两次之间最长隔多久。
const TUNNEL_DNS_MAX_GAP: Duration = Duration::from_secs(1);
/// 隧道内一次查询最多发几次。
const TUNNEL_DNS_MAX_TRIES: usize = 6;
/// 主路径最多等这么久没有回答，就同时去问另一条路径。
const FALLBACK_AFTER: Duration = Duration::from_secs(1);
/// 沿用过期结果期间，至少隔这么久才再去查一次。
const STALE_RETRY_MIN: Duration = Duration::from_secs(1);

impl Resolver {
    pub fn new(cfg: &DnsConfig, pool: Arc<TunnelPool>) -> Self {
        Self {
            mode: cfg.mode,
            servers: cfg.servers.clone(),
            timeout: cfg.timeout,
            cache_ttl: cfg.cache_ttl,
            negative_ttl: cfg.negative_ttl,
            failure_ttl: cfg.failure_ttl,
            stale_ttl: cfg.stale_ttl,
            fallback: cfg.fallback,
            max_cache_entries: cfg.max_cache_entries,
            pool: Some(pool),
            cache: Mutex::new(HashMap::new()),
            in_flight: Mutex::new(HashMap::new()),
            #[cfg(test)]
            mock: None,
            #[cfg(test)]
            mock_fallback: None,
        }
    }

    /// 仅 v4 解析；保留作为快速通道（DNS server 拨号等本身要 v4）。
    #[cfg(test)]
    pub async fn resolve_v4(&self, host: &str, port: u16) -> Result<SocketAddrV4> {
        if let Ok(ip) = host.parse::<Ipv4Addr>() {
            return Ok(SocketAddrV4::new(ip, port));
        }
        let key = host.to_ascii_lowercase();
        let answer = match self.lookup_cache(&key, QTYPE_A) {
            Some(answer) => {
                counter!(M_DNS_CACHE_HIT).increment(1);
                if answer.records().is_none() {
                    counter!(M_DNS_NEGATIVE_CACHE_HIT).increment(1);
                }
                answer
            }
            None => {
                counter!(M_DNS_QUERY).increment(1);
                // singleflight：并发同一 host 的 A 查询合并
                self.query_record_dedup(&key, QTYPE_A).await
            }
        };
        match answer {
            Answer::Records(records) => records
                .iter()
                .find_map(|ip| match ip {
                    IpAddr::V4(v4) => Some(SocketAddrV4::new(*v4, port)),
                    IpAddr::V6(_) => None,
                })
                .ok_or_else(|| Error::DnsNoIpv4(host.to_owned())),
            Answer::Empty => Err(Error::DnsNoIpv4(host.to_owned())),
            Answer::Failed => Err(Error::DnsLookupFailed(host.to_owned())),
        }
    }

    /// 双栈解析，只要地址。见 [`Self::resolve`]。
    pub async fn resolve_dual(&self, host: &str, port: u16) -> Result<Vec<SocketAddr>> {
        Ok(self.resolve(host, port).await?.addrs)
    }

    /// 双栈解析。返回候选 `SocketAddr` 列表（v6 排前面），以及哪一族的查询没有
    /// 得到回答。列表非空保证至少一条；一个地址都没有 → Err：两族都明确没有
    /// 记录是 [`Error::DnsNoIpv4`]，有一族没问到是 [`Error::DnsLookupFailed`]。
    ///
    /// - 若 A、AAAA 两个槽都命中缓存 → 不再发起任何 DNS 查询。
    /// - 若只有一个槽命中 → 只查缺失那一边。
    /// - 同一 (host, qtype) 并发请求会被 singleflight 合并成一次。
    pub async fn resolve(&self, host: &str, port: u16) -> Result<Resolved> {
        // 直接字面 IP：原样返回
        if let Ok(ip) = host.parse::<IpAddr>() {
            return Ok(Resolved::known(vec![SocketAddr::new(ip, port)]));
        }

        let key = host.to_ascii_lowercase();
        let cached_v4 = self.lookup_cache(&key, QTYPE_A);
        let cached_v6 = self.lookup_cache(&key, QTYPE_AAAA);

        match (&cached_v4, &cached_v6) {
            // 两个槽都有缓存 entry（无论正负）→ 完全跳过查询
            (Some(v4), Some(v6)) => {
                counter!(M_DNS_CACHE_HIT).increment(1);
                if v4.records().is_none() && v6.records().is_none() {
                    counter!(M_DNS_NEGATIVE_CACHE_HIT).increment(1);
                }
            }
            _ => counter!(M_DNS_QUERY).increment(1),
        }

        // 对每一侧：若已缓存 → 用缓存；否则发起 singleflight 查询
        let v4_fut = async {
            match cached_v4 {
                Some(answer) => answer,
                None => self.query_record_dedup(&key, QTYPE_A).await,
            }
        };
        let v6_fut = async {
            match cached_v6 {
                Some(answer) => answer,
                None => self.query_record_dedup(&key, QTYPE_AAAA).await,
            }
        };
        let (v4, v6) = tokio::join!(v4_fut, v6_fut);
        merge_dual(v6, v4, port, host)
    }

    /// 缓存里还没过期的结论；没有（或者过期了）返回 `None`。
    ///
    /// 过期的「有记录」条目先不删：接下来的查询要是失败了，[`Self::settle`] 会
    /// 拿它顶上。
    fn lookup_cache(&self, host: &str, qtype: u16) -> Option<Answer> {
        let mut cache = self.cache.lock();
        let k = (host.to_owned(), qtype);
        let now = Instant::now();
        let entry = cache.get(&k)?;
        if entry.expires > now {
            return Some(entry.answer.clone());
        }
        if entry.stale_until <= now {
            cache.remove(&k);
        }
        None
    }

    /// 把一次查询的结论记进缓存，返回实际交给调用方的结论：查询失败而缓存里
    /// 有刚过期的记录时，交回去的是那一份记录。
    ///
    /// 有记录缓存 `cache_ttl`，服务器明确回答没有缓存 `negative_ttl`，查询失败
    /// 只缓存 `failure_ttl`。缓存有硬上限，随机域名不能无界占内存。
    fn settle(&self, host: &str, qtype: u16, answer: Answer) -> Answer {
        let now = Instant::now();
        let key = (host.to_owned(), qtype);
        let mut cache = self.cache.lock();
        let (ttl, stale) = match &answer {
            Answer::Records(_) => (self.cache_ttl, self.stale_ttl),
            Answer::Empty => (self.negative_ttl, Duration::ZERO),
            Answer::Failed => {
                if let Some(entry) = cache.get_mut(&key) {
                    if entry.answer.records().is_some() && entry.stale_until > now {
                        counter!(M_DNS_STALE_SERVED).increment(1);
                        debug!(host, qtype, "DNS lookup failed; reusing the expired answer");
                        // 这段时间内直接用它，不再每个请求都去查一次。
                        entry.expires =
                            (now + self.failure_ttl.max(STALE_RETRY_MIN)).min(entry.stale_until);
                        return entry.answer.clone();
                    }
                }
                if self.failure_ttl.is_zero() {
                    cache.remove(&key);
                    return answer;
                }
                (self.failure_ttl, Duration::ZERO)
            }
        };
        // 不在每次写入时 retain/min_by_key 全表扫描：随机域名攻击会把
        // 其放大成 O(max_cache_entries) CPU。过期项在 lookup 时惰性删除；
        // 达到硬上限后 O(1) 淘汰一个现有键。
        if cache.len() >= self.max_cache_entries && !cache.contains_key(&key) {
            if let Some(victim) = cache.keys().next().cloned() {
                cache.remove(&victim);
            }
        }
        cache.insert(
            key,
            CacheEntry {
                answer: answer.clone(),
                expires: now + ttl,
                stale_until: now + ttl + stale,
            },
        );
        answer
    }

    /// 查一条记录并记进缓存；同一 (host, qtype) 的并发请求合并成一次实际查询。
    async fn query_record_dedup(&self, host: &str, qtype: u16) -> Answer {
        self.singleflight((host.to_owned(), qtype), || async {
            let answer = self.query_record(host, qtype).await;
            self.settle(host, qtype, answer)
        })
        .await
    }

    /// Singleflight：同一个 `key` 的并发调用只执行一次 `run`，其余的等它的结果。
    ///
    /// 协议（watch::channel 版，消除旧 `Notify` 实现的丢通知 race）：
    /// 1. 进来短锁查 `in_flight`：若已有 entry → waiter，clone Receiver 模板，**释放锁**
    ///    后 `rx.wait_for(|v| v.is_some()).await`。watch 语义保证：sender 提前 send
    ///    也能被刚 clone 出来的新 Receiver 立刻读到，不会丢醒。
    /// 2. 否则 → leader：构造 `watch::channel(None)`，把 Receiver 模板插入 in_flight，
    ///    自己持 owned Sender，**释放锁**执行 `run`。
    /// 3. leader 完成：`tx.send(Some(answer))` → 短锁 remove in_flight。send 必然
    ///    成功（map 里仍持一份 Receiver 模板）。
    /// 4. 退化路径：sender 异常 drop（leader 被取消或 panic）→ waiter `wait_for`
    ///    返回 `Err(_)` → 自己执行一次 `run`，绝不死等。
    ///
    /// 关键：`watch::Ref` 借用了 channel 的 RwLock，是 `!Send`；跨 `.await` 持有
    /// 会让整个 future 变 `!Send` → `tokio::spawn` 失败编译。所以 waiter 路径在
    /// `wait_for().await` 拿到 guard 后**立刻**clone + drop guard，再做后续匹配。
    async fn singleflight<Fut>(&self, key: (String, u16), run: impl FnOnce() -> Fut) -> Answer
    where
        Fut: Future<Output = Answer>,
    {
        // 角色 enum 定义为函数局部：依赖 watch 通道类型，无外部使用者。
        enum Role {
            Leader(watch::Sender<Option<Answer>>),
            Waiter(SingleflightSlot),
        }

        // 阶段 1：短锁，决定角色
        let role = {
            let mut g = self.in_flight.lock();
            if let Some(rx) = g.get(&key) {
                Role::Waiter(rx.clone())
            } else {
                let (tx, rx) = watch::channel::<Option<Answer>>(None);
                g.insert(key.clone(), rx);
                Role::Leader(tx)
            }
        };

        match role {
            Role::Waiter(mut rx) => {
                counter!(M_DNS_SINGLEFLIGHT_DEDUP).increment(1);
                // 先把结果从 guard 抽出（clone 一份），block 结束时 guard 销毁，
                // 之后才 await 别的——避免任何 Ref 跨 await。
                let published: Option<Answer> = {
                    match rx.wait_for(|v| v.is_some()).await {
                        Ok(guard) => guard.clone(),
                        // leader 没发布就退出了（被取消或 panic）
                        Err(_closed) => None,
                    }
                };
                match published {
                    Some(answer) => answer,
                    None => run().await,
                }
            }
            Role::Leader(tx) => {
                // RAII：无论 leader 正常完成，还是 future 在下面的 await 处被取消
                // （调用方 drop），都要把本 key 从 in_flight 移除——否则残留一条
                // Receiver 模板，后续同 key 请求会误判为 waiter 去等一个永不再
                // send 的 channel（虽能因 sender drop 而兜底自查，但白等一轮）。
                struct InFlightGuard<'a> {
                    map: &'a Mutex<HashMap<(String, u16), SingleflightSlot>>,
                    key: &'a (String, u16),
                }
                impl Drop for InFlightGuard<'_> {
                    fn drop(&mut self) {
                        self.map.lock().remove(self.key);
                    }
                }
                let _slot_guard = InFlightGuard {
                    map: &self.in_flight,
                    key: &key,
                };

                let answer = run().await;
                // send 失败仅当所有 Receiver 都 drop——in_flight map 还持有一份
                // Receiver 模板（`_slot_guard` 在本函数返回时才 remove），所以 send 必然成功。
                let _ = tx.send(Some(answer.clone()));
                answer
            }
        }
    }

    /// 本机 DNS 问不到时能不能改经隧道问。
    ///
    /// 只有这一个方向：`mode = "tunnel"` 是为了不让域名出现在本机 DNS 的查询
    /// 里才选的，隧道里问不到也不会回头去问本机 DNS。
    fn fallback_available(&self) -> bool {
        #[cfg(test)]
        if self.mock.is_some() {
            return self.mock_fallback.is_some();
        }
        self.fallback && self.mode == DnsMode::System && !self.servers.is_empty()
    }

    /// 内部：查指定 qtype 的完整记录集，不经过缓存。本机 DNS 问不到时改经隧道
    /// 问（见模块文档）。
    async fn query_record(&self, host: &str, qtype: u16) -> Answer {
        let primary = match self.mode {
            DnsMode::System => Source::System,
            DnsMode::Tunnel => Source::Tunnel,
        };
        let answer = if self.fallback_available() {
            let (answer, from_fallback) = hedged(
                self.query_source(primary, host, qtype),
                || self.query_source(Source::Tunnel, host, qtype),
                FALLBACK_AFTER.min(self.timeout),
            )
            .await;
            if from_fallback && !answer.is_failed() {
                counter!(M_DNS_FALLBACK).increment(1);
                debug!(
                    host,
                    qtype, "DNS answered through the tunnel instead of the system resolver"
                );
            }
            answer
        } else {
            self.query_source(primary, host, qtype).await
        };
        match &answer {
            Answer::Records(_) => {}
            // 兼容：这个计数一直包括「没有这条记录」。
            Answer::Empty => counter!(M_DNS_QUERY_FAIL).increment(1),
            Answer::Failed => {
                counter!(M_DNS_QUERY_FAIL).increment(1);
                counter!(M_DNS_LOOKUP_FAILED).increment(1);
            }
        }
        answer
    }

    async fn query_source(&self, source: Source, host: &str, qtype: u16) -> Answer {
        #[cfg(test)]
        if let Some(primary) = &self.mock {
            let primary_source = match self.mode {
                DnsMode::System => Source::System,
                DnsMode::Tunnel => Source::Tunnel,
            };
            let mock = if source == primary_source {
                primary
            } else {
                self.mock_fallback.as_ref().expect("fallback mock")
            };
            return mock.query(host, qtype).await;
        }
        match source {
            Source::System => self.resolve_system(host, qtype).await,
            Source::Tunnel => self.resolve_tunnel(host, qtype).await,
        }
    }

    /// 本机解析器。`getaddrinfo` 一次把两种记录都查了，所以 A 和 AAAA 两边共用
    /// 同一次调用，各取各的那一族。
    async fn resolve_system(&self, host: &str, qtype: u16) -> Answer {
        let both = self
            .singleflight((host.to_owned(), QTYPE_BOTH), || {
                system_lookup(host, self.timeout, self.fallback_available())
            })
            .await;
        match both {
            Answer::Records(all) => {
                let wanted: Vec<IpAddr> = all
                    .iter()
                    .filter(|ip| match qtype {
                        QTYPE_A => ip.is_ipv4(),
                        _ => ip.is_ipv6(),
                    })
                    .copied()
                    .collect();
                if wanted.is_empty() {
                    // 调用成功、只是没有这一族：名字存在，但没有这类记录。
                    Answer::Empty
                } else {
                    Answer::Records(Arc::new(wanted))
                }
            }
            other => other,
        }
    }

    /// 经隧道问 `servers`（见 [`ask_staggered`]）。
    async fn resolve_tunnel(&self, host: &str, qtype: u16) -> Answer {
        ask_staggered(&self.servers, self.timeout, |server, wait| async move {
            let result = self.query_one(host, server, qtype, wait).await;
            match &result {
                Ok(records) if records.is_empty() => {
                    debug!(host, %server, qtype, "tunnel DNS: no such record");
                }
                Ok(records) => {
                    debug!(host, count = records.len(), %server, qtype, "tunnel DNS resolved");
                }
                Err(e) => {
                    debug!(host, %server, qtype, error = %e, "tunnel DNS query got no answer");
                }
            }
            result
        })
        .await
    }

    /// 向一个服务器问一次。`Ok(空)` = 服务器明确回答没有这条记录。
    async fn query_one(
        &self,
        host: &str,
        server: SocketAddr,
        qtype: u16,
        wait: Duration,
    ) -> Result<Vec<IpAddr>> {
        let tunnel = self
            .pool
            .as_ref()
            .ok_or(Error::TunnelNotReady)?
            .dns_tunnel();
        let sock = if server.is_ipv6() {
            tunnel
                .bind_udp_v6()?
                .ok_or_else(|| Error::other("DNS server is IPv6 but tunnel has no IPv6 route"))?
        } else {
            tunnel.bind_udp()?
        };
        let id = rand::random::<u16>();
        let query = build_dns_query(host, qtype, id)?;
        sock.send_to(&query, server).await?;
        let mut buf = vec![0u8; 1500];
        let deadline = tokio::time::Instant::now() + wait;
        loop {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                return Err(Error::other(format!("DNS query to {server} timed out")));
            }
            let (n, src) = sock.recv_from(&mut buf, remaining).await?;
            // 每次查询都有独立本地端口，但仍要忽略伪造/迟到的无关包，
            // 避免攻击者用一个错误数据报立即中断正在进行的合法查询。
            if src != server {
                debug!(expected = %server, actual = %src, "ignoring DNS reply from unexpected source");
                continue;
            }
            if n < 2 || u16::from_be_bytes([buf[0], buf[1]]) != id {
                debug!(%server, "ignoring DNS reply with unexpected transaction ID");
                continue;
            }
            return parse_dns_answers(&buf[..n], qtype, id);
        }
    }
}

/// 向 `servers` 发同一个查询，总共最多等 `timeout`。
///
/// 隧道里丢一个 UDP 包很平常。所以不是「问一个、等到超时、再问下一个」：第一次
/// 发出去 [`TUNNEL_DNS_FIRST_RETRY`] 还没有回答，就向下一个服务器再发一次，
/// **前面那次继续等着**，之后间隔加倍、最长 1 秒（默认 3 秒超时下是第 0、0.4、
/// 1.2、2.2 秒各发一次）。哪一次先得到明确的回答就用哪一次的；某一次出了错（服务器报错、
/// 隧道没有 IPv6 路由之类）而又没有别的在等，立刻发下一次。
///
/// `ask(server, wait)` 问一次：`Ok(空)` = 服务器明确回答没有这条记录。
async fn ask_staggered<F, Fut>(servers: &[SocketAddr], timeout: Duration, mut ask: F) -> Answer
where
    F: FnMut(SocketAddr, Duration) -> Fut,
    Fut: Future<Output = Result<Vec<IpAddr>>>,
{
    let deadline = tokio::time::Instant::now() + timeout;
    let mut waiting: Vec<Pin<Box<Fut>>> = Vec::new();
    let mut sent = 0usize;
    let mut next_send = tokio::time::Instant::now();
    let mut gap = TUNNEL_DNS_FIRST_RETRY;
    loop {
        let may_send = !servers.is_empty() && sent < TUNNEL_DNS_MAX_TRIES && next_send < deadline;
        if waiting.is_empty() && !may_send {
            return Answer::Failed;
        }
        tokio::select! {
            biased;
            result = first_finished(&mut waiting), if !waiting.is_empty() => match result {
                Ok(records) if records.is_empty() => return Answer::Empty,
                Ok(records) => return Answer::Records(Arc::new(records)),
                Err(_) => {
                    if waiting.is_empty() {
                        next_send = tokio::time::Instant::now();
                    }
                }
            },
            () = tokio::time::sleep_until(next_send), if may_send => {
                let server = servers[sent % servers.len()];
                let now = tokio::time::Instant::now();
                waiting.push(Box::pin(ask(server, deadline.saturating_duration_since(now))));
                sent += 1;
                next_send = now + gap;
                gap = (gap * 2).min(TUNNEL_DNS_MAX_GAP);
            }
            () = tokio::time::sleep_until(deadline) => return Answer::Failed,
        }
    }
}

/// `waiting` 里最先完成的那一个的结果；完成的那个从列表里拿掉。
async fn first_finished<Fut: Future>(waiting: &mut Vec<Pin<Box<Fut>>>) -> Fut::Output {
    std::future::poll_fn(|cx| {
        for i in 0..waiting.len() {
            if let Poll::Ready(output) = waiting[i].as_mut().poll(cx) {
                drop(waiting.swap_remove(i));
                return Poll::Ready(output);
            }
        }
        Poll::Pending
    })
    .await
}

/// 调一次本机解析器，两种记录一起查。
///
/// `second_opinion`：有没有另一条路径可以求证。有的话，「可能是没有这个名字」
/// （见 [`SystemError::Unclear`]）按没有得到回答处理，交给另一条路径下结论。
async fn system_lookup(host: &str, timeout: Duration, second_opinion: bool) -> Answer {
    let lookup = lookup_host(format!("{host}:0"));
    match tokio::time::timeout(timeout, lookup).await {
        Err(_elapsed) => {
            debug!(host, ?timeout, "system DNS lookup timed out");
            Answer::Failed
        }
        Ok(Err(e)) => match classify_system_error(&e) {
            SystemError::NoSuchName => {
                debug!(host, error = %e, "system DNS: no such name");
                Answer::Empty
            }
            SystemError::Unclear if !second_opinion => {
                debug!(host, error = %e, "system DNS: no such name (unconfirmed)");
                Answer::Empty
            }
            SystemError::Unclear | SystemError::NoAnswer => {
                debug!(host, error = %e, "system DNS lookup failed");
                Answer::Failed
            }
        },
        Ok(Ok(addrs)) => {
            let mut records: Vec<IpAddr> = Vec::new();
            for addr in addrs {
                if !records.contains(&addr.ip()) {
                    records.push(addr.ip());
                }
            }
            if records.is_empty() {
                Answer::Empty
            } else {
                Answer::Records(Arc::new(records))
            }
        }
    }
}

/// 本机解析器报的错说明了什么。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SystemError {
    /// 服务器明确回答了没有这个名字（或者没有地址记录）。
    NoSuchName,
    /// 报的是「没有这个名字」，但这个 libc 在别的情况下也这么报，信不得：
    /// glibc 在 DNS 服务器**拒绝查询**（REFUSED）、查询发不出去时报的同样是
    /// `Name or service not known`；macOS 几乎什么失败都报 `nodename nor
    /// servname provided, or not known`。
    Unclear,
    /// 没有得到回答：超时、服务器报错。
    NoAnswer,
}

/// `getaddrinfo` 的错误码到了这里只剩一段文字，各个 libc 的说法不一样。认不出
/// 来的一律当作「没有得到回答」：代价只是多经后备路径问一次，由那边下结论。
///
/// musl（Linux 发布包）只在服务器回答 NXDOMAIN 时才报 `Name does not resolve`：
/// 超时、SERVFAIL 是 `Try again`，REFUSED 的回答它直接忽略、等到超时。
fn classify_system_error(error: &std::io::Error) -> SystemError {
    // Windows：WSAHOST_NOT_FOUND / WSANO_DATA。
    if matches!(error.raw_os_error(), Some(11001 | 11004)) && cfg!(windows) {
        return SystemError::NoSuchName;
    }
    let text = error.to_string();
    let says = |phrases: &[&str]| phrases.iter().any(|phrase| text.contains(phrase));
    if says(&[
        // musl
        "Name does not resolve",
        "Name has no usable address",
        // glibc：至少有一个服务器回答了「名字存在，没有这类记录」
        "No address associated with hostname",
        // macOS / BSD
        "No address associated with nodename",
    ]) {
        SystemError::NoSuchName
    } else if says(&[
        // glibc
        "Name or service not known",
        // macOS / BSD
        "nodename nor servname provided, or not known",
    ]) {
        SystemError::Unclear
    } else {
        SystemError::NoAnswer
    }
}

/// 先问 `primary`；它没问到、或者过了 `hedge_after` 还没回答，就同时问
/// `secondary`。返回值的第二项：回答是不是来自 `secondary`。
///
/// - 谁先查到记录用谁的。
/// - `primary` 明确回答「没有」就是结论。
/// - `secondary` 先回答「没有」时还要等 `primary`：两边看到的可能不一样（只有
///   本机 DNS 认识的内部域名），以配置里选的那一边为准；它也没问到才采用
///   「没有」。
/// - 两边都没问到才算失败。
async fn hedged<P, S>(
    primary: P,
    secondary: impl FnOnce() -> S,
    hedge_after: Duration,
) -> (Answer, bool)
where
    P: Future<Output = Answer>,
    S: Future<Output = Answer>,
{
    tokio::pin!(primary);
    let primary_failed = tokio::select! {
        biased;
        answer = &mut primary => {
            if !answer.is_failed() {
                return (answer, false);
            }
            true
        }
        _ = tokio::time::sleep(hedge_after) => false,
    };
    let secondary = secondary();
    if primary_failed {
        return (secondary.await, true);
    }
    // 两边都在等：先到的明确回答胜出；先到的是失败就等另一边。
    tokio::pin!(secondary);
    tokio::select! {
        answer = &mut primary => {
            if answer.is_failed() {
                (secondary.await, true)
            } else {
                (answer, false)
            }
        }
        answer = &mut secondary => match answer {
            Answer::Records(_) => (answer, true),
            Answer::Failed => (primary.await, false),
            Answer::Empty => match primary.await {
                Answer::Failed => (Answer::Empty, true),
                definite => (definite, false),
            },
        },
    }
}

/// 把两族的查询结论合并为 happy-eyeballs 顺序：v6 在前 → v4 在后。
fn merge_dual(v6: Answer, v4: Answer, port: u16, host: &str) -> Result<Resolved> {
    let none = || Arc::new(Vec::new());
    let v6_records = v6.records().cloned().unwrap_or_else(none);
    let v4_records = v4.records().cloned().unwrap_or_else(none);
    let mut out = Vec::with_capacity(v6_records.len() + v4_records.len());
    let mut v6_iter = v6_records.iter().filter_map(|ip| match ip {
        IpAddr::V6(ip) => Some(*ip),
        IpAddr::V4(_) => None,
    });
    let mut v4_iter = v4_records.iter().filter_map(|ip| match ip {
        IpAddr::V4(ip) => Some(*ip),
        IpAddr::V6(_) => None,
    });
    loop {
        let next_v6 = v6_iter.next();
        let next_v4 = v4_iter.next();
        if next_v6.is_none() && next_v4.is_none() {
            break;
        }
        if let Some(ip) = next_v6 {
            out.push(SocketAddr::V6(SocketAddrV6::new(ip, port, 0, 0)));
        }
        if let Some(ip) = next_v4 {
            out.push(SocketAddr::V4(SocketAddrV4::new(ip, port)));
        }
    }
    if out.is_empty() {
        // 有一族没问到：不能说这个域名没有地址。
        return Err(if v4.is_failed() || v6.is_failed() {
            Error::DnsLookupFailed(host.to_owned())
        } else {
            Error::DnsNoIpv4(host.to_owned())
        });
    }
    trace!(host, candidates = ?out, "dual resolve result");
    Ok(Resolved {
        addrs: out,
        v4_unknown: v4.is_failed(),
        v6_unknown: v6.is_failed(),
    })
}

// ── DNS wire format ─────────────────────────────────────────────────────────

fn build_dns_query(host: &str, qtype: u16, id: u16) -> Result<Vec<u8>> {
    let host = host.strip_suffix('.').unwrap_or(host);
    if host.is_empty() || !host.is_ascii() {
        return Err(Error::other("DNS host must be non-empty ASCII/punycode"));
    }
    let mut buf = Vec::with_capacity(64);
    buf.extend_from_slice(&id.to_be_bytes());
    buf.extend_from_slice(&0x0100u16.to_be_bytes()); // 标准查询 + 递归
    buf.extend_from_slice(&1u16.to_be_bytes()); // qd
    buf.extend_from_slice(&0u16.to_be_bytes()); // an
    buf.extend_from_slice(&0u16.to_be_bytes()); // ns
    buf.extend_from_slice(&0u16.to_be_bytes()); // ar
    for label in host.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(Error::other(format!(
                "invalid DNS label length in host {host:?}"
            )));
        }
        let b = label.as_bytes();
        buf.push(b.len() as u8);
        buf.extend_from_slice(b);
        if buf.len().saturating_sub(12) + 1 > 255 {
            return Err(Error::other("DNS name exceeds 255 wire bytes"));
        }
    }
    buf.push(0);
    buf.extend_from_slice(&qtype.to_be_bytes()); // qtype = A or AAAA
    buf.extend_from_slice(&1u16.to_be_bytes()); // IN
    Ok(buf)
}

/// 解析一个 DNS 应答里 `qtype` 类型的记录。
///
/// `Ok(空)`：服务器明确回答了没有——名字不存在（NXDOMAIN），或者存在但没有这类
/// 记录。其余的问题（服务器报错、截断、格式不对）是 `Err`：没有得到回答。
fn parse_dns_answers(reply: &[u8], qtype: u16, expected_id: u16) -> Result<Vec<IpAddr>> {
    if reply.len() < 12 {
        return Err(Error::other("DNS reply too short"));
    }
    let id = u16::from_be_bytes([reply[0], reply[1]]);
    if id != expected_id {
        return Err(Error::other("DNS transaction ID mismatch"));
    }
    let flags = u16::from_be_bytes([reply[2], reply[3]]);
    if flags & 0x8000 == 0 {
        return Err(Error::other("DNS packet is not a response"));
    }
    if flags & 0x0200 != 0 {
        return Err(Error::other("truncated DNS UDP response"));
    }
    let rcode = flags & 0x000f;
    // 3 = NXDOMAIN：这个名字不存在，是一个明确的回答。
    if rcode == 3 {
        return Ok(Vec::new());
    }
    if rcode != 0 {
        return Err(Error::other(format!("DNS response error rcode={rcode}")));
    }
    let qd = u16::from_be_bytes([reply[4], reply[5]]) as usize;
    let an = u16::from_be_bytes([reply[6], reply[7]]) as usize;
    let mut records = Vec::new();
    let mut off = 12;
    for _ in 0..qd {
        off = skip_name(reply, off)?;
        off = off
            .checked_add(4)
            .ok_or_else(|| Error::other("DNS truncated"))?;
    }
    for _ in 0..an {
        off = skip_name(reply, off)?;
        let header_end = off
            .checked_add(10)
            .ok_or_else(|| Error::other("DNS answer offset overflow"))?;
        if header_end > reply.len() {
            return Err(Error::other("DNS answer truncated"));
        }
        let rtype = u16::from_be_bytes([reply[off], reply[off + 1]]);
        let class = u16::from_be_bytes([reply[off + 2], reply[off + 3]]);
        let rdlen = u16::from_be_bytes([reply[off + 8], reply[off + 9]]) as usize;
        off = header_end;
        let rdata_end = off
            .checked_add(rdlen)
            .ok_or_else(|| Error::other("DNS rdata offset overflow"))?;
        if rdata_end > reply.len() {
            return Err(Error::other("DNS rdata truncated"));
        }
        if class == 1 && rtype == qtype {
            match (qtype, rdlen) {
                (QTYPE_A, 4) => {
                    let ip = IpAddr::V4(Ipv4Addr::new(
                        reply[off],
                        reply[off + 1],
                        reply[off + 2],
                        reply[off + 3],
                    ));
                    if !records.contains(&ip) {
                        records.push(ip);
                    }
                }
                (QTYPE_AAAA, 16) => {
                    let mut o = [0u8; 16];
                    o.copy_from_slice(&reply[off..off + 16]);
                    let ip = IpAddr::V6(Ipv6Addr::from(o));
                    if !records.contains(&ip) {
                        records.push(ip);
                    }
                }
                _ => {}
            }
        }
        off = rdata_end;
    }
    // 没有这类记录（应答里一条都没有，或者只有 CNAME）：同样是明确的回答。
    Ok(records)
}

#[cfg(test)]
fn parse_dns_answer(reply: &[u8], qtype: u16) -> Result<IpAddr> {
    parse_dns_answers(reply, qtype, 0x1234)?
        .into_iter()
        .next()
        .ok_or_else(|| Error::other("DNS reply contains no usable answer"))
}

fn skip_name(buf: &[u8], mut off: usize) -> Result<usize> {
    loop {
        if off >= buf.len() {
            return Err(Error::other("DNS name out of bounds"));
        }
        let b = buf[off];
        if b == 0 {
            return Ok(off + 1);
        }
        if b & 0xc0 == 0xc0 {
            let end = off
                .checked_add(2)
                .ok_or_else(|| Error::other("DNS compression pointer overflow"))?;
            if end > buf.len() {
                return Err(Error::other("DNS compression pointer truncated"));
            }
            return Ok(end);
        }
        if b & 0xc0 != 0 {
            return Err(Error::other("invalid DNS label tag"));
        }
        off = off
            .checked_add(1 + b as usize)
            .ok_or_else(|| Error::other("DNS name offset overflow"))?;
    }
}

#[cfg(test)]
impl Resolver {
    /// 仅供测试：构造一个不依赖 Tunnel、走 mock backend 的 Resolver。没有后备
    /// 路径；查询失败缓存 `negative_ttl`，不沿用过期结果。
    pub(crate) fn new_for_test(
        cache_ttl: Duration,
        negative_ttl: Duration,
        mock: Arc<tests::MockBackend>,
    ) -> Self {
        Self {
            mode: DnsMode::System,
            servers: vec![],
            timeout: Duration::from_secs(1),
            cache_ttl,
            negative_ttl,
            failure_ttl: negative_ttl,
            stale_ttl: Duration::ZERO,
            fallback: false,
            max_cache_entries: 4096,
            pool: None,
            cache: Mutex::new(HashMap::new()),
            in_flight: Mutex::new(HashMap::new()),
            mock: Some(mock),
            mock_fallback: None,
        }
    }

    /// 仅供测试：主路径走 `primary`，后备路径走 `fallback`。
    pub(crate) fn with_fallback_for_test(
        primary: Arc<tests::MockBackend>,
        fallback: Arc<tests::MockBackend>,
    ) -> Self {
        let mut resolver =
            Self::new_for_test(Duration::from_secs(60), Duration::from_secs(5), primary);
        resolver.fallback = true;
        resolver.mock_fallback = Some(fallback);
        resolver
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    type MockAnswers = HashMap<(String, u16), std::result::Result<Vec<IpAddr>, String>>;

    /// 测试用 DNS backend：可记录调用次数、注入固定结果、延迟。
    pub(crate) struct MockBackend {
        pub call_count: AtomicUsize,
        pub delay: Duration,
        /// (host, qtype) → 结果。缺失则返回 NXDOMAIN 风格 Err。
        pub answers: parking_lot::Mutex<MockAnswers>,
    }

    impl MockBackend {
        pub fn new(delay: Duration) -> Arc<Self> {
            Arc::new(Self {
                call_count: AtomicUsize::new(0),
                delay,
                answers: parking_lot::Mutex::new(HashMap::new()),
            })
        }

        pub fn set(&self, host: &str, qtype: u16, ip: IpAddr) {
            self.answers
                .lock()
                .insert((host.to_owned(), qtype), Ok(vec![ip]));
        }

        pub fn set_many(&self, host: &str, qtype: u16, records: Vec<IpAddr>) {
            self.answers
                .lock()
                .insert((host.to_owned(), qtype), Ok(records));
        }

        /// 让这个 (host, qtype) 的查询失败（超时之类，不是「没有记录」）。
        pub fn fail(&self, host: &str, qtype: u16) {
            self.answers
                .lock()
                .insert((host.to_owned(), qtype), Err("injected failure".to_owned()));
        }

        /// 缺失的 (host, qtype) 是「服务器明确回答没有」；注入的 Err 是查询失败。
        pub(super) async fn query(&self, host: &str, qtype: u16) -> Answer {
            self.call_count.fetch_add(1, Ordering::SeqCst);
            if !self.delay.is_zero() {
                tokio::time::sleep(self.delay).await;
            }
            let ans = self.answers.lock().get(&(host.to_owned(), qtype)).cloned();
            match ans {
                Some(Ok(records)) => Answer::Records(Arc::new(records)),
                Some(Err(_)) => Answer::Failed,
                None => Answer::Empty,
            }
        }
    }

    #[tokio::test]
    async fn resolve_dual_dedups_concurrent_queries() {
        // 100 个并发对同一 host 的 resolve_dual：底层 query_record 每个 qtype 只能被调一次。
        let mock = MockBackend::new(Duration::from_millis(50));
        mock.set(
            "example.com",
            QTYPE_A,
            IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4)),
        );
        mock.set(
            "example.com",
            QTYPE_AAAA,
            IpAddr::V6(Ipv6Addr::from([
                0x26, 0x06, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1,
            ])),
        );
        let resolver = Arc::new(Resolver::new_for_test(
            Duration::from_secs(60),
            Duration::from_secs(5),
            mock.clone(),
        ));

        let mut handles = Vec::new();
        for _ in 0..100 {
            let r = resolver.clone();
            handles.push(tokio::spawn(async move {
                r.resolve_dual("example.com", 443).await
            }));
        }
        for h in handles {
            let res = h.await.unwrap().expect("resolve should succeed");
            assert!(!res.is_empty());
        }
        // 100 个并发 × 2 个 qtype = 最多 200 次调用；singleflight 应该把它合并到 2 次。
        // 允许 race（第一个进入临界区前，可能少数同时插入）但绝不能 > 4。
        let calls = mock.call_count.load(Ordering::SeqCst);
        assert!(
            calls <= 4,
            "expected singleflight to merge to ~2 calls, got {calls}"
        );
        // 严格断言下界：至少有 1 次 A + 1 次 AAAA
        assert!(
            calls >= 2,
            "expected at least 2 calls (A + AAAA), got {calls}"
        );
    }

    #[tokio::test]
    async fn resolve_dual_preserves_all_addresses_and_interleaves_families() {
        let mock = MockBackend::new(Duration::ZERO);
        let v4a = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
        let v4b = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2));
        let v6a = IpAddr::V6("2001:db8::1".parse().unwrap());
        let v6b = IpAddr::V6("2001:db8::2".parse().unwrap());
        mock.set_many("many.test", QTYPE_A, vec![v4a, v4b]);
        mock.set_many("many.test", QTYPE_AAAA, vec![v6a, v6b]);
        let resolver =
            Resolver::new_for_test(Duration::from_secs(60), Duration::from_secs(5), mock);

        let got = resolver.resolve_dual("many.test", 443).await.unwrap();
        let got_ips: Vec<_> = got.into_iter().map(|addr| addr.ip()).collect();
        assert_eq!(got_ips, vec![v6a, v4a, v6b, v4b]);
    }

    #[test]
    fn dns_cache_has_a_hard_entry_limit() {
        let mock = MockBackend::new(Duration::ZERO);
        let mut resolver =
            Resolver::new_for_test(Duration::from_secs(60), Duration::from_secs(5), mock);
        resolver.max_cache_entries = 2;
        for idx in 0..10 {
            resolver.settle(
                &format!("{idx}.test"),
                QTYPE_A,
                Answer::Records(Arc::new(vec![IpAddr::V4(Ipv4Addr::new(1, 1, 1, idx))])),
            );
        }
        assert_eq!(resolver.cache.lock().len(), 2);
    }

    #[tokio::test]
    async fn negative_cache_returns_err_quickly() {
        // 第一次：mock 中无该 host → query 返回 Err，存入负缓存
        // 第二次：lookup_cache 命中 Some(None) → 立刻 Err，绝不再调 query_record
        let mock = MockBackend::new(Duration::ZERO);
        // 不 set 任何 answer，query 会返回 neg_err
        let resolver = Resolver::new_for_test(
            Duration::from_secs(60),
            Duration::from_secs(5),
            mock.clone(),
        );

        // 第一次：失败
        let r1 = resolver.resolve_v4("nope.invalid", 80).await;
        assert!(r1.is_err());
        let calls_after_first = mock.call_count.load(Ordering::SeqCst);
        assert_eq!(
            calls_after_first, 1,
            "first call should hit backend exactly once"
        );

        // 第二次：负缓存命中，不应再调 backend
        let r2 = resolver.resolve_v4("nope.invalid", 80).await;
        assert!(r2.is_err());
        assert_eq!(
            mock.call_count.load(Ordering::SeqCst),
            calls_after_first,
            "second call must be served from negative cache, no new backend call"
        );

        // 第三次：另一个 host 走完整查询，证明负缓存只对原 host 生效
        let r3 = resolver.resolve_v4("other.invalid", 80).await;
        assert!(r3.is_err());
        assert_eq!(
            mock.call_count.load(Ordering::SeqCst),
            calls_after_first + 1,
            "different host must trigger a fresh backend call"
        );
    }

    #[tokio::test]
    async fn negative_cache_expires_after_ttl() {
        // 短 negative_ttl → 过期后再次查询应重新走 backend
        let mock = MockBackend::new(Duration::ZERO);
        let resolver = Resolver::new_for_test(
            Duration::from_secs(60),
            Duration::from_millis(50),
            mock.clone(),
        );

        let _ = resolver.resolve_v4("ghost.invalid", 80).await;
        assert_eq!(mock.call_count.load(Ordering::SeqCst), 1);

        tokio::time::sleep(Duration::from_millis(80)).await;

        let _ = resolver.resolve_v4("ghost.invalid", 80).await;
        assert_eq!(
            mock.call_count.load(Ordering::SeqCst),
            2,
            "expired negative cache should allow re-query"
        );
    }

    #[test]
    fn build_a_query() {
        let q = build_dns_query("example.com", QTYPE_A, 0x1234).unwrap();
        assert_eq!(&q[0..2], &0x1234u16.to_be_bytes());
        // qtype = 0x0001 (A) 在末尾倒数 4 字节起
        let qtype_off = q.len() - 4;
        assert_eq!(&q[qtype_off..qtype_off + 2], &QTYPE_A.to_be_bytes());
    }

    #[test]
    fn build_aaaa_query() {
        let q = build_dns_query("example.com", QTYPE_AAAA, 0x1234).unwrap();
        let qtype_off = q.len() - 4;
        assert_eq!(&q[qtype_off..qtype_off + 2], &QTYPE_AAAA.to_be_bytes());
    }

    #[test]
    fn build_query_rejects_malformed_names_instead_of_truncating() {
        assert!(build_dns_query("bad..example", QTYPE_A, 1).is_err());
        assert!(build_dns_query(&format!("{}.test", "x".repeat(64)), QTYPE_A, 1).is_err());
        assert!(build_dns_query("例子.测试", QTYPE_A, 1).is_err());
    }

    #[test]
    fn parse_a_record() {
        let mut r = vec![];
        r.extend_from_slice(&0x1234u16.to_be_bytes());
        r.extend_from_slice(&0x8180u16.to_be_bytes());
        r.extend_from_slice(&1u16.to_be_bytes()); // qd
        r.extend_from_slice(&1u16.to_be_bytes()); // an
        r.extend_from_slice(&0u16.to_be_bytes());
        r.extend_from_slice(&0u16.to_be_bytes());
        r.push(7);
        r.extend_from_slice(b"example");
        r.push(3);
        r.extend_from_slice(b"com");
        r.push(0);
        r.extend_from_slice(&QTYPE_A.to_be_bytes());
        r.extend_from_slice(&1u16.to_be_bytes());
        // answer: name ptr + type A + class IN + ttl + rdlen + rdata
        r.extend_from_slice(&[0xc0, 0x0c]);
        r.extend_from_slice(&QTYPE_A.to_be_bytes());
        r.extend_from_slice(&1u16.to_be_bytes());
        r.extend_from_slice(&60u32.to_be_bytes());
        r.extend_from_slice(&4u16.to_be_bytes());
        r.extend_from_slice(&[1, 2, 3, 4]);
        assert_eq!(
            parse_dns_answer(&r, QTYPE_A).unwrap(),
            IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4))
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn singleflight_does_not_lose_notification() {
        // 回归测试：bug2-dns-notify-race。
        //
        // 旧实现（Arc<Notify>）：leader 在 waiter 调到 `n.notified()` 之前完成、
        // 调 `notify_waiters` → waiter 永久阻塞在 `fut.await`（notify_waiters 不保留 permit）。
        //
        // 新实现（watch::channel）：waiter 在锁内 clone Receiver，wait_for 看到
        // sender 已发布的当前值即返回，永不死等。
        //
        // 构造手段：leader 的 backend 零延迟（mock delay = ZERO）+ 多线程 runtime +
        // 大量并发 → 大量轮次会触发 "leader 在部分 waiter 进入 wait_for 之前已 send"。
        // 外层 tokio::time::timeout(3s, ...) 兜底，3 秒内未完成判定为死等（旧 bug 表现）。
        for iter in 0..50u32 {
            let host = format!("race-{iter}.test");
            let mock = MockBackend::new(Duration::ZERO);
            mock.set(
                &host,
                QTYPE_A,
                IpAddr::V4(Ipv4Addr::new(10, 0, 0, iter as u8)),
            );
            let resolver = Arc::new(Resolver::new_for_test(
                Duration::from_secs(60),
                Duration::from_secs(5),
                mock.clone(),
            ));

            let n = 200usize;
            let mut handles = Vec::with_capacity(n);
            for _ in 0..n {
                let r = resolver.clone();
                let h = host.clone();
                handles.push(tokio::spawn(async move { r.resolve_v4(&h, 80).await }));
            }

            let expected = Ipv4Addr::new(10, 0, 0, iter as u8);
            let all = async {
                for h in handles {
                    let v = h.await.unwrap().expect("resolve_v4 must succeed");
                    assert_eq!(*v.ip(), expected);
                }
            };
            tokio::time::timeout(Duration::from_secs(3), all)
                .await
                .unwrap_or_else(|_| panic!("iter {iter}: waiter dead-locked (lost notification)"));

            // singleflight 应把 N 次并发合并到极少数次 backend 调用。
            // 允许 race-in 多 1~2 次，但绝不应等于 N。
            let calls = mock.call_count.load(Ordering::SeqCst);
            assert!(
                calls <= 4,
                "iter {iter}: expected singleflight dedup, got {calls} backend calls"
            );
        }
    }

    #[test]
    fn parse_aaaa_record() {
        let mut r = vec![];
        r.extend_from_slice(&0x1234u16.to_be_bytes());
        r.extend_from_slice(&0x8180u16.to_be_bytes());
        r.extend_from_slice(&1u16.to_be_bytes());
        r.extend_from_slice(&1u16.to_be_bytes());
        r.extend_from_slice(&0u16.to_be_bytes());
        r.extend_from_slice(&0u16.to_be_bytes());
        r.push(7);
        r.extend_from_slice(b"example");
        r.push(3);
        r.extend_from_slice(b"com");
        r.push(0);
        r.extend_from_slice(&QTYPE_AAAA.to_be_bytes());
        r.extend_from_slice(&1u16.to_be_bytes());
        r.extend_from_slice(&[0xc0, 0x0c]);
        r.extend_from_slice(&QTYPE_AAAA.to_be_bytes());
        r.extend_from_slice(&1u16.to_be_bytes());
        r.extend_from_slice(&60u32.to_be_bytes());
        r.extend_from_slice(&16u16.to_be_bytes());
        let v6_octets = [
            0x26, 0x06, 0x47, 0x00, 0x47, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0x11, 0x11,
        ];
        r.extend_from_slice(&v6_octets);
        assert_eq!(
            parse_dns_answer(&r, QTYPE_AAAA).unwrap(),
            IpAddr::V6(Ipv6Addr::from(v6_octets))
        );
    }

    // ── v0.7.0：查询失败 ≠ 没有记录；后备路径；沿用过期结果 ────────────────

    const V4: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7));
    const V6: IpAddr = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 7));

    fn both_families(mock: &MockBackend, host: &str) {
        mock.set(host, QTYPE_A, V4);
        mock.set(host, QTYPE_AAAA, V6);
    }

    fn fail_both(mock: &MockBackend, host: &str) {
        mock.fail(host, QTYPE_A);
        mock.fail(host, QTYPE_AAAA);
    }

    fn calls(mock: &MockBackend) -> usize {
        mock.call_count.load(Ordering::SeqCst)
    }

    /// 现场的问题：本机 DNS 超时一次，同一个域名接下来 5 秒的请求全部直接失败。
    /// 查询失败只按 `failure_ttl` 缓存，过了就重新查；错误也要说清是没问到，
    /// 而不是「这个域名没有地址」。
    #[tokio::test]
    async fn a_failed_lookup_is_retried_after_failure_ttl_not_negative_ttl() {
        let mock = MockBackend::new(Duration::ZERO);
        fail_both(&mock, "flaky.test");
        let mut resolver = Resolver::new_for_test(
            Duration::from_secs(60),
            Duration::from_secs(5),
            mock.clone(),
        );
        resolver.failure_ttl = Duration::from_millis(40);

        let err = resolver.resolve("flaky.test", 443).await.unwrap_err();
        assert!(matches!(err, Error::DnsLookupFailed(_)), "{err}");
        assert_eq!(calls(&mock), 2);

        // 解析器恢复了。failure_ttl 之内还不重查……
        both_families(&mock, "flaky.test");
        assert!(resolver.resolve("flaky.test", 443).await.is_err());
        assert_eq!(calls(&mock), 2);
        // ……过了就重查，不用等 negative_ttl 的 5 秒。
        tokio::time::sleep(Duration::from_millis(60)).await;
        let resolved = resolver.resolve("flaky.test", 443).await.unwrap();
        assert_eq!(resolved.addrs.len(), 2);
        assert_eq!(calls(&mock), 4);
    }

    /// `failure_ttl = 0s`：失败一点都不缓存。
    #[tokio::test]
    async fn failures_are_not_cached_when_failure_ttl_is_zero() {
        let mock = MockBackend::new(Duration::ZERO);
        fail_both(&mock, "flaky.test");
        let mut resolver = Resolver::new_for_test(
            Duration::from_secs(60),
            Duration::from_secs(5),
            mock.clone(),
        );
        resolver.failure_ttl = Duration::ZERO;
        assert!(resolver.resolve("flaky.test", 443).await.is_err());
        both_families(&mock, "flaky.test");
        assert!(resolver.resolve("flaky.test", 443).await.is_ok());
    }

    /// 服务器明确回答「没有这个域名」仍然按 negative_ttl 缓存，错误类型也不变。
    #[tokio::test]
    async fn a_missing_name_is_still_cached_for_negative_ttl() {
        let mock = MockBackend::new(Duration::ZERO);
        let mut resolver = Resolver::new_for_test(
            Duration::from_secs(60),
            Duration::from_secs(5),
            mock.clone(),
        );
        resolver.failure_ttl = Duration::ZERO;
        let err = resolver.resolve("nope.invalid", 443).await.unwrap_err();
        assert!(matches!(err, Error::DnsNoIpv4(_)), "{err}");
        assert!(resolver.resolve("nope.invalid", 443).await.is_err());
        assert_eq!(calls(&mock), 2, "第二次直接用缓存");
    }

    /// 主路径（本机 DNS）问不到：改问后备路径（经隧道），请求照常成功。
    #[tokio::test]
    async fn the_fallback_path_answers_when_the_primary_fails() {
        let primary = MockBackend::new(Duration::ZERO);
        let fallback = MockBackend::new(Duration::ZERO);
        fail_both(&primary, "www.google.com");
        both_families(&fallback, "www.google.com");
        let resolver = Resolver::with_fallback_for_test(primary.clone(), fallback.clone());

        let resolved = resolver.resolve("www.google.com", 443).await.unwrap();
        assert_eq!(
            resolved.addrs,
            vec![SocketAddr::new(V6, 443), SocketAddr::new(V4, 443)]
        );
        assert!(!resolved.v4_unknown && !resolved.v6_unknown);
        assert_eq!((calls(&primary), calls(&fallback)), (2, 2));

        // 结果进了缓存：之后的请求两边都不问。
        resolver.resolve("www.google.com", 443).await.unwrap();
        assert_eq!((calls(&primary), calls(&fallback)), (2, 2));
    }

    /// 主路径明确回答「没有这个域名」：这是一个回答，不去问后备路径（本机用 DNS
    /// 做屏蔽的不会被绕过）。
    #[tokio::test]
    async fn the_fallback_path_is_not_asked_about_a_name_the_primary_denies() {
        let primary = MockBackend::new(Duration::ZERO);
        let fallback = MockBackend::new(Duration::ZERO);
        both_families(&fallback, "blocked.test");
        let resolver = Resolver::with_fallback_for_test(primary.clone(), fallback.clone());

        let err = resolver.resolve("blocked.test", 443).await.unwrap_err();
        assert!(matches!(err, Error::DnsNoIpv4(_)), "{err}");
        assert_eq!(calls(&fallback), 0);
    }

    /// 两条路径都问不到才失败。
    #[tokio::test]
    async fn the_lookup_fails_only_when_both_paths_fail() {
        let primary = MockBackend::new(Duration::ZERO);
        let fallback = MockBackend::new(Duration::ZERO);
        fail_both(&primary, "down.test");
        fail_both(&fallback, "down.test");
        let resolver = Resolver::with_fallback_for_test(primary, fallback);
        let err = resolver.resolve("down.test", 443).await.unwrap_err();
        assert!(matches!(err, Error::DnsLookupFailed(_)), "{err}");
    }

    /// 主路径迟迟不回答（本机 DNS 卡住）：1 秒后同时去问后备路径，不必等满
    /// 整个超时。
    #[tokio::test(start_paused = true)]
    async fn a_slow_primary_is_hedged_after_one_second() {
        let primary = MockBackend::new(Duration::from_secs(30));
        let fallback = MockBackend::new(Duration::from_millis(50));
        both_families(&primary, "slow.test");
        fallback.set(
            "slow.test",
            QTYPE_A,
            IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)),
        );
        fallback.set("slow.test", QTYPE_AAAA, V6);
        let mut resolver = Resolver::with_fallback_for_test(primary, fallback);
        resolver.timeout = Duration::from_secs(3);

        let started = tokio::time::Instant::now();
        let resolved = resolver.resolve("slow.test", 443).await.unwrap();
        assert_eq!(started.elapsed(), Duration::from_millis(1050));
        assert!(
            resolved
                .addrs
                .contains(&"198.51.100.1:443".parse().unwrap()),
            "用的是后备路径的回答：{resolved:?}"
        );
    }

    /// 主路径在 1 秒内回答了：后备路径一次都不问。
    #[tokio::test(start_paused = true)]
    async fn a_primary_that_answers_in_time_is_not_hedged() {
        let primary = MockBackend::new(Duration::from_millis(400));
        let fallback = MockBackend::new(Duration::ZERO);
        both_families(&primary, "fine.test");
        both_families(&fallback, "fine.test");
        let resolver = Resolver::with_fallback_for_test(primary, fallback.clone());
        resolver.resolve("fine.test", 443).await.unwrap();
        assert_eq!(calls(&fallback), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn hedged_takes_the_first_definite_answer() {
        let records = || Answer::Records(Arc::new(vec![V4]));
        let after = |delay: u64, answer: Answer| async move {
            tokio::time::sleep(Duration::from_millis(delay)).await;
            answer
        };
        let hedge = Duration::from_secs(1);

        // 主路径很快失败：马上问后备，不等 1 秒。
        let started = tokio::time::Instant::now();
        let (answer, from_fallback) =
            hedged(after(10, Answer::Failed), || after(20, records()), hedge).await;
        assert!(answer.records().is_some() && from_fallback);
        assert_eq!(started.elapsed(), Duration::from_millis(30));

        // 两边都在等时后备先失败：继续等主路径。
        let (answer, from_fallback) =
            hedged(after(1500, records()), || after(100, Answer::Failed), hedge).await;
        assert!(answer.records().is_some() && !from_fallback);

        // 主路径明确回答没有：就是结论。
        let (answer, from_fallback) =
            hedged(after(10, Answer::Empty), || after(0, records()), hedge).await;
        assert!(matches!(answer, Answer::Empty) && !from_fallback);

        // 后备先回答「没有」，主路径稍后查到了记录：以主路径为准。
        let (answer, from_fallback) =
            hedged(after(1500, records()), || after(10, Answer::Empty), hedge).await;
        assert!(answer.records().is_some() && !from_fallback);
        // 主路径最后也没问到：采用后备的「没有」。
        let (answer, from_fallback) = hedged(
            after(1500, Answer::Failed),
            || after(10, Answer::Empty),
            hedge,
        )
        .await;
        assert!(matches!(answer, Answer::Empty) && from_fallback);

        // 两边都失败。
        let (answer, _) = hedged(
            after(10, Answer::Failed),
            || after(10, Answer::Failed),
            hedge,
        )
        .await;
        assert!(answer.is_failed());
    }

    /// 缓存过期之后解析器出了问题：继续用刚过期的那份地址，而且这期间不是每个
    /// 请求都去重查。
    #[tokio::test]
    async fn an_expired_answer_is_reused_while_lookups_fail() {
        let mock = MockBackend::new(Duration::ZERO);
        both_families(&mock, "www.google.com");
        let mut resolver = Resolver::new_for_test(
            Duration::from_millis(30),
            Duration::from_secs(5),
            mock.clone(),
        );
        resolver.failure_ttl = Duration::from_secs(1);
        resolver.stale_ttl = Duration::from_secs(60);

        let fresh = resolver.resolve("www.google.com", 443).await.unwrap();
        assert_eq!(calls(&mock), 2);

        tokio::time::sleep(Duration::from_millis(50)).await;
        fail_both(&mock, "www.google.com");
        let stale = resolver.resolve("www.google.com", 443).await.unwrap();
        assert_eq!(stale.addrs, fresh.addrs);
        assert!(!stale.v4_unknown && !stale.v6_unknown);
        assert_eq!(calls(&mock), 4, "先重查过，失败了才用过期的");

        resolver.resolve("www.google.com", 443).await.unwrap();
        assert_eq!(calls(&mock), 4, "接下来 1 秒内不再重查");

        // 解析器恢复之后换回新的结果。
        mock.set(
            "www.google.com",
            QTYPE_A,
            IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9)),
        );
        mock.set("www.google.com", QTYPE_AAAA, V6);
        tokio::time::sleep(Duration::from_millis(1100)).await;
        let renewed = resolver.resolve("www.google.com", 443).await.unwrap();
        assert!(renewed.addrs.contains(&"203.0.113.9:443".parse().unwrap()));
    }

    /// 过期太久（超过 stale_ttl）的结果不再用。
    #[tokio::test]
    async fn an_answer_older_than_stale_ttl_is_not_reused() {
        let mock = MockBackend::new(Duration::ZERO);
        both_families(&mock, "old.test");
        let mut resolver = Resolver::new_for_test(
            Duration::from_millis(20),
            Duration::from_secs(5),
            mock.clone(),
        );
        resolver.stale_ttl = Duration::from_millis(30);
        resolver.resolve("old.test", 443).await.unwrap();
        tokio::time::sleep(Duration::from_millis(80)).await;
        fail_both(&mock, "old.test");
        let err = resolver.resolve("old.test", 443).await.unwrap_err();
        assert!(matches!(err, Error::DnsLookupFailed(_)), "{err}");
    }

    /// 只有一族没问到：地址照给，但要告诉调用方那一族是「不知道」而不是「没有」。
    #[tokio::test]
    async fn a_family_that_was_not_answered_is_reported_as_unknown() {
        let mock = MockBackend::new(Duration::ZERO);
        mock.set("half.test", QTYPE_A, V4);
        mock.fail("half.test", QTYPE_AAAA);
        let resolver = Resolver::new_for_test(
            Duration::from_secs(60),
            Duration::from_secs(5),
            mock.clone(),
        );
        let resolved = resolver.resolve("half.test", 443).await.unwrap();
        assert_eq!(resolved.addrs, vec![SocketAddr::new(V4, 443)]);
        assert!(resolved.v6_unknown);
        assert!(!resolved.v4_unknown);

        // 明确没有 AAAA 的域名不算「不知道」。
        mock.set("v4only.test", QTYPE_A, V4);
        let resolved = resolver.resolve("v4only.test", 443).await.unwrap();
        assert!(!resolved.v6_unknown);
    }

    fn reply(flags: u16, answers: &[(u16, &[u8])]) -> Vec<u8> {
        let mut r = vec![];
        r.extend_from_slice(&0x1234u16.to_be_bytes());
        r.extend_from_slice(&flags.to_be_bytes());
        r.extend_from_slice(&1u16.to_be_bytes()); // qd
        r.extend_from_slice(&(answers.len() as u16).to_be_bytes()); // an
        r.extend_from_slice(&0u16.to_be_bytes());
        r.extend_from_slice(&0u16.to_be_bytes());
        r.push(7);
        r.extend_from_slice(b"example");
        r.push(3);
        r.extend_from_slice(b"com");
        r.push(0);
        r.extend_from_slice(&QTYPE_A.to_be_bytes());
        r.extend_from_slice(&1u16.to_be_bytes());
        for (rtype, rdata) in answers {
            r.extend_from_slice(&[0xc0, 0x0c]);
            r.extend_from_slice(&rtype.to_be_bytes());
            r.extend_from_slice(&1u16.to_be_bytes());
            r.extend_from_slice(&60u32.to_be_bytes());
            r.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
            r.extend_from_slice(rdata);
        }
        r
    }

    /// 应答里哪些是「明确没有」（Ok 空），哪些是「没有得到回答」（Err）。
    #[test]
    fn replies_are_split_into_no_record_and_no_answer() {
        // NXDOMAIN：名字不存在。
        assert!(parse_dns_answers(&reply(0x8183, &[]), QTYPE_A, 0x1234)
            .unwrap()
            .is_empty());
        // NOERROR 但没有记录：名字存在，没有这类记录。
        assert!(parse_dns_answers(&reply(0x8180, &[]), QTYPE_A, 0x1234)
            .unwrap()
            .is_empty());
        // 只有 CNAME（类型 5），没有 A。
        let cname: &[u8] = &[0xc0, 0x0c];
        assert!(
            parse_dns_answers(&reply(0x8180, &[(5, cname)]), QTYPE_A, 0x1234)
                .unwrap()
                .is_empty()
        );
        // SERVFAIL / REFUSED：服务器没能回答。
        assert!(parse_dns_answers(&reply(0x8182, &[]), QTYPE_A, 0x1234).is_err());
        assert!(parse_dns_answers(&reply(0x8185, &[]), QTYPE_A, 0x1234).is_err());
        // 截断。
        assert!(parse_dns_answers(&reply(0x8380, &[]), QTYPE_A, 0x1234).is_err());
        // 正常的 A 记录。
        let a: &[u8] = &[1, 2, 3, 4];
        assert_eq!(
            parse_dns_answers(&reply(0x8180, &[(QTYPE_A, a)]), QTYPE_A, 0x1234).unwrap(),
            vec![IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4))]
        );
    }

    #[test]
    fn system_resolver_errors_are_classified() {
        let classify = |text: &str| {
            classify_system_error(&std::io::Error::other(format!(
                "failed to lookup address information: {text}"
            )))
        };
        // 明确没有：musl 的 NXDOMAIN，各家的「名字存在但没有地址」。
        for text in [
            "Name does not resolve",
            "Name has no usable address",
            "No address associated with hostname",
            "No address associated with nodename",
        ] {
            assert_eq!(classify(text), SystemError::NoSuchName, "{text}");
        }
        // 说是没有，但 glibc / macOS 在服务器拒绝查询时也这么说。
        for text in [
            "Name or service not known",
            "nodename nor servname provided, or not known",
        ] {
            assert_eq!(classify(text), SystemError::Unclear, "{text}");
        }
        // 没有得到回答：超时、服务器报错。这些要去问后备路径。
        for text in [
            "Try again",
            "Temporary failure in name resolution",
            "Non-recoverable error",
            "System error",
        ] {
            assert_eq!(classify(text), SystemError::NoAnswer, "{text}");
        }
    }

    /// 本机解析器：A 和 AAAA 两边共用一次 `getaddrinfo`，各取各的那一族。
    #[tokio::test]
    async fn the_system_resolver_is_called_once_for_both_families() {
        let resolver = Resolver {
            mock: None,
            ..Resolver::new_for_test(
                Duration::from_secs(60),
                Duration::from_secs(5),
                MockBackend::new(Duration::ZERO),
            )
        };
        let resolved = resolver
            .resolve("localhost", 80)
            .await
            .expect("localhost resolves on every platform");
        assert!(resolved.addrs.iter().all(|addr| addr.ip().is_loopback()));
        assert!(!resolved.v4_unknown && !resolved.v6_unknown);
        // 两种记录的查询都结束了，共用的那一次调用也不再登记在案。
        assert!(resolver.in_flight.lock().is_empty());
    }

    fn dns_servers() -> Vec<SocketAddr> {
        vec!["1.1.1.1:53".parse().unwrap(), "1.0.0.1:53".parse().unwrap()]
    }

    /// 记下每一次是什么时候、向谁发的。
    type SentLog = Arc<Mutex<Vec<(Duration, SocketAddr)>>>;

    fn record_send(log: &SentLog, started: tokio::time::Instant, server: SocketAddr) -> usize {
        let mut log = log.lock();
        log.push((started.elapsed(), server));
        log.len()
    }

    #[tokio::test(start_paused = true)]
    async fn a_lost_tunnel_query_is_asked_again_without_waiting_for_the_timeout() {
        let servers = dns_servers();
        let log = SentLog::default();
        let started = tokio::time::Instant::now();
        let answer = ask_staggered(&servers, Duration::from_secs(5), |server, wait| {
            let nth = record_send(&log, started, server);
            async move {
                if nth == 1 {
                    // 第一次的包丢了：一直等到超时。
                    tokio::time::sleep(wait).await;
                    return Err(Error::other("timed out"));
                }
                tokio::time::sleep(Duration::from_millis(30)).await;
                Ok(vec![IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))])
            }
        })
        .await;
        assert!(matches!(answer, Answer::Records(_)));
        // 0.4 秒后向第二个服务器再发，30 毫秒后拿到回答，不是等满 5 秒。
        assert_eq!(started.elapsed(), Duration::from_millis(430));
        assert_eq!(
            *log.lock(),
            vec![
                (Duration::ZERO, servers[0]),
                (Duration::from_millis(400), servers[1]),
            ]
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_late_answer_to_the_first_tunnel_query_still_counts() {
        let servers = dns_servers();
        let log = SentLog::default();
        let started = tokio::time::Instant::now();
        let answer = ask_staggered(&servers, Duration::from_secs(5), |server, wait| {
            let nth = record_send(&log, started, server);
            async move {
                if nth == 1 {
                    // 慢，但会回答：再发一次不等于放弃这一次。
                    tokio::time::sleep(Duration::from_millis(600)).await;
                    return Ok(vec![IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))]);
                }
                tokio::time::sleep(wait).await;
                Err(Error::other("timed out"))
            }
        })
        .await;
        assert!(matches!(answer, Answer::Records(_)));
        assert_eq!(started.elapsed(), Duration::from_millis(600));
        assert_eq!(log.lock().len(), 2);
    }

    #[tokio::test(start_paused = true)]
    async fn tunnel_queries_that_never_answer_fail_at_the_timeout() {
        let servers = dns_servers();
        let log = SentLog::default();
        let started = tokio::time::Instant::now();
        let answer = ask_staggered(&servers, Duration::from_secs(5), |server, wait| {
            record_send(&log, started, server);
            async move {
                tokio::time::sleep(wait).await;
                Err(Error::other("timed out"))
            }
        })
        .await;
        assert!(answer.is_failed());
        assert_eq!(started.elapsed(), Duration::from_secs(5));
        // 间隔加倍到 1 秒为止，两个服务器轮着问。
        assert_eq!(
            *log.lock(),
            vec![
                (Duration::ZERO, servers[0]),
                (Duration::from_millis(400), servers[1]),
                (Duration::from_millis(1200), servers[0]),
                (Duration::from_millis(2200), servers[1]),
                (Duration::from_millis(3200), servers[0]),
                (Duration::from_millis(4200), servers[1]),
            ]
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_tunnel_query_that_errors_at_once_moves_on_at_once() {
        let servers = dns_servers();
        let log = SentLog::default();
        let started = tokio::time::Instant::now();
        let answer = ask_staggered(&servers, Duration::from_secs(5), |server, _wait| {
            let nth = record_send(&log, started, server);
            async move {
                if nth == 1 {
                    // 例如服务器回了 SERVFAIL。
                    return Err(Error::other("server failure"));
                }
                Ok(Vec::new())
            }
        })
        .await;
        // 第二个服务器明确回答「没有这条记录」。
        assert!(matches!(answer, Answer::Empty));
        assert_eq!(started.elapsed(), Duration::ZERO);

        // 每一次都立刻出错（比如隧道都还没就绪）：有限次之后失败，不空转。
        let log = SentLog::default();
        let started = tokio::time::Instant::now();
        let answer = ask_staggered(&servers, Duration::from_secs(5), |server, _wait| {
            record_send(&log, started, server);
            async move { Err(Error::TunnelNotReady) }
        })
        .await;
        assert!(answer.is_failed());
        assert_eq!(started.elapsed(), Duration::ZERO);
        assert_eq!(log.lock().len(), TUNNEL_DNS_MAX_TRIES);

        // 没有服务器可问。
        let answer = ask_staggered(&[], Duration::from_secs(5), |_server, _wait| async move {
            Ok(Vec::new())
        })
        .await;
        assert!(answer.is_failed());
    }
}

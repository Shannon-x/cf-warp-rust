//! 配置 schema，通过 figment 按 默认值 → config.toml → 环境变量 三层叠加。
//!
//! 即便 M1 阶段只用到其中一部分，schema 也是完整写出来的；M2/M3 直接复用，
//! 不需要再回头改结构体。

use figment::{
    providers::{Env, Format, Serialized, Toml},
    Figment,
};
use metrics::counter;
use serde::{Deserialize, Serialize};
use std::net::{Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::metrics::{M_CONTAINER_OPEN_PROXY_WARN, M_OPEN_PROXY_ALLOWED};

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct Config {
    #[serde(default)]
    pub server: ServerConfig,
    #[serde(default)]
    pub logging: LoggingConfig,
    #[serde(default)]
    pub warp: WarpConfig,
    #[serde(default)]
    pub health: HealthConfig,
    #[serde(default)]
    pub recovery: RecoveryConfig,
    #[serde(default)]
    pub metrics: MetricsConfig,
    #[serde(default)]
    pub hot_reload: HotReloadConfig,
    #[serde(default)]
    pub limits: LimitsConfig,
    #[serde(default)]
    pub dns: DnsConfig,
    #[serde(default)]
    pub reputation: ReputationConfig,
    #[serde(default)]
    pub egress: EgressConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerConfig {
    pub bind: SocketAddr,
    #[serde(default)]
    pub auth: Option<AuthConfig>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthConfig {
    pub username: String,
    pub password: String,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            bind: "127.0.0.1:1080".parse().unwrap(),
            auth: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LoggingConfig {
    pub level: String,
    pub format: LogFormat,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum LogFormat {
    Pretty,
    Compact,
    Json,
}

impl Default for LoggingConfig {
    fn default() -> Self {
        Self {
            level: "warn,warp_rust=info,wireguard_netstack=warn".to_string(),
            format: LogFormat::Pretty,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WarpConfig {
    pub data_dir: PathBuf,
    pub device_model: String,
    #[serde(default)]
    pub license_key: Option<String>,
    #[serde(with = "humantime_serde", default = "default_refresh_interval")]
    pub refresh_interval: Duration,
    #[serde(with = "humantime_serde", default = "default_register_cooldown")]
    pub register_cooldown: Duration,
    /// WireGuard 隧道接口 MTU（隧道内层可承载的最大 IP 包）。
    ///
    /// v0.4.2 起默认 **1280**——这是 IPv6 的最小 MTU，最保守：无论底层路径 MTU
    /// 多小（VPS 常见自带隧道封装、PPPoE、GRE，实际路径 MTU 常 <1500），1280 的
    /// 内层包加上 WireGuard 封装后（约 +60 字节，已含外层 IPv4+UDP 头）通常仍
    /// ≤1340，不会因超过路径 MTU 而被丢或分片。wgcf 默认也是 1280。
    ///
    /// 说明（避免误导）：Cloudflare 官方客户端用更大的值（约 1381），带宽敏感
    /// 且确认路径 MTU 足够（如物理机 1500）时可上调；范围 576..=1420。
    /// 注意：MTU 只影响“满载大包/传输阶段”，对 SYN 这类小包的建连超时通常无效。
    #[serde(default = "default_mtu")]
    pub mtu: u16,
    /// smoltcp TCP socket 的单向 buffer 大小。实际每条 TCP 连接约占用 2 倍该值。
    #[serde(default = "default_tcp_buffer_size")]
    pub tcp_buffer_size: usize,
    /// 是否在每个 WireGuard 报文头里携带 WARP 的 `client_id`（即 wgcf /
    /// sing-box / xray 配置里的 `reserved`）。
    ///
    /// Cloudflare 用这三个字节识别设备；不带它时部分地区的 ingress 会直接丢弃
    /// 握手或在握手成功后悄悄丢数据，表现为「偶发握手超时、莫名断流」。官方客户端
    /// 始终携带，因此默认开启；仅在极少数自建/非 WARP 对端上才需要关掉。
    #[serde(default = "default_true")]
    pub reserved_bytes: bool,
    /// 用户态 TCP/IP 栈的分片数。`0`（默认）= 按 CPU 核数自动选择（上限 8）。
    ///
    /// 每个分片有独立的锁和 poll 任务，连接按分片分摊；单分片时所有连接串行在
    /// 一把锁上，每个包还要线性扫描全部 socket，这是高并发卡死的主要原因。
    #[serde(default)]
    pub netstack_shards: usize,
}

fn default_true() -> bool {
    true
}

fn default_refresh_interval() -> Duration {
    Duration::from_secs(86_400)
}

fn default_register_cooldown() -> Duration {
    Duration::from_secs(600)
}

fn default_mtu() -> u16 {
    1280
}

/// v0.4.7：256KiB → 128KiB。
///
/// 每条已建立连接实打实占用 `2 × tcp_buffer_size`（smoltcp 的 SocketBuffer 是
/// 创建时就 `vec![0u8; N]` 预分配的，不是按需增长），再加 `2 × relay_buffer_size`。
/// 旧默认下每条连接 640KiB，1024 条就吃掉 640MiB——这正是并发上不去的真实原因，
/// 而不是 `max_concurrent_connections` 那个数字本身。
///
/// 128KiB 的取舍：单连接吞吐受 BDP 限制约 `128KiB / RTT`，150ms 时约 7Mbps。
/// 测速类场景通常多线程并发，8 线程仍可跑到 ~56Mbps；而每连接内存减半让相同
/// 内存下的并发翻倍。需要单连接高吞吐时把它调回 262144。
/// 读取本机物理内存总量。拿不到时返回 `None`，调用方回退到固定阈值。
///
/// 只实现 Linux（/proc/meminfo）——生产部署形态就是 Linux + systemd 或容器；
/// 其它平台按「未知」处理，不做猜测。注意容器里 /proc/meminfo 显示的是宿主机
/// 内存，cgroup 限额更小，所以这里的判断偏乐观，容器部署仍需自行核对 limit。
/// 默认并发上限：**按物理内存自适应**，而不是一个写死的数字。
///
/// v0.4.7 把它从 1024 提到固定的 4096，结果 1 GiB 的机器算出来要 1.38 GiB
/// 连接缓冲（占 138%），被内存护栏直接拒绝启动——小内存 VPS 升级即挂。
/// 而反过来，对 8 GiB 以上的机器，4096 又白白浪费了容量。
///
/// 每条已建立连接实打实占用 `2×tcp_buffer_size + 2×relay_buffer_size`
/// （smoltcp 的 buffer 是 socket 创建时预分配、不按需增长），默认配置下是
/// 320KiB。这里按「连接缓冲不超过物理内存 50%」推算，留一半给页缓存、
/// 其它服务和突发。默认 buffer 下：
///
/// | 物理内存 | 默认并发 |
/// |---|---|
/// | 1 GiB | 1638 |
/// | 2 GiB | 3276 |
/// | 4 GiB | 6553 |
/// | 8 GiB | 13107 |
/// | 16 GiB+ | 16384（配置层上限）|
///
/// 下限 1024 保证行为不弱于历史默认；上限 16384 是 `validate` 的硬校验值，
/// 再往上还有 netstack 32768 个 ephemeral 端口这个架构天花板，那时应当
/// 横向拆多实例而不是继续加数字。
///
/// 读不到 `/proc/meminfo`（非 Linux）时回退到保守的 2048——宁可少也不要在
/// 未知环境上把内存吃光。
///
/// 这个函数只给 `Default` / serde 用，按**默认** buffer 尺寸计算。配置文件改了
/// buffer 而没写并发上限时，[`Config::load`] 会按实际 buffer 重算，见
/// [`adaptive_max_concurrent_connections`]。
pub fn default_max_concurrent_connections() -> usize {
    adaptive_max_concurrent_connections(
        DEFAULT_TCP_BUFFER_BYTES,
        DEFAULT_RELAY_BUFFER_BYTES,
        default_max_pending_dials(),
        default_max_parallel_dials(),
        total_system_memory_bytes(),
    )
}

/// 满并发时连接缓冲实打实要占的内存：已建立连接的 TCP + relay buffer，加上建连
/// 阶段 Happy Eyeballs 多出来的那些候选 socket。内存护栏和自适应并发都按它算，
/// 两边必须是同一个口径。
fn connection_buffer_bytes(
    tcp_buffer_size: usize,
    relay_buffer_size: usize,
    max_concurrent_connections: usize,
    max_pending_dials: usize,
    max_parallel_dials: usize,
) -> usize {
    let established = tcp_buffer_size
        .saturating_mul(2)
        .saturating_add(relay_buffer_size.saturating_mul(2))
        .saturating_mul(max_concurrent_connections);
    let extra_dials = tcp_buffer_size
        .saturating_mul(2)
        .saturating_mul(max_parallel_dials.saturating_sub(1))
        .saturating_mul(max_pending_dials);
    established.saturating_add(extra_dials)
}

/// 内存护栏：连接缓冲达到物理内存的这个比例就拒绝启动。
const MEMORY_GUARD_REFUSE_PERCENT: usize = 80;
/// 自适应并发的硬顶：连接缓冲最多占物理内存的这个比例，离护栏留出余量。
const ADAPTIVE_MEMORY_CAP_PERCENT: usize = 75;

/// 按**实际配置的** buffer 尺寸推算并发上限。
///
/// v0.5.1 及之前只按默认的 128KiB / 32KiB 推算。配置里把 buffer 写成 256KiB /
/// 64KiB（示例配置长期就是这么写的）而没写并发上限时，推算出来的并发数按实际
/// buffer 一乘就是物理内存的 100%，被内存护栏拒绝启动。
///
/// 规则：
/// - 目标是已建立连接的缓冲占物理内存的一半；
/// - 不低于历史默认 1024；
/// - 但连同建连阶段的 buffer 一起不超过物理内存的 75%——**自动算出来的值
///   永远过得了内存护栏**，小内存机器宁可少接几条连接也要能启动；
/// - 不超过配置层上限 16384。
pub(crate) fn adaptive_max_concurrent_connections(
    tcp_buffer_size: usize,
    relay_buffer_size: usize,
    max_pending_dials: usize,
    max_parallel_dials: usize,
    total_memory_bytes: Option<usize>,
) -> usize {
    const FLOOR: usize = 1024;
    const CEILING: usize = 16_384;
    let Some(total) = total_memory_bytes else {
        return 2048;
    };
    let per_conn = connection_buffer_bytes(tcp_buffer_size, relay_buffer_size, 1, 0, 1).max(1);
    let dial_overhead = connection_buffer_bytes(
        tcp_buffer_size,
        relay_buffer_size,
        0,
        max_pending_dials,
        max_parallel_dials,
    );
    let target = (total / 2) / per_conn;
    let fits = (total / 100)
        .saturating_mul(ADAPTIVE_MEMORY_CAP_PERCENT)
        .saturating_sub(dial_overhead)
        / per_conn;
    target.max(FLOOR).min(fits).clamp(1, CEILING)
}

fn total_system_memory_bytes() -> Option<usize> {
    let meminfo = std::fs::read_to_string("/proc/meminfo").ok()?;
    for line in meminfo.lines() {
        if let Some(rest) = line.strip_prefix("MemTotal:") {
            let kb: usize = rest.trim().trim_end_matches(" kB").trim().parse().ok()?;
            return kb.checked_mul(1024);
        }
    }
    None
}

pub(crate) const DEFAULT_TCP_BUFFER_BYTES: usize = 128 * 1024;

fn default_tcp_buffer_size() -> usize {
    DEFAULT_TCP_BUFFER_BYTES
}

impl Default for WarpConfig {
    fn default() -> Self {
        Self {
            data_dir: PathBuf::from("./data"),
            device_model: "warp-rust".to_string(),
            license_key: None,
            refresh_interval: default_refresh_interval(),
            register_cooldown: default_register_cooldown(),
            mtu: default_mtu(),
            tcp_buffer_size: default_tcp_buffer_size(),
            reserved_bytes: true,
            netstack_shards: 0,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HealthConfig {
    #[serde(with = "humantime_serde")]
    pub interval: Duration,
    #[serde(with = "humantime_serde")]
    pub timeout: Duration,
    /// 从隧道内拨号的独立目标。包含 Cloudflare 内部与外部网络，避免只探测
    /// 1.1.1.1 时把“隧道握手活着但公网出口坏了”误判为健康。
    #[serde(default = "default_health_targets")]
    pub targets: Vec<SocketAddr>,
    /// 一轮至少成功多少个目标才算健康。
    #[serde(default = "default_health_min_successes")]
    pub min_successes: usize,
    /// 一轮探针失败后，隔这么久再探一次；两次都失败才上报故障。
    ///
    /// 单轮失败很可能只是一次丢包或对端抖动，而上报故障的代价是暂停接受新连接
    /// 并启动恢复流程——必须先确认。设为 `0s` 可关闭确认。
    #[serde(with = "humantime_serde", default = "default_health_confirm_delay")]
    pub confirm_delay: Duration,
    /// 「业务拨号失败率过高」时用来做对照的金丝雀目标（`域名:端口`）。
    ///
    /// 业务失败率高有两种截然不同的原因：出口真的坏了，或者只是客户端在拨一批
    /// 本来就不通的目标（扫描器、失效的订阅地址）。后者不该触发隧道恢复。判定
    /// 出口降级之前先经隧道拨这些知名站点：过半可达就说明出口没问题。
    /// 留空则不做对照，直接按失败率判定（v0.4.6 的行为）。
    #[serde(default = "default_health_canary_hosts")]
    pub canary_hosts: Vec<String>,
}

fn default_health_confirm_delay() -> Duration {
    Duration::from_secs(3)
}

fn default_health_canary_hosts() -> Vec<String> {
    [
        "www.cloudflare.com:443",
        "www.apple.com:443",
        "www.microsoft.com:443",
    ]
    .into_iter()
    .map(str::to_owned)
    .collect()
}

fn default_health_targets() -> Vec<SocketAddr> {
    ["1.1.1.1:443", "8.8.8.8:53", "9.9.9.9:53"]
        .into_iter()
        .map(|value| value.parse().expect("static health target"))
        .collect()
}

fn default_health_min_successes() -> usize {
    2
}

impl Default for HealthConfig {
    fn default() -> Self {
        Self {
            interval: Duration::from_secs(30),
            timeout: Duration::from_secs(8),
            targets: default_health_targets(),
            min_successes: default_health_min_successes(),
            confirm_delay: default_health_confirm_delay(),
            canary_hosts: default_health_canary_hosts(),
        }
    }
}

/// 出口 IP 信誉监测：发现当前 WARP 出口 IP 被 Google 判定为「异常流量」
/// （要求人机验证），或者被 Google 当成中国大陆的 IP 时，自动换一个出口 IP。
///
/// 换 IP 的方式与 fscarmen/warp 的「更换 WARP IP」一致：注册一个新的 WARP 账户
/// （新账户通常会分到不同的出口 IP）。区别在于这里是**先验后切**：新账户的隧道
/// 先在旁路建好，经它探测 Google 确认干净之后才切换流量；不干净就丢弃再换下一个。
/// 旧隧道在切换后保留一个 drain 窗口，在途连接不会被切断。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReputationConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// 正常情况下多久探测一次。
    #[serde(
        with = "humantime_serde",
        default = "default_reputation_check_interval"
    )]
    pub check_interval: Duration,
    /// 发现被拦截后，隔多久复核一次。
    #[serde(with = "humantime_serde", default = "default_reputation_recheck_delay")]
    pub recheck_delay: Duration,
    /// 连续多少次探测都被拦截才触发换 IP。`1` = 一次就换。
    #[serde(default = "default_reputation_confirm_checks")]
    pub confirm_checks: u32,
    /// 单次探测（建连 + TLS + HTTP）的超时。
    #[serde(with = "humantime_serde", default = "default_reputation_timeout")]
    pub timeout: Duration,
    /// 探测用的 URL，必须是 `https://`。`{q}` 会被替换成一个随机的常见搜索词。
    /// 每个 URL 在 IPv4 出口和 IPv6 出口上各探一次，两族分开下结论：一族里任意
    /// 一个 URL 被拦截，就算这一族被标记。要不要换 IP 只看实际在用的那一族
    /// （见 `[egress] family`）。默认探 Google 首页和搜索页。
    #[serde(default = "default_reputation_urls")]
    pub urls: Vec<String>,
    /// 探测请求使用的 User-Agent。
    #[serde(default = "default_reputation_user_agent")]
    pub user_agent: String,
    /// 一轮换 IP 最多尝试多少个候选账户。
    #[serde(default = "default_reputation_max_candidates")]
    pub max_candidates_per_rotation: u32,
    /// 两轮换 IP 之间的最小间隔。一轮没找到干净 IP 时按 2 倍递增，封顶 1 小时。
    #[serde(
        with = "humantime_serde",
        default = "default_reputation_rotation_cooldown"
    )]
    pub rotation_cooldown: Duration,
    /// 每小时最多发起多少轮换 IP，防止在整段 IP 都被标记时无休止地注册账户。
    #[serde(default = "default_reputation_max_rotations_per_hour")]
    pub max_rotations_per_hour: u32,
    /// 换 IP 成功后是否向 Cloudflare 注销被替换下来的旧账户（在旧隧道 drain
    /// 结束之后执行）。探测后没被采用的候选账户无论此项如何都会被注销。
    /// `identities/` 身份池里的账户永远不会被注销。
    ///
    /// 使用 WARP+ license 时务必保持开启：一个 license 最多绑定 5 台设备，
    /// 不注销旧设备的话换几次 IP 之后就无法再注册。
    #[serde(default = "default_true")]
    pub delete_replaced_account: bool,
    /// 出口 IP 被 Google 当成中国大陆 IP（`www.google.com` 被引到
    /// `google.com.hk`，俗称「送中」）时是否同样换 IP。
    #[serde(default = "default_true")]
    pub detect_cn_region: bool,
    /// 连续多少轮都换不到「非中国大陆」的出口，就暂停因地区换 IP。
    ///
    /// Cloudflare 让 WARP 出口 IP 的地理位置跟随本机的真实位置：本机 IP 自己被
    /// 归到中国大陆时，换多少个账户拿到的都还是同一类地址。没有这个上限就会
    /// 白白注册账户。
    #[serde(default = "default_reputation_cn_region_give_up_after")]
    pub cn_region_give_up_after: u32,
    /// 暂停多久之后再试一轮（那一轮仍然换不到就接着暂停）。暂停期间检测照常
    /// 进行，人机验证触发的换 IP 不受影响。
    #[serde(
        with = "humantime_serde",
        default = "default_reputation_cn_region_pause"
    )]
    pub cn_region_pause: Duration,
}

fn default_reputation_check_interval() -> Duration {
    Duration::from_secs(300)
}

fn default_reputation_recheck_delay() -> Duration {
    Duration::from_secs(20)
}

fn default_reputation_confirm_checks() -> u32 {
    2
}

fn default_reputation_timeout() -> Duration {
    Duration::from_secs(10)
}

/// 首页和搜索页都探。Google 对两者的拦截是分开判断的：实际出现过首页要求人机
/// 验证而搜索页照常返回结果的情况，只探搜索页就发现不了（v0.5.2 起加上首页）。
fn default_reputation_urls() -> Vec<String> {
    vec![
        "https://www.google.com/".to_owned(),
        "https://www.google.com/search?q={q}&hl=en".to_owned(),
    ]
}

fn default_reputation_user_agent() -> String {
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) \
     Chrome/142.0.0.0 Safari/537.36"
        .to_owned()
}

fn default_reputation_max_candidates() -> u32 {
    4
}

fn default_reputation_rotation_cooldown() -> Duration {
    Duration::from_secs(300)
}

fn default_reputation_max_rotations_per_hour() -> u32 {
    4
}

fn default_reputation_cn_region_give_up_after() -> u32 {
    3
}

fn default_reputation_cn_region_pause() -> Duration {
    Duration::from_secs(12 * 60 * 60)
}

impl Default for ReputationConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            check_interval: default_reputation_check_interval(),
            recheck_delay: default_reputation_recheck_delay(),
            confirm_checks: default_reputation_confirm_checks(),
            timeout: default_reputation_timeout(),
            urls: default_reputation_urls(),
            user_agent: default_reputation_user_agent(),
            max_candidates_per_rotation: default_reputation_max_candidates(),
            rotation_cooldown: default_reputation_rotation_cooldown(),
            max_rotations_per_hour: default_reputation_max_rotations_per_hour(),
            delete_replaced_account: true,
            detect_cn_region: true,
            cn_region_give_up_after: default_reputation_cn_region_give_up_after(),
            cn_region_pause: default_reputation_cn_region_pause(),
        }
    }
}

/// 出口地址族：新连接走 WARP 的 IPv4 出口还是 IPv6 出口。
///
/// 一个 WARP 账户的 IPv4 出口和 IPv6 出口是两个不同的 IP，Google 对它们的判断
/// 经常不一样（比如 IPv4 被当成中国大陆 IP，而 IPv6 完全正常）。决策逻辑见
/// `crate::family`。
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct EgressConfig {
    /// 用哪一族，见 [`FamilyMode`]。
    #[serde(default)]
    pub family: FamilyMode,
    /// 选定了某一族之后，遇到这一族到不了的目标（比如只用 IPv6 时访问一个只有
    /// IPv4 地址的网站）怎么办：`false`（默认）= 这类目标仍然走另一族；`true` =
    /// 直接拒绝。两族都用的时候这一项不起作用。
    #[serde(default)]
    pub strict_family: bool,
}

/// `[egress] family` 的取值。
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum FamilyMode {
    /// 按信誉检测的结果自动选：只用通过检测的那一族；两族一样好（或一样糟）时
    /// 两族都用。需要 `[reputation] enabled = true`，否则等同于 `dual`。
    #[default]
    Auto,
    /// 两族都用：IPv6 优先，稍慢一点就并行试 IPv4，谁先连上用谁（v0.5.2 及之前
    /// 的行为）。任意一族有问题都算出口有问题。
    Dual,
    /// 只用 IPv6：有 IPv6 地址的目标只走 IPv6，不会因为慢而退回 IPv4。
    Ipv6,
    /// 只用 IPv4：有 IPv4 地址的目标只走 IPv4。
    Ipv4,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RecoveryConfig {
    pub reconnect_after: u8,
    pub rebuild_config_after: u8,
    pub reregister_after: u8,
    pub rotate_identity_after: u8,
    #[serde(with = "humantime_serde")]
    pub backoff_min: Duration,
    #[serde(with = "humantime_serde")]
    pub backoff_max: Duration,
}

impl Default for RecoveryConfig {
    fn default() -> Self {
        Self {
            reconnect_after: 1,
            rebuild_config_after: 3,
            reregister_after: 5,
            rotate_identity_after: 10,
            backoff_min: Duration::from_millis(500),
            backoff_max: Duration::from_secs(30),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MetricsConfig {
    pub enabled: bool,
    pub bind: SocketAddr,
}

impl Default for MetricsConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            bind: "127.0.0.1:9090".parse().unwrap(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct HotReloadConfig {
    #[serde(default)]
    pub enabled: bool,
}

/// DoS 防护与资源限制
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LimitsConfig {
    /// 同时在飞 SOCKS5 连接上限；满后新连接立刻关闭并记 metric
    #[serde(default = "default_max_concurrent_connections")]
    pub max_concurrent_connections: usize,
    /// 同时处于 DNS/上游 TCP 建连阶段的请求上限。失败线路上的拨号会持有
    /// smoltcp socket RX/TX buffer，必须单独限流，避免重试风暴放大内存占用。
    #[serde(default = "default_max_pending_dials")]
    pub max_pending_dials: usize,
    /// SOCKS5 握手（含 read_command）超时；超时即关
    #[serde(with = "humantime_serde")]
    pub handshake_timeout: Duration,
    /// 从开始拨第一个候选到整体失败的总时限，覆盖所有 Happy Eyeballs 尝试。
    #[serde(with = "humantime_serde", default = "default_connect_timeout")]
    pub connect_timeout: Duration,
    /// 相邻候选的错峰启动间隔。
    #[serde(with = "humantime_serde", default = "default_happy_eyeballs_delay")]
    pub happy_eyeballs_delay: Duration,
    /// 单个目标最多尝试多少条 DNS 候选，防止恶意响应放大资源占用。
    #[serde(default = "default_max_dial_candidates")]
    pub max_dial_candidates: usize,
    /// 同一客户端拨号同时在飞的候选上限。
    #[serde(default = "default_max_parallel_dials")]
    pub max_parallel_dials: usize,
    /// 双向 relay 的 idle 超时；上下行都无数据传输到达时关连接
    #[serde(with = "humantime_serde")]
    pub idle_timeout: Duration,
    /// SOCKS TCP relay 每次读写使用的 buffer 大小。
    #[serde(default = "default_relay_buffer_size")]
    pub relay_buffer_size: usize,
    /// 鉴权失败后延迟，缓解暴破
    #[serde(with = "humantime_serde")]
    pub auth_fail_sleep: Duration,
    /// v0.3.2：双向 relay 中一侧退出后，给对端的「优雅退出」窗口；超时则 abort。
    /// 默认 500ms（对端正常会在毫秒级响应 CancellationToken + shutdown，grace 只是兜底）。
    #[serde(with = "humantime_serde", default = "default_relay_close_grace")]
    pub relay_close_grace: Duration,
}

/// v0.4.7：64KiB → 32KiB。relay 每条连接分配上下行各一块。
pub(crate) const DEFAULT_RELAY_BUFFER_BYTES: usize = 32 * 1024;

fn default_relay_buffer_size() -> usize {
    DEFAULT_RELAY_BUFFER_BYTES
}

/// v0.4.7：128 → 512。
///
/// 这个信号量只覆盖「DNS 解析 + 上游建连」，进入 relay 就释放，所以它约束的是
/// **建连速率**而非并发数：`max_pending_dials / connect_timeout` 就是每秒能接纳
/// 的新连接上限。旧的 128/12s 在拨号大面积超时时会把速率压到 10.7 次/秒，其余
/// 全部秒拒——现场那次故障里 40.9 次/秒的 dial_pressure 拒绝就是这么来的。
/// 512/8s = 64 次/秒，正常路径（握手 50-300ms）下实际可达 1700+ 次/秒。
fn default_max_pending_dials() -> usize {
    512
}

/// v0.4.7：12s → 8s。
///
/// WARP 隧道内的 TCP 握手正常在 50-300ms 完成，8s 有 25 倍余量。缩短它同时抬高了
/// 拨号池在故障期的周转率（见 [`default_max_pending_dials`]），让「一个坏目标拖垮
/// 整个端口」的窗口变窄。
fn default_connect_timeout() -> Duration {
    Duration::from_secs(8)
}

fn default_happy_eyeballs_delay() -> Duration {
    Duration::from_millis(200)
}

fn default_max_dial_candidates() -> usize {
    8
}

fn default_max_parallel_dials() -> usize {
    2
}

fn default_relay_close_grace() -> Duration {
    Duration::from_millis(500)
}

impl Default for LimitsConfig {
    fn default() -> Self {
        Self {
            max_concurrent_connections: default_max_concurrent_connections(),
            max_pending_dials: default_max_pending_dials(),
            handshake_timeout: Duration::from_secs(10),
            connect_timeout: default_connect_timeout(),
            happy_eyeballs_delay: default_happy_eyeballs_delay(),
            max_dial_candidates: default_max_dial_candidates(),
            max_parallel_dials: default_max_parallel_dials(),
            idle_timeout: Duration::from_secs(300),
            relay_buffer_size: default_relay_buffer_size(),
            auth_fail_sleep: Duration::from_secs(1),
            relay_close_grace: default_relay_close_grace(),
        }
    }
}

/// DNS 解析策略
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DnsConfig {
    /// "system"（默认，宿主 DNS，最快但泄漏域名）|
    /// "tunnel"（隧道内 UDP 拨 servers，更隐私，多一跳 RTT；带缓存后几乎无感）
    pub mode: DnsMode,
    /// mode = "tunnel" 时使用的 DNS server 列表（IPv4:port）
    pub servers: Vec<SocketAddr>,
    /// 单次 DNS 查询超时
    #[serde(with = "humantime_serde")]
    pub timeout: Duration,
    /// 有界缓存 TTL；命中跳过 DNS 查询
    #[serde(with = "humantime_serde")]
    pub cache_ttl: Duration,
    /// Negative cache TTL：解析失败（NXDOMAIN / 超时 / 无该 qtype 记录）后的短暂缓存
    /// 时间。防止失败域名被反复打 DNS。建议很短（默认 5s），故意失败的客户端最多
    /// 5s 后能恢复。
    #[serde(with = "humantime_serde", default = "default_dns_negative_ttl")]
    pub negative_ttl: Duration,
    /// DNS 缓存条目硬上限，避免客户端用随机域名让 HashMap 无界增长。
    #[serde(default = "default_dns_max_cache_entries")]
    pub max_cache_entries: usize,
}

fn default_dns_negative_ttl() -> Duration {
    Duration::from_secs(5)
}

fn default_dns_max_cache_entries() -> usize {
    4096
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum DnsMode {
    System,
    Tunnel,
}

impl Default for DnsConfig {
    fn default() -> Self {
        Self {
            mode: DnsMode::System,
            servers: vec!["1.1.1.1:53".parse().unwrap(), "1.0.0.1:53".parse().unwrap()],
            timeout: Duration::from_secs(3),
            cache_ttl: Duration::from_secs(60),
            negative_ttl: default_dns_negative_ttl(),
            max_cache_entries: default_dns_max_cache_entries(),
        }
    }
}

impl Config {
    /// 按 默认值 → `config.toml`（存在时）→ `WARP_RUST_*` 环境变量 三层叠加加载。
    ///
    /// 返回 `crate::error::Result<Self>` 而非 `Result<Self, figment::Error>`：
    ///   1) figment::Error 大小 208 B，直接当 Err 类型会让本函数签名触发
    ///      clippy::result_large_err（默认阈值 128 B），与 Error::Figment 是否 Box
    ///      无关；
    ///   2) 不再向 caller 泄漏配置后端实现细节；
    ///   3) main.rs / config_watch.rs 里原本就是 `?` 立刻转 crate Error，所以
    ///      caller 端零改动、行为不变。
    pub fn load(path: Option<&Path>) -> crate::error::Result<Self> {
        let mut user = Figment::new();
        if let Some(p) = path {
            if p.exists() {
                user = user.merge(Toml::file(p));
            }
        }
        let user = user.merge(Env::prefixed("WARP_RUST_").split("__"));
        Self::from_user_sources(user, total_system_memory_bytes())
    }

    /// 把用户提供的配置（文件 + 环境变量）叠到默认值上，并补全「留空 = 自适应」
    /// 的字段。物理内存作为参数注入，便于单测覆盖各种内存规模。
    fn from_user_sources(
        user: Figment,
        total_memory_bytes: Option<usize>,
    ) -> crate::error::Result<Self> {
        let mut cfg: Config = Figment::from(Serialized::defaults(Config::default()))
            .merge(&user)
            .extract()?;
        // 默认值层里的并发上限是按默认 buffer 算的。用户没写这一项时，必须按
        // 他实际配置的 buffer 重算，否则算出来的值过不了内存护栏。
        if user
            .find_value("limits.max_concurrent_connections")
            .is_err()
        {
            cfg.limits.max_concurrent_connections = adaptive_max_concurrent_connections(
                cfg.warp.tcp_buffer_size,
                cfg.limits.relay_buffer_size,
                cfg.limits.max_pending_dials,
                cfg.limits.max_parallel_dials,
                total_memory_bytes,
            );
            // 极小内存的机器上自动并发可能低于默认的建连上限；建连上限也没写时
            // 跟着收紧，而不是让两个都没人写过的默认值互相校验不过。
            if user.find_value("limits.max_pending_dials").is_err() {
                cfg.limits.max_pending_dials = cfg
                    .limits
                    .max_pending_dials
                    .min(cfg.limits.max_concurrent_connections);
            }
        }
        Ok(cfg)
    }

    /// 内存护栏：满并发时的连接缓冲与物理内存比对。物理内存作为参数注入，便于
    /// 单测覆盖各种内存规模。
    fn check_memory_guard(&self, total_memory_bytes: Option<usize>) -> Result<(), String> {
        let capacity = self.connection_buffer_bytes();
        // 与本机物理内存比对，而不是只跟一个写死的 2GiB 比。
        //
        // 这些 buffer 不是「按需增长」：smoltcp 的 SocketBuffer 在 socket 创建时就
        // `vec![0u8; N]` 预分配，relay 每条连接也各分配上下行两块。所以满并发时
        // capacity 是实打实要占的物理内存，配错了直接 OOM 而不是变慢。
        match total_memory_bytes {
            Some(total) => {
                let ratio = capacity as f64 / total as f64;
                if ratio >= MEMORY_GUARD_REFUSE_PERCENT as f64 / 100.0 {
                    return Err(format!(
                        "[limits] 满并发时连接缓冲约需 {:.1} GiB，达到本机内存 {:.1} GiB 的 {:.0}%，\
                         启动后极可能 OOM。请删掉 max_concurrent_connections 这一行\
                         （留空时按内存和实际 buffer 自动推算）或把它调低，或减小 \
                         [warp] tcp_buffer_size / [limits] relay_buffer_size。\
                         参考：每条连接占用 = 2×tcp_buffer_size + 2×relay_buffer_size",
                        capacity as f64 / 1073741824.0,
                        total as f64 / 1073741824.0,
                        ratio * 100.0
                    ));
                }
                if ratio >= 0.5 {
                    tracing::warn!(
                        estimated_capacity_bytes = capacity,
                        total_memory_bytes = total,
                        percent = format!("{:.0}%", ratio * 100.0),
                        "满并发时连接缓冲将占用超过一半物理内存；请确认这是有意为之"
                    );
                }
            }
            None => {
                if capacity > 2 * 1024 * 1024 * 1024usize {
                    tracing::warn!(
                        estimated_capacity_bytes = capacity,
                        "配置的理论连接缓冲容量超过 2GiB；请调低 tcp_buffer_size、relay_buffer_size 或并发上限"
                    );
                }
            }
        }
        Ok(())
    }

    /// 满并发时连接缓冲要占的内存（字节）。
    fn connection_buffer_bytes(&self) -> usize {
        connection_buffer_bytes(
            self.warp.tcp_buffer_size,
            self.limits.relay_buffer_size,
            self.limits.max_concurrent_connections,
            self.limits.max_pending_dials,
            self.limits.max_parallel_dials,
        )
    }

    /// 启动前安全校验：拒绝公网（非 loopback）+ 无鉴权组合。
    /// 用户若清楚自己在做什么，可设环境变量 `WARP_RUST_ALLOW_OPEN_PROXY=1` 跳过。
    ///
    /// v0.3.2 起，容器内 `0.0.0.0` 例外**额外**需要 `WARP_RUST_TRUSTED_HOST_NET=1`
    /// —— 语义即「部署方已用宿主 `-p 127.0.0.1:...` 限定，对宿主网络栈安全负责」。
    /// 仓库 `scripts/run-docker.sh`、`docker-compose.yml`、`scripts/quickstart.sh`
    /// 都显式注入此 env；走仓库脚本的用户完全无感。手搓 `docker run -p 1080:1080
    /// ghcr.io/...` 且不带 auth 的高危姿势会被堵住（v0.3.2 BREAKING change）。
    pub fn validate(&self) -> Result<(), String> {
        self.validate_with_container(detect_container())
    }

    /// 与 [`Self::validate`] 等价，但容器探测结果作为参数注入，便于单测覆盖两条分支。
    /// 内部读取 `WARP_RUST_TRUSTED_HOST_NET` env 后转交 [`Self::validate_with`]。
    pub fn validate_with_container(&self, is_container: bool) -> Result<(), String> {
        let trusted_host_net =
            std::env::var("WARP_RUST_TRUSTED_HOST_NET").ok().as_deref() == Some("1");
        self.validate_with(is_container, trusted_host_net)
    }

    /// 纯函数版校验：容器探测与「是否信任宿主网络」均由参数注入，**不读任何 env**。
    /// 单测直接调这个版本，避免 process-global env 在并行 cargo test 中互相污染。
    /// （ALLOW_OPEN_PROXY env 仍读，但作为显式 escape hatch，测试默认不触发该路径。）
    pub fn validate_with(&self, is_container: bool, trusted_host_net: bool) -> Result<(), String> {
        let ip = self.server.bind.ip();
        if !ip.is_loopback() && self.server.auth.is_none() {
            // 1) 用户显式声明接受风险，最高优先级（保留 v0.1.1 起的公共契约）
            if std::env::var("WARP_RUST_ALLOW_OPEN_PROXY").ok().as_deref() == Some("1") {
                tracing::warn!(
                    bind = %self.server.bind,
                    "WARP_RUST_ALLOW_OPEN_PROXY=1：跳过开放代理校验（你已显式接受高风险）"
                );
                counter!(M_OPEN_PROXY_ALLOWED).increment(1);
            // 2) 容器内 + 0.0.0.0 + 显式声明信任宿主网络 → 放行（warn + counter）。
            //    代码看不到宿主 -p，必须由部署方对宿主 loopback 限定负责。
            //    仅放行 IPv4 0.0.0.0；IPv6 :: 仍按原策略拒绝（双栈公网监听不在此例外里）。
            } else if is_container
                && ip == std::net::IpAddr::V4(Ipv4Addr::UNSPECIFIED)
                && trusted_host_net
            {
                tracing::warn!(
                    bind = %self.server.bind,
                    trusted_host_net = true,
                    "容器内监听 0.0.0.0 + 无 [server.auth] + WARP_RUST_TRUSTED_HOST_NET=1：\
                     放行；假设宿主 -p 已限定到 loopback（如 -p 127.0.0.1:1080:1080）。\
                     若实际用 -p 0.0.0.0:1080:1080 或 -p 1080:1080 暴露到公网，等于开放代理"
                );
                counter!(M_CONTAINER_OPEN_PROXY_WARN).increment(1);
                counter!(M_OPEN_PROXY_ALLOWED).increment(1);
            } else {
                // 容器场景下额外提示 trusted-host-net 这条出路；非容器场景不提（无意义）。
                let container_hint = if is_container
                    && ip == std::net::IpAddr::V4(Ipv4Addr::UNSPECIFIED)
                {
                    "\n  · 容器场景（v0.3.2+）：若宿主侧已用 `-p 127.0.0.1:<port>:<port>` 限定到 loopback，\
                     可设环境变量 WARP_RUST_TRUSTED_HOST_NET=1 表示你对宿主网络栈负责。\
                     仓库 scripts/run-docker.sh / docker-compose.yml / scripts/quickstart.sh 已默认注入；\
                     裸 `docker run` 或自定义部署需自己加。"
                } else {
                    ""
                };
                return Err(format!(
                    "拒绝启动：server.bind = {} 不是 loopback，但 [server.auth] 为空。\n  \
                     这等于把无鉴权的 SOCKS5 暴露给互联网。\n  \
                     · 改回本机：把 bind 改成 127.0.0.1:<port>\n  \
                     · 启用鉴权：在 config.toml 加 [server.auth] username/password（≥16 位强密码）\n  \
                     · 显式覆盖（不推荐）：设置环境变量 WARP_RUST_ALLOW_OPEN_PROXY=1{}",
                    self.server.bind,
                    container_hint,
                ));
            }
        }
        // metrics 端口同样校验：含运营信息，公网暴露不可（无 metrics 鉴权机制）
        let m = self.metrics.bind.ip();
        if self.metrics.enabled && !m.is_loopback() {
            tracing::warn!(
                bind = %self.metrics.bind,
                "metrics 监听非 loopback；建议改为 127.0.0.1:9090 或通过反代/SSH 转发访问"
            );
        }
        if self.warp.mtu < 576 || self.warp.mtu > 1420 {
            return Err(format!(
                "[warp] mtu = {} 超出建议范围；请使用 576..=1420，WARP 常用 1280 或 1420",
                self.warp.mtu
            ));
        }
        if self.health.targets.is_empty()
            || self.health.min_successes == 0
            || self.health.min_successes > self.health.targets.len()
        {
            return Err(format!(
                "[health] min_successes={} 必须在 1..=targets.len()={} 范围内",
                self.health.min_successes,
                self.health.targets.len()
            ));
        }
        if self.health.interval.is_zero() || self.health.timeout.is_zero() {
            return Err("[health] interval 和 timeout 必须大于 0".into());
        }
        for host in &self.health.canary_hosts {
            if crate::health::parse_host_port(host).is_none() {
                return Err(format!(
                    "[health] canary_hosts 里的 {host:?} 不是合法的 `域名:端口`"
                ));
            }
        }
        if self.warp.netstack_shards > 16 {
            return Err(format!(
                "[warp] netstack_shards = {} 超出 0..=16（0 表示按 CPU 核数自动选择）",
                self.warp.netstack_shards
            ));
        }
        if self.reputation.enabled {
            let r = &self.reputation;
            if r.urls.is_empty() {
                return Err("[reputation] 启用时 urls 不能为空".into());
            }
            for url in &r.urls {
                if let Err(e) = crate::reputation::ProbeUrl::parse(url) {
                    return Err(format!("[reputation] urls 里的 {url:?} 无效：{e}"));
                }
            }
            if r.check_interval < Duration::from_secs(30) {
                return Err(
                    "[reputation] check_interval 不能小于 30s；探测过于频繁本身就会被当成异常流量"
                        .into(),
                );
            }
            if r.timeout.is_zero() || r.recheck_delay.is_zero() {
                return Err("[reputation] timeout 和 recheck_delay 必须大于 0".into());
            }
            if !(1..=10).contains(&r.confirm_checks) {
                return Err("[reputation] confirm_checks 必须在 1..=10".into());
            }
            if !(1..=10).contains(&r.max_candidates_per_rotation) {
                return Err("[reputation] max_candidates_per_rotation 必须在 1..=10".into());
            }
            if !(1..=30).contains(&r.max_rotations_per_hour) {
                return Err("[reputation] max_rotations_per_hour 必须在 1..=30".into());
            }
            if r.rotation_cooldown < Duration::from_secs(30) {
                return Err("[reputation] rotation_cooldown 不能小于 30s".into());
            }
            if r.detect_cn_region {
                if !(1..=20).contains(&r.cn_region_give_up_after) {
                    return Err("[reputation] cn_region_give_up_after 必须在 1..=20".into());
                }
                if r.cn_region_pause < Duration::from_secs(10 * 60) {
                    return Err(
                        "[reputation] cn_region_pause 不能小于 10m；它的作用就是不让程序反复注册账户"
                            .into(),
                    );
                }
            }
            if r.user_agent.trim().is_empty()
                || r.user_agent.bytes().any(|b| b == b'\r' || b == b'\n')
            {
                return Err("[reputation] user_agent 不能为空，也不能包含换行".into());
            }
        }
        if self.recovery.reconnect_after == 0
            || self.recovery.reconnect_after > self.recovery.rebuild_config_after
            || self.recovery.rebuild_config_after > self.recovery.reregister_after
            || self.recovery.reregister_after > self.recovery.rotate_identity_after
        {
            return Err(
                "[recovery] 阈值必须非零并按 reconnect <= rebuild <= reregister <= rotate 排列"
                    .into(),
            );
        }
        if self.recovery.backoff_min > self.recovery.backoff_max {
            return Err("[recovery] backoff_min 不能大于 backoff_max".into());
        }
        if self.warp.tcp_buffer_size < 65_535 {
            return Err(format!(
                "[warp] tcp_buffer_size = {} 太小；至少 65535，推荐 262144",
                self.warp.tcp_buffer_size
            ));
        }
        if self.warp.tcp_buffer_size > 8 * 1024 * 1024 {
            return Err(format!(
                "[warp] tcp_buffer_size = {} 过大；上限 8388608",
                self.warp.tcp_buffer_size
            ));
        }
        if self.limits.relay_buffer_size < 4096 {
            return Err(format!(
                "[limits] relay_buffer_size = {} 太小；至少 4096，推荐 65536",
                self.limits.relay_buffer_size
            ));
        }
        if self.limits.relay_buffer_size > 1024 * 1024 {
            return Err(format!(
                "[limits] relay_buffer_size = {} 过大；上限 1048576",
                self.limits.relay_buffer_size
            ));
        }
        if !(1..=16_384).contains(&self.limits.max_concurrent_connections) {
            return Err(format!(
                "[limits] max_concurrent_connections = {} 超出 1..=16384",
                self.limits.max_concurrent_connections
            ));
        }
        if self.limits.max_pending_dials == 0
            || self.limits.max_pending_dials > self.limits.max_concurrent_connections
        {
            return Err(format!(
                "[limits] max_pending_dials={} 必须在 1..=max_concurrent_connections={} 范围内",
                self.limits.max_pending_dials, self.limits.max_concurrent_connections
            ));
        }
        if self.limits.connect_timeout.is_zero() {
            return Err("[limits] connect_timeout 必须大于 0".into());
        }
        if self.limits.handshake_timeout.is_zero() || self.limits.idle_timeout.is_zero() {
            return Err("[limits] handshake_timeout 和 idle_timeout 必须大于 0".into());
        }
        if self.limits.happy_eyeballs_delay.is_zero() {
            return Err("[limits] happy_eyeballs_delay 必须大于 0".into());
        }
        if !(1..=32).contains(&self.limits.max_dial_candidates) {
            return Err("[limits] max_dial_candidates 必须在 1..=32".into());
        }
        if !(1..=4).contains(&self.limits.max_parallel_dials) {
            return Err("[limits] max_parallel_dials 必须在 1..=4".into());
        }
        let max_dial_ports = self
            .limits
            .max_pending_dials
            .saturating_mul(self.limits.max_parallel_dials.saturating_sub(1));
        if self
            .limits
            .max_concurrent_connections
            .saturating_add(max_dial_ports)
            > 32_768
        {
            return Err(
                "[limits] max_concurrent_connections + max_pending_dials * (max_parallel_dials - 1) 不能超过 32768（用户态 TCP 临时端口容量）"
                    .into(),
            );
        }
        if self.dns.max_cache_entries == 0 || self.dns.max_cache_entries > 1_000_000 {
            return Err("[dns] max_cache_entries 必须在 1..=1000000".into());
        }
        if self.dns.timeout.is_zero() {
            return Err("[dns] timeout 必须大于 0".into());
        }
        if self.dns.mode == DnsMode::Tunnel && self.dns.servers.is_empty() {
            return Err("[dns] mode=tunnel 时 servers 不能为空".into());
        }
        self.check_memory_guard(total_system_memory_bytes())?;
        // 鉴权字段健全性
        if let Some(auth) = &self.server.auth {
            if auth.username.is_empty() || auth.password.is_empty() {
                return Err("[server.auth] username 或 password 不能为空".into());
            }
            if auth.password.len() < 8 {
                return Err(format!(
                    "[server.auth] password 长度仅 {}，至少 8 位；推荐 ≥16 位强密码",
                    auth.password.len()
                ));
            }
            if !ip.is_loopback() {
                let strong = auth.password.len() >= 16
                    && auth.password.bytes().any(|c| c.is_ascii_lowercase())
                    && auth.password.bytes().any(|c| c.is_ascii_uppercase())
                    && auth.password.bytes().any(|c| c.is_ascii_digit());
                if !strong {
                    return Err(
                        "公网监听的 [server.auth] password 必须至少 16 位，并包含大小写字母和数字"
                            .into(),
                    );
                }
            }
        }
        Ok(())
    }
}

/// 容器环境探测：用于把 validate 的开放代理拒绝放宽为 warn。
///
/// 命中任一即认为是容器：
/// - 存在 `/.dockerenv`（Docker / 多数 OCI runtime 都会写）
/// - `/proc/1/cgroup` 含 `docker` / `containerd` / `kubepods` / `podman` / `lxc`
///
/// 故意不读 env（PID/HOSTNAME 之类太脆），有 io；测试请走 `validate_with_container`。
fn detect_container() -> bool {
    if std::path::Path::new("/.dockerenv").exists() {
        return true;
    }
    if let Ok(cg) = std::fs::read_to_string("/proc/1/cgroup") {
        for marker in ["docker", "containerd", "kubepods", "podman", "lxc"] {
            if cg.contains(marker) {
                return true;
            }
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg_with(bind: &str, auth: Option<(&str, &str)>) -> Config {
        let mut c = Config::default();
        c.server.bind = bind.parse().unwrap();
        c.server.auth = auth.map(|(u, p)| AuthConfig {
            username: u.into(),
            password: p.into(),
        });
        c
    }

    #[test]
    fn validate_loopback_no_auth_ok() {
        assert!(cfg_with("127.0.0.1:1080", None).validate().is_ok());
    }

    #[test]
    fn validate_public_no_auth_rejected() {
        let err = cfg_with("0.0.0.0:1080", None).validate().unwrap_err();
        assert!(err.contains("拒绝启动"));
    }

    #[test]
    fn validate_public_with_auth_ok() {
        assert!(cfg_with("0.0.0.0:1080", Some(("u", "MyStrongPass123!")))
            .validate()
            .is_ok());
    }

    #[test]
    fn validate_weak_password_rejected() {
        let err = cfg_with("0.0.0.0:1080", Some(("u", "short")))
            .validate()
            .unwrap_err();
        assert!(err.contains("password"));
    }

    #[test]
    fn validate_public_long_but_low_entropy_password_rejected() {
        let err = cfg_with("0.0.0.0:1080", Some(("u", "aaaaaaaaaaaaaaaaaaaa")))
            .validate()
            .unwrap_err();
        assert!(err.contains("大小写"));
    }

    #[test]
    fn validate_rejects_dial_concurrency_beyond_port_capacity() {
        let mut cfg = Config::default();
        cfg.limits.max_concurrent_connections = 16_384;
        cfg.limits.max_pending_dials = 16_384;
        cfg.limits.max_parallel_dials = 4;
        let err = cfg.validate().unwrap_err();
        assert!(err.contains("32768"));
    }

    #[test]
    fn validate_rejects_pending_dials_above_connection_limit() {
        let mut cfg = Config::default();
        cfg.limits.max_concurrent_connections = 64;
        cfg.limits.max_pending_dials = 65;
        let err = cfg.validate().unwrap_err();
        assert!(err.contains("max_pending_dials"));
    }
}

#[cfg(test)]
mod container_tests {
    use super::*;

    fn cfg(bind: &str) -> Config {
        let mut c = Config::default();
        c.server.bind = bind.parse().unwrap();
        c.server.auth = None;
        c
    }

    // 所有测试都走 validate_with(is_container, trusted_host_net) 直接传参，
    // 不动 process-global env —— 这样和 cargo 默认并行 test 完美兼容，
    // 也不需要 Mutex 串行（参见 v0.3.2 regression review 的核心要求）。

    #[test]
    fn validate_container_v4_no_auth_with_trust_ok() {
        // 容器 + 0.0.0.0 + 无 auth + 显式信任宿主网络 → 放行（warn + counter）
        assert!(cfg("0.0.0.0:1080").validate_with(true, true).is_ok());
    }

    #[test]
    fn validate_container_v4_no_auth_without_trust_rejected() {
        // 关键回归（v0.3.2 新增）：容器 + 0.0.0.0 + 无 auth + 未信任 → 拒绝。
        // 这条直接堵住裸 `docker run -p 1080:1080 ghcr.io/...` 把无鉴权 SOCKS5
        // 挂到宿主 INADDR_ANY 的开放代理姿势（用户决策：Dockerfile 不设默认 ENV，
        // 强制部署方显式 opt-in，BREAKING change）。
        let err = cfg("0.0.0.0:1080").validate_with(true, false).unwrap_err();
        assert!(err.contains("拒绝启动"));
        assert!(
            err.contains("WARP_RUST_TRUSTED_HOST_NET"),
            "容器场景的错误消息必须提示 trusted-host-net 这条出路；实际：{err}"
        );
        // 同时保留 ALLOW_OPEN_PROXY 这条已发布契约的提示
        assert!(err.contains("WARP_RUST_ALLOW_OPEN_PROXY"));
    }

    #[test]
    fn validate_non_container_v4_no_auth_still_rejected() {
        // 主机直跑：即便 trusted=true 也必须拒绝 —— trust 只对容器+0.0.0.0 组合生效。
        let err = cfg("0.0.0.0:1080").validate_with(false, true).unwrap_err();
        assert!(err.contains("拒绝启动"));
    }

    #[test]
    fn validate_container_v6_unspecified_still_rejected() {
        // 容器例外仅覆盖 IPv4 0.0.0.0；:: 仍走原策略，即便 trusted=true 也拒
        let err = cfg("[::]:1080").validate_with(true, true).unwrap_err();
        assert!(err.contains("拒绝启动"));
    }
}

#[cfg(test)]
mod adaptive_concurrency_tests {
    use super::*;

    /// 自适应默认值必须始终落在 validate() 接受的区间内，否则「用默认配置
    /// 启动」会被自己的校验拒绝——v0.4.7 的固定 4096 就是这么把 1GiB 机器
    /// 挡在门外的。
    #[test]
    fn adaptive_default_is_always_within_validated_range() {
        let value = default_max_concurrent_connections();
        assert!(
            (1..=16_384).contains(&value),
            "自适应默认值 {value} 落在 validate 的 1..=16384 之外"
        );
        // 历史下限 1024 只在内存放得下时才适用（v0.5.2 起小内存机器按 75% 封顶）。
        if total_system_memory_bytes().is_some_and(|total| total >= 1024 * 1024 * 1024) {
            assert!(value >= 1024, "不应弱于历史默认 1024，实际 {value}");
        }
    }

    /// 默认配置在**任何**内存规模下都必须能通过 validate。
    ///
    /// 这是 v0.4.7 回归的直接回归测试：那一版默认 4096 × 320KiB = 1.38GiB，
    /// 在 1GiB 机器上占 138%，被内存护栏判为「极可能 OOM」而拒绝启动。
    #[test]
    fn default_config_passes_its_own_memory_guard() {
        let cfg = Config::default();
        let per_conn = cfg.warp.tcp_buffer_size * 2 + cfg.limits.relay_buffer_size * 2;
        let established = per_conn * cfg.limits.max_concurrent_connections;
        let extra_dial = cfg.warp.tcp_buffer_size
            * 2
            * cfg.limits.max_parallel_dials.saturating_sub(1)
            * cfg.limits.max_pending_dials;
        let capacity = established + extra_dial;

        if let Some(total) = total_system_memory_bytes() {
            let ratio = capacity as f64 / total as f64;
            assert!(
                ratio < 0.8,
                "默认配置的连接缓冲占物理内存 {:.0}%，会被自身的内存护栏拒绝启动\
                 （每连接 {}KiB × {} 并发）",
                ratio * 100.0,
                per_conn / 1024,
                cfg.limits.max_concurrent_connections
            );
        }
    }

    const MIB: usize = 1024 * 1024;
    const GIB: usize = 1024 * MIB;

    /// 各种内存规模：256 MiB 的小鸡到 64 GiB 的大机器，外加「1 GiB」VPS 实际
    /// 报出来的 MemTotal（比标称少几十 MiB）。
    const MEMORY_SIZES: [usize; 10] = [
        256 * MIB,
        512 * MIB,
        768 * MIB,
        961 * MIB,
        GIB,
        2 * GIB,
        4 * GIB,
        8 * GIB,
        16 * GIB,
        64 * GIB,
    ];

    fn load_with(toml: &str, total_memory_bytes: usize) -> Config {
        Config::from_user_sources(
            Figment::new().merge(Toml::string(toml)),
            Some(total_memory_bytes),
        )
        .expect("config must parse")
    }

    /// v0.5.2 修的那个问题：配置里把 buffer 写成 256KiB / 64KiB（示例配置长期就是
    /// 这么写的）而没写并发上限，自动并发却按默认的 128KiB / 32KiB 算，乘上实际
    /// buffer 就是物理内存的 100%，被内存护栏拒绝启动。
    #[test]
    fn automatic_limit_follows_the_configured_buffer_sizes() {
        let toml = r#"
            [warp]
            tcp_buffer_size = 262144
            [limits]
            relay_buffer_size = 65536
        "#;
        for total in MEMORY_SIZES {
            let cfg = load_with(toml, total);
            assert_eq!(cfg.warp.tcp_buffer_size, 262_144);
            cfg.check_memory_guard(Some(total)).unwrap_or_else(|e| {
                panic!(
                    "{} MiB：自动并发 {} 被内存护栏拒绝：{e}",
                    total / MIB,
                    cfg.limits.max_concurrent_connections
                )
            });
            assert!(
                cfg.limits.max_pending_dials <= cfg.limits.max_concurrent_connections,
                "{} MiB：建连上限 {} 超过了并发上限 {}",
                total / MIB,
                cfg.limits.max_pending_dials,
                cfg.limits.max_concurrent_connections
            );
        }

        // 之前的算法在同一份配置上给出的值：按默认 buffer 算，护栏按实际 buffer 验。
        let mut old = load_with(toml, 2 * GIB);
        old.limits.max_concurrent_connections = adaptive_max_concurrent_connections(
            DEFAULT_TCP_BUFFER_BYTES,
            DEFAULT_RELAY_BUFFER_BYTES,
            old.limits.max_pending_dials,
            old.limits.max_parallel_dials,
            Some(2 * GIB),
        );
        assert_eq!(old.limits.max_concurrent_connections, 3276);
        let err = old.check_memory_guard(Some(2 * GIB)).unwrap_err();
        assert!(err.contains("OOM"), "{err}");

        // 现在的值：2 GiB、每连接 640KiB → 一半内存能放 1638 条。
        assert_eq!(
            load_with(toml, 2 * GIB).limits.max_concurrent_connections,
            1638
        );
    }

    /// 任何 buffer 组合、任何内存规模下，自动算出来的并发上限都过得了内存护栏。
    #[test]
    fn automatic_limit_always_passes_the_memory_guard() {
        for tcp in [65_535usize, 131_072, 262_144, 1_048_576] {
            for relay in [4096usize, 32_768, 65_536, 262_144] {
                for pending in ["", "max_pending_dials = 128", "max_pending_dials = 512"] {
                    let toml = format!(
                        "[warp]\ntcp_buffer_size = {tcp}\n[limits]\nrelay_buffer_size = {relay}\n{pending}\n"
                    );
                    for total in MEMORY_SIZES {
                        let cfg = load_with(&toml, total);
                        let limit = cfg.limits.max_concurrent_connections;
                        assert!((1..=16_384).contains(&limit), "{toml} @ {total}: {limit}");
                        // 建连阶段的 buffer 自己就超过内存的情况救不了（那是用户
                        // 显式写的 max_pending_dials 太大），其余必须通过。
                        let dial_only = connection_buffer_bytes(
                            tcp,
                            relay,
                            1,
                            cfg.limits.max_pending_dials,
                            cfg.limits.max_parallel_dials,
                        );
                        if dial_only * 100 >= total * ADAPTIVE_MEMORY_CAP_PERCENT {
                            continue;
                        }
                        cfg.check_memory_guard(Some(total)).unwrap_or_else(|e| {
                            panic!(
                                "tcp={tcp} relay={relay} {pending:?} @ {} MiB：自动并发 {limit} 被拒：{e}",
                                total / MIB
                            )
                        });
                    }
                }
            }
        }
    }

    /// 默认 buffer 下的自动并发与文档里的表一致；小内存机器不再被自己的默认值
    /// 挡在门外。
    #[test]
    fn automatic_limit_with_default_buffers() {
        let limit = |total| load_with("", total).limits.max_concurrent_connections;
        assert_eq!(limit(GIB), 1638);
        assert_eq!(limit(2 * GIB), 3276);
        assert_eq!(limit(4 * GIB), 6553);
        assert_eq!(limit(8 * GIB), 13_107);
        assert_eq!(limit(16 * GIB), 16_384);
        assert_eq!(limit(64 * GIB), 16_384);

        // 512 MiB：历史下限 1024 加上建连阶段的 buffer 是内存的 87.5%，此前会被
        // 护栏拒绝启动；现在按 75% 封顶。
        let small = load_with("", 512 * MIB);
        assert_eq!(small.limits.max_concurrent_connections, 819);
        assert!(small.check_memory_guard(Some(512 * MIB)).is_ok());

        // 256 MiB：并发上限低于默认的建连上限时，建连上限跟着收紧。
        let tiny = load_with("", 256 * MIB);
        assert!(tiny.limits.max_concurrent_connections < 512);
        assert_eq!(
            tiny.limits.max_pending_dials,
            tiny.limits.max_concurrent_connections
        );
        assert!(tiny.check_memory_guard(Some(256 * MIB)).is_ok());

        // 读不到物理内存：保守的固定值。
        let unknown = Config::from_user_sources(Figment::new(), None).unwrap();
        assert_eq!(unknown.limits.max_concurrent_connections, 2048);
    }

    /// 用户显式写了并发上限就原样采用（哪怕会被护栏拒绝）——只有留空才自动算。
    #[test]
    fn explicit_limit_is_never_overridden() {
        let toml = r#"
            [warp]
            tcp_buffer_size = 262144
            [limits]
            max_concurrent_connections = 5000
            relay_buffer_size = 65536
        "#;
        let cfg = load_with(toml, GIB);
        assert_eq!(cfg.limits.max_concurrent_connections, 5000);
        assert!(cfg.check_memory_guard(Some(GIB)).is_err());
        assert!(cfg.check_memory_guard(Some(16 * GIB)).is_ok());

        // 环境变量之类的其他来源同样算显式设置。
        let cfg = Config::from_user_sources(
            Figment::new().merge(Serialized::default(
                "limits.max_concurrent_connections",
                1500usize,
            )),
            Some(64 * GIB),
        )
        .unwrap();
        assert_eq!(cfg.limits.max_concurrent_connections, 1500);

        // 显式写的建连上限不会被悄悄改小：与并发上限冲突时交给校验报错。
        let cfg = load_with("[limits]\nmax_pending_dials = 512\n", 256 * MIB);
        assert_eq!(cfg.limits.max_pending_dials, 512);
    }

    /// 推算用的每连接尺寸必须与实际默认 buffer 一致，否则自适应算出来的
    /// 并发数会系统性偏大或偏小。
    #[test]
    fn per_connection_estimate_matches_actual_defaults() {
        let cfg = Config::default();
        assert_eq!(cfg.warp.tcp_buffer_size, DEFAULT_TCP_BUFFER_BYTES);
        assert_eq!(cfg.limits.relay_buffer_size, DEFAULT_RELAY_BUFFER_BYTES);
        assert_eq!(
            2 * DEFAULT_TCP_BUFFER_BYTES + 2 * DEFAULT_RELAY_BUFFER_BYTES,
            320 * 1024,
            "每连接 320KiB 是文档与脚本里到处引用的数字，改动必须同步"
        );
    }

    /// v0.5.0 新增的配置段全部有默认值：存量配置文件里没有 `[reputation]`、
    /// 没有新的 `[warp]` / `[health]` 字段时，升级后必须照常启动并拿到默认行为。
    #[test]
    fn config_without_new_sections_gets_defaults() {
        let legacy = r#"
            [server]
            bind = "127.0.0.1:1080"
            [warp]
            data_dir = "./data"
            device_model = "warp-rust"
            mtu = 1280
            [health]
            interval = "30s"
            timeout = "8s"
        "#;
        let cfg: Config = Figment::from(Serialized::defaults(Config::default()))
            .merge(Toml::string(legacy))
            .extract()
            .expect("legacy config must still parse");
        assert!(cfg.validate().is_ok());
        assert!(cfg.reputation.enabled);
        assert_eq!(cfg.reputation.confirm_checks, 2);
        assert!(cfg.reputation.detect_cn_region);
        assert_eq!(cfg.reputation.cn_region_give_up_after, 3);
        assert_eq!(
            cfg.reputation.cn_region_pause,
            Duration::from_secs(12 * 60 * 60)
        );
        assert!(cfg.warp.reserved_bytes);
        assert_eq!(cfg.warp.netstack_shards, 0);
        assert_eq!(cfg.health.confirm_delay, Duration::from_secs(3));
        assert_eq!(cfg.health.canary_hosts.len(), 3);
    }

    /// 仓库里的两份示例配置必须能被解析并通过校验（Docker 版绑定 0.0.0.0 且
    /// 无鉴权，按容器内受信宿主网络的方式校验）。
    #[test]
    fn example_configs_parse_and_validate() {
        for (path, container) in [
            ("config.toml.example", false),
            ("config.toml.docker.example", true),
        ] {
            // 照抄示例的配置必须在任何内存规模的机器上都能启动：此前示例把 buffer
            // 写成 256KiB、并发写死 1024，小内存机器会被内存护栏拒绝。
            for total in MEMORY_SIZES {
                let cfg =
                    Config::from_user_sources(Figment::new().merge(Toml::file(path)), Some(total))
                        .unwrap_or_else(|e| panic!("{path} failed to parse: {e}"));
                cfg.check_memory_guard(Some(total)).unwrap_or_else(|e| {
                    panic!("{path} 在 {} MiB 的机器上被内存护栏拒绝：{e}", total / MIB)
                });
            }
            let cfg = Config::from_user_sources(
                Figment::new().merge(Toml::file(path)),
                total_system_memory_bytes(),
            )
            .unwrap_or_else(|e| panic!("{path} failed to parse: {e}"));
            cfg.validate_with(container, container)
                .unwrap_or_else(|e| panic!("{path} failed validation: {e}"));
            // 示例里写出来的值就是默认值：用户照抄示例不应改变内存模型。
            let limits = LimitsConfig::default();
            assert_eq!(
                (
                    cfg.warp.tcp_buffer_size,
                    cfg.limits.relay_buffer_size,
                    cfg.limits.max_pending_dials,
                    cfg.limits.connect_timeout,
                ),
                (
                    DEFAULT_TCP_BUFFER_BYTES,
                    DEFAULT_RELAY_BUFFER_BYTES,
                    limits.max_pending_dials,
                    limits.connect_timeout,
                ),
                "{path}"
            );
            assert!(cfg.reputation.enabled, "{path}");
            assert_eq!(
                cfg.reputation.urls,
                ReputationConfig::default().urls,
                "{path}：示例里的探测 URL 应与默认值一致"
            );
            // 示例里写出来的值就是默认值：用户照抄示例不应改变行为。
            let defaults = ReputationConfig::default();
            assert_eq!(
                (
                    cfg.reputation.detect_cn_region,
                    cfg.reputation.cn_region_give_up_after,
                    cfg.reputation.cn_region_pause,
                ),
                (
                    defaults.detect_cn_region,
                    defaults.cn_region_give_up_after,
                    defaults.cn_region_pause,
                ),
                "{path}"
            );
            assert_eq!(
                (cfg.egress.family, cfg.egress.strict_family),
                (FamilyMode::Auto, false),
                "{path}：示例里的 [egress] 应与默认值一致"
            );
        }
    }

    /// `[egress]`：不写就是自动；四个取值都认；写错了要报错而不是悄悄当成默认值。
    #[test]
    fn egress_family_setting() {
        let cfg = load_with("", GIB);
        assert_eq!(cfg.egress.family, FamilyMode::Auto);
        assert!(!cfg.egress.strict_family);

        for (value, expected) in [
            ("auto", FamilyMode::Auto),
            ("dual", FamilyMode::Dual),
            ("ipv6", FamilyMode::Ipv6),
            ("ipv4", FamilyMode::Ipv4),
        ] {
            let cfg = load_with(&format!("[egress]\nfamily = \"{value}\"\n"), GIB);
            assert_eq!(cfg.egress.family, expected, "{value}");
            assert!(!cfg.egress.strict_family);
            cfg.validate_with(false, false)
                .unwrap_or_else(|e| panic!("family = {value} 应当通过校验：{e}"));
        }

        let cfg = load_with("[egress]\nfamily = \"ipv6\"\nstrict_family = true\n", GIB);
        assert_eq!(cfg.egress.family, FamilyMode::Ipv6);
        assert!(cfg.egress.strict_family);

        for bad in ["v6", "IPv6", "ipv6_only", "6", ""] {
            let toml = format!("[egress]\nfamily = \"{bad}\"\n");
            assert!(
                Config::from_user_sources(Figment::new().merge(Toml::string(&toml)), Some(GIB))
                    .is_err(),
                "family = {bad:?} 应当被拒绝"
            );
        }
    }

    /// 仓库里的示例配置和会生成配置文件的脚本都不写死并发上限：写死的值不会随
    /// 机器内存和 buffer 配置变化，小内存机器上会被内存护栏拒绝启动。
    #[test]
    fn shipped_configs_leave_the_concurrency_limit_automatic() {
        for path in [
            "config.toml.example",
            "config.toml.docker.example",
            "install.sh",
            "scripts/run-binary.sh",
            "scripts/run-docker.sh",
            "scripts/quickstart.sh",
        ] {
            let text = std::fs::read_to_string(path)
                .unwrap_or_else(|e| panic!("failed to read {path}: {e}"));
            for (index, line) in text.lines().enumerate() {
                assert!(
                    !line.trim_start().starts_with("max_concurrent_connections"),
                    "{path}:{} 写死了并发上限：{line}",
                    index + 1
                );
            }
        }
    }

    #[test]
    fn reputation_settings_are_validated() {
        let ok = Config::default();
        assert!(ok.validate().is_ok());

        let mut bad = Config::default();
        bad.reputation.urls = vec!["http://www.google.com/".into()];
        assert!(bad.validate().unwrap_err().contains("[reputation]"));

        let mut bad = Config::default();
        bad.reputation.urls.clear();
        assert!(bad.validate().unwrap_err().contains("urls"));

        let mut bad = Config::default();
        bad.reputation.check_interval = Duration::from_secs(5);
        assert!(bad.validate().unwrap_err().contains("check_interval"));

        let mut bad = Config::default();
        bad.reputation.confirm_checks = 0;
        assert!(bad.validate().unwrap_err().contains("confirm_checks"));

        let mut bad = Config::default();
        bad.reputation.user_agent = "x\r\nX-Injected: 1".into();
        assert!(bad.validate().unwrap_err().contains("user_agent"));

        let mut bad = Config::default();
        bad.reputation.cn_region_give_up_after = 0;
        assert!(bad
            .validate()
            .unwrap_err()
            .contains("cn_region_give_up_after"));

        let mut bad = Config::default();
        bad.reputation.cn_region_pause = Duration::from_secs(60);
        assert!(bad.validate().unwrap_err().contains("cn_region_pause"));

        // 关掉地区检测之后，它的两个参数不再校验。
        let mut off = Config::default();
        off.reputation.detect_cn_region = false;
        off.reputation.cn_region_give_up_after = 0;
        off.reputation.cn_region_pause = Duration::ZERO;
        assert!(off.validate().is_ok());

        // 关掉之后不再校验它的参数。
        let mut off = Config::default();
        off.reputation.enabled = false;
        off.reputation.urls.clear();
        assert!(off.validate().is_ok());
    }

    #[test]
    fn transport_and_canary_settings_are_validated() {
        let mut bad = Config::default();
        bad.warp.netstack_shards = 17;
        assert!(bad.validate().unwrap_err().contains("netstack_shards"));

        let mut bad = Config::default();
        bad.health.canary_hosts = vec!["www.cloudflare.com".into()];
        assert!(bad.validate().unwrap_err().contains("canary_hosts"));

        let mut none = Config::default();
        none.health.canary_hosts.clear();
        assert!(none.validate().is_ok(), "留空金丝雀是允许的");
    }
}

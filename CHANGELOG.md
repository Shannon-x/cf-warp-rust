# 更新日志

本项目的所有重要变更记录于此。版本遵循语义化版本（SemVer）。
日期格式为 `YYYY-MM-DD`。

## [0.7.4] - 2026-12-25

### 修复：该换的出口 IP 换不掉，不该换的又一直换

现场一台机器（v0.7.2）4 天半换了 60 次出口 IP，最密的时候 2 小时半换了 9 次；
可是出口真的在「中国」和「美国」之间来回跳的那个晚上，2 小时 39 分才换掉。查下来
是几个问题叠在一起：

- **为没人用的 IPv4 出口换 IP。** 上游按域名交过来时，Google 流量全部走 IPv6 出口。
  IPv4 出口被标记、IPv6 正常时程序照样换 IP，那 60 次里有 56 次是这种情况。现在
  统计最近的请求里有多少是客户端直接给的 IPv4 地址：不到 10% 就不为 IPv4 出口换
  IP；达到 10% 说明流量确实在上面，被标记和被当成中国大陆 IP 都换。请求太少说不准
  时和以前一样。新增指标 `warp_rust_ipv4_literal_share`。
- **要求连续两次有问题才换。** 时好时坏的出口，20 秒后的复查碰巧正常就从头数。
  现在数最近 30 分钟（`confirm_window`）内的次数，有 `confirm_checks` 次就换，中间
  正常几次不清零。用那天晚上的真实记录回放，从 2 小时 39 分缩短到 25 分钟。
- **候选只测一遍就切过去。** 时好时坏的出口有一半机会混过去，几分钟后又要换。现在
  要连续通过 3 遍（`candidate_checks`），每遍隔 5 秒。

### 变更：换得更少，换的时候少断连接

- **换成功后至少停留 30 分钟**（`min_exit_dwell`）。新出口很快又不行时，下一次停留
  1 小时、再下一次 2 小时，封顶 2 小时。没换成的一轮不影响现有连接，仍按
  `rotation_cooldown` 重试。
- **旧隧道最多保留 30 分钟**，以前是 5 分钟。旧隧道本身是好的，5 分钟一到就切断会
  断掉大约三成的在途连接。上面的连接全部结束时会提前释放。用了一天以上的出口也
  给足 30 分钟，以前会被压缩到 30 秒。
- **地区止损只在候选全是中国大陆 IP 时计数。** 以前一轮里有一个候选是，就算这一轮
  失败，三轮之后暂停 12 小时；出口池有好有坏时不该停。整个池都判中国的机房（例如
  新加坡）行为不变。

新增的三个配置项都有默认值，现有配置文件不用改。

## [0.7.3] - 2026-12-21

### 修复：判到中国时无限换号

0.7.2 把 China 加进 `flag_countries` 后，条款页写「Country version: China」被当成
「被标记」，走普通换 IP 流程，绕过了地区止损（`cn_region_give_up_after` /
`cn_region_pause`），也绕过了「地区问题只看在用那一族」的规则。新加坡机房（SIN）
的 WARP IPv4 出口池整体被 Google 判成中国：用官方接口新注册账号、内核 WireGuard
直连，拿到的 IPv4 出口（Cloudflare 自己的地理位置表写的是新加坡）照样被判中国，
IPv6 判新加坡。换号换不掉，程序却每轮注册 4 个新账号再删掉。

- 条款页或跳转判到中国，现在归为「被当成中国大陆 IP」，和跳转到 google.com.hk
  一样处理：IPv6 正常时只用 IPv6、不换号；两族都判中国时按地区止损，连续 3 轮
  换不掉就暂停 12 小时。
- 俄罗斯、伊朗仍按被标记换号，行为不变。
- `detect_cn_region = false` 时，判到中国也不算问题。

## [0.7.2] - 2026-12-21

### 修复：IPv4 出口被 Google 判错地区、IPv6 正常时不换 IP

`[egress] family = "auto"` 时，一族出口被 Google 标记、另一族正常，程序就只用正常
的那一族，并且只按它判断要不要换 IP。可是目标给的是 IPv4 地址时（上游代理常先把
域名解析成 IPv4 再交过来），连接照样从 IPv4 出口出去，于是这部分流量一直被判到
俄罗斯、伊朗，程序却认为出口正常、从不换 IP。

- `auto` 且非严格模式下，只用 IPv6 时 IPv4 出口被标记（人机验证，或判到
  `flag_countries` 里的国家）也换 IP。
- 严格模式（`strict_family = true`）不拨另一族，行为不变；地区问题（跳转到
  google.cn）仍按原规则只看在用的那一族。

### 变更：`flag_countries` 默认加上 China

Google 条款页把出口判成「China」时，Gemini 等服务同样不可用。默认值改为
`["Russia", "Iran", "China"]`。配置里自己写了 `flag_countries` 的不受影响。

## [0.7.1] - 2026-12-20

### 新增：Google 把出口判到俄罗斯、伊朗时换 IP（`[reputation] flag_countries`）

WARP 出口是很多人共用的地址池，Cloudflare 的 `cdn-cgi/trace` 报 `loc=US`，
Google 却常把它判成俄罗斯或伊朗，Gemini、AI Studio、Antigravity 随之报地区不受
支持。以前的检测只认人机验证和「被当成中国大陆」，这类判定一律当作干净，所以
从不换 IP。

- 默认多探 `https://policies.google.com/terms?hl=en`，读页面上 Google 按 IP 给出的
  「Country version」。国家在 `flag_countries`（默认 `["Russia", "Iran"]`，不分大小
  写）里就按被标记处理，走和人机验证一样的换 IP 流程。留空即关闭。
- 跳转到 `google.ru`、`google.co.ir` 同样算被标记。
- 其他国家（包括所有非美国的国家）不受影响。
- 这一页有几百 KB，只对 `policies.google.com` 放宽读取上限（1 MB），读到国家名就停；
  保留的正文仍只有开头 64 KB。
- 自定义了 `[reputation] urls` 的配置需要自己加上这个地址才会检测国家。

## [0.7.0] - 2026-12-14

### 新增：多条隧道分担新连接（`[warp] tunnels`）

线上有机器在连接总数不高的情况下新连接大量超时，已建立的连接却收发正常。对照
实验指向「一条隧道上每秒新建的连接数」：一个实例只有一个 WARP 账户、一条
WireGuard 隧道，所有新连接都从它出去；把同样的流量分到几个实例上，超时就少了。

这一版让一个实例自己用多条隧道：

```toml
[warp]
tunnels = 3          # 默认 1：和以前完全一样
```

- **每条隧道一个账户**。现有账户（`data_dir/account.json`）是第 0 条隧道，不会被
  替换；第 N 条存在 `data_dir/tN/account.json`，不存在时自动注册。新增隧道的注册
  一个一个来，两次之间隔 `tunnel_register_spacing`（默认 30 秒），期间已经就绪的
  隧道照常服务；注册失败的隧道自己按 30 秒到 10 分钟的间隔重试，不影响其余几条。
  第 0 条隧道建不起来时启动失败，这一点和只有一条隧道时一样。
- **新连接分给谁**：健康的隧道里最近 1 秒发起拨号最少的那条（建连中的请求也
  算在内）。`tunnel_select = "round_robin"` 改为轮流。已经建立的连接不会被挪动；
  不按客户端或域名固定隧道。UDP ASSOCIATE 整个会话用同一条隧道。
- **启动**：多条隧道时，账户已经在盘上的几条会一起等到通过第一次探测再开始接
  新连接（最多等 15 秒），刚启动的连接不会全压在第 0 条上。要现注册的隧道不等，
  就绪后自动加入。
- **健康探测、恢复、换 IP 都是每条隧道各做各的**。一条隧道被判不健康时只重连它
  自己，它上面已有的连接不动，其余隧道照常接新连接；所有隧道都不健康时才拒绝
  新连接（`[health] reject_when = "never"` 可以改成从不拒绝）。
  `[reputation] max_rotations_per_hour` 是全部隧道合计的上限；`data/identities/`
  身份池由全部隧道共用，同一个账户不会同时用在两条隧道上。
- **连续拨不通的隧道先放一边**。健康探测要几十秒才能下结论，这段时间里分到坏
  隧道上的请求都会超时。所以一条隧道上连续 3 个请求都拨不通、而别的隧道可用时，
  新连接先分给别的隧道，每秒只放一个请求过去试探，拨通一次（或者通过一次健康
  探测）就恢复正常分配。全部隧道都这样时不做区分，照常分配。
- **IPv4 / IPv6 按隧道**：`[egress] family` 对每条隧道分别生效（`auto` 时各看各
  的检测结果）。新增 `family_per_tunnel = ["auto", "auto", "v4"]` 逐条指定，
  `"v4"` / `"v6"` 是 `"ipv4"` / `"ipv6"` 的简写。
- 并发上限（单实例 30000）是全部隧道合计的，不随隧道数增加。每条隧道有自己的
  用户态协议栈，分片数按「并发上限 ÷ 隧道数」的两倍推算。隧道数上限 16。
- 多条隧道时每条隧道的日志带 `tunnel{id=N}`；只有一条时日志格式不变。

### 改动：探测失败一轮不再拒绝所有新连接（`[health] unhealthy_after`）

此前健康探测失败一轮，服务就被判成不健康，到原地重连、复查通过之前（约 7 秒）
所有新连接都被拒绝，而这时已建立的连接往往还在正常收发。现在连续
`unhealthy_after`（默认 2）轮失败才停止给这条隧道分新连接。恢复动作不等这个数：
第一轮失败照样立刻原地重连。只有一条隧道的机器同样受益。

代价：隧道真的断了的时候，要多等一轮（重连加一次复查，约半分钟）才开始快速
拒绝，这段时间里新连接是等到 `connect_timeout` 才失败。多条隧道时有上面「先放
一边」的规则兜着。`unhealthy_after = 1` 回到原来的行为。

### 改动：IPv4 / IPv6 不再每个请求各拨一次（`[limits] family_fallback_delay`）

两族地址都有的目标，此前按 Happy Eyeballs 先拨 IPv6、200 毫秒没连上就并行拨
IPv4。隧道一慢，每个请求就是两次建连，一条隧道上每秒新建的连接数翻倍。

现在每条隧道记着最近哪一族连得成（最近 32 个请求的结果，起始为 IPv6），先只拨
那一族；它的地址全部失败、或者过了 `family_fallback_delay`（默认 2 秒）还没连上，
才去拨另一族。另一族明显更好时自动改成先拨它。同一族的几个地址之间仍然按
`happy_eyeballs_delay` 错峰。`family = "ipv6"` / `"ipv4"`（以及 `auto` 选定了一族
时）本来就只拨一族，不受影响。想要原来的两族几乎同时拨，把
`family_fallback_delay` 设成和 `happy_eyeballs_delay` 一样。

### 修复：宿主 DNS 出问题时被放大成大量「域名解析不出地址」

线上一台机器的宿主 DNS 服务一阵一阵超时、最忙时拒绝新查询，24 小时里有两千多个
连接因为解析失败而失败。DNS 坏了不是程序的问题，但程序把它放大了：

- 只问宿主 DNS，它不回答请求就失败，而隧道是通的；
- 一次查询失败被当成「没有这个域名」缓存 5 秒，这 5 秒里同一个域名的请求连查都
  不查，直接失败；
- 缓存 60 秒过期，过期之后查询失败就没有地址可用，哪怕一分钟前刚解析出来过；
- 每次解析调两次 `getaddrinfo`（A、AAAA 各一次，而它每次都会把两种记录各查
  一遍），宿主 DNS 收到的查询量是需要的两倍。

现在「查询没有得到回答」和「服务器回答没有这个域名」分开处理：

- **宿主 DNS 问不到时改经隧道查询**（`[dns] fallback`，默认开，
  `mode = "system"` 时有效）。宿主 DNS 报错、或者 1 秒还没回答，就同时经隧道去问
  `[dns] servers`，谁先给出地址用谁的。宿主 DNS 明确回答「没有这个域名」时不再
  去问。`mode = "tunnel"` 不会反过来问宿主 DNS。
- **隧道内的查询会重发**：0.4 秒没有回答就向下一个服务器再发一次（之后间隔加倍，
  最长 1 秒），前面发出去的继续等着；多条隧道时每次换一条隧道发。此前每个服务器
  只问一次、等满超时。
- **查询失败只缓存 `failure_ttl`（默认 1 秒）**。「没有这个域名」仍然缓存
  `negative_ttl`（默认 5 秒）。
- **查询失败时沿用刚过期的结果**（`stale_ttl`，默认 1 小时，`0s` 关闭）。只在
  查询失败时才会用到过期的结果，期间地址变了的站点可能连到旧地址。
- 一次解析只调一次 `getaddrinfo`。
- **某一族的查询失败不再被当成「没有这一族的地址」**。只用 IPv6 的机器上，一个
  域名的 AAAA 查询超时、只查到 A 记录时，此前这个请求会悄悄从 IPv4 出口出去；
  现在请求失败（日志 `address resolution failed`），下一个请求重新查。

Docker 镜像（glibc）和 macOS 上，宿主 DNS 拒绝查询时系统报的错和「没有这个域名」
是同一个，分不出来。这两种环境下这个错不当作结论，会经隧道求证一次；Linux 发布包
（musl）和 Windows 不受影响。

### 指标

- 说的是某一条隧道的指标都加了 `tunnel` 标签（隧道编号；只有一条隧道时是
  `tunnel="0"`）：连接数、字节数、拨号、健康探针、恢复动作、隧道代际、信誉检测与
  换 IP、地址族。`sum(...)` 之类不按标签筛选的查询结果不变；按完整指标名取单个
  序列的面板和告警需要加上 `sum()` 或者 `tunnel="0"`。
- 新增 `warp_rust_tunnels`、`warp_rust_tunnel_healthy{tunnel}`、
  `warp_rust_tunnel_suspect{tunnel}`、`warp_rust_tunnel_assigned_total{tunnel}`、
  `warp_rust_tunnel_connections{tunnel}`、`warp_rust_tunnel_pending_dials{tunnel}`。
- 新增 `warp_rust_dns_fallback_total`（宿主 DNS 没问到、改经隧道问到）、
  `warp_rust_dns_lookup_failed_total`（没有得到回答）、
  `warp_rust_dns_stale_served_total`（沿用了过期结果）。
  `warp_rust_dns_query_failure_total` 的含义不变，仍然包括「没有这个域名」。
- `/healthz` 在至少有一条隧道健康时返回 200。

### 实测

对端是本机的 wireguard-go，三条隧道各用一个密钥，目标是本机的回显服务。不经过
真实的 Cloudflare 线路：账户注册、注册限流、Google 检测都没有测到。

- 600 个连接（50 个并发）分到三条隧道：199 / 201 / 200。
- 把第 1 条隧道的对端删掉：在它被探测判为不健康之前的约 36 秒里，260 个新连接
  失败 9 个（没有「连续拨不通先放一边」时是 80 个里失败 27 个）；判为不健康之后
  540 个新连接没有失败。另外两条隧道上保持着的 20 条长连接都没有断。
- 把对端加回来：5 秒后这条隧道恢复接新连接，600 个连接 200 / 200 / 200。
- 三条隧道都被判为不健康时，新连接立即被拒绝。
- 域名解析：测试机的宿主 DNS 不可用，隧道那一头的 DNS 服务随机丢 30% 的查询。
  `mode = "system"` 下 60 个不同的域名全部解析成功（最慢 2.2 秒）；
  `mode = "tunnel"` 下 60 个里成功 58 到 59 个（一次查询发出的 4 个包全丢的概率
  约 0.8%）。

### 升级注意

- **不改配置时仍然是一条隧道**，但下面几项默认行为变了，只有一条隧道时也生效：
  - 探测失败一轮不再拒绝新连接（`unhealthy_after = 2`）；
  - 两族地址都有的目标先拨一族（`family_fallback_delay = "2s"`）；
  - 宿主 DNS 问不到时经隧道查询 `[dns] servers`（`fallback = true`）。本机靠 DNS
    返回「没有这个域名」来屏蔽站点的，在 Linux 发布包上不受影响；Docker 镜像里
    会被经隧道的查询绕过，需要设 `fallback = false`；
  - 查询失败的缓存从 5 秒变成 1 秒，并且沿用过期 1 小时以内的结果；
  - 指标多了 `tunnel` 标签。
- **回退**：`tunnels` 改回 1 重启即可，只用原来的账户，`data_dir/t1` 等目录留着
  下次接着用。换回 v0.6.0 的二进制不用改配置和数据目录：旧版会忽略不认识的配置
  项，读的是同一个 `account.json`。
- **多条隧道时出口 IP 不固定**。同一个客户端的连接会从不同的 WARP 出口 IP 出去，
  按 IP 绑定登录状态的网站可能因此要求重新验证。
- **同一个 IP 注册并同时使用多个免费 WARP 账户**，Cloudflare 是否会限流或者区别
  对待没有验证过。建议先在少量机器上调大 `tunnels` 观察。
- `[warp] license_key` 会用在每一条隧道注册的设备上。WARP+ 对一个密钥能绑定的
  设备数有上限，隧道数不要超过它。
- `tunnels` 调小之后，多出来的账户不会被注销，目录留在盘上。
- 手工写了 `[warp] netstack_shards` 的配置：这个数是每条隧道各自的分片数。

## [0.6.0] - 2026-12-10

### 单实例并发上限 16384 → 30000，连接缓冲改为按需分配

线上有节点的连接数停在 2049 条不再增长，新连接全部被拒绝：并发上限是 2048。
上限只能这么小，是因为此前每条连接一建立就预分配 320 KiB 缓冲（2 × 128 KiB
TCP + 2 × 32 KiB 中继），并发上限只能按内存往小里算，旧的调优脚本还会把算出来
的数写死在配置里。在 30000 条连接下实测（本机 wireguard-go 作对端）旧版还有两个
问题：

- **内存只涨不落**：缓冲用过一次就一直驻留到连接关闭。30000 条连接每条传过
  160 KiB 之后进程占约 3.9 GiB，之后全部空闲也不归还。
- **CPU 随连接数线性增长**：用户态 TCP 栈每处理一个包都要扫描同一分片里的全部
  socket，分片数只跟 CPU 核数走。4 核机器上 30000 条连接就是每个分片 7500 条，
  一个小请求要 2 毫秒 CPU，8 条大流量连接合计只有 212 Mbit/s。

这一版改了三件事：

- **TCP 收发缓冲按需增长、空闲归还**（`vendor/smoltcp` 的 `RingBuffer::elastic`）。
  新建的连接不占缓冲内存，有数据时按 4 KiB 起、每次翻倍长到 `tcp_buffer_size`；
  每 2 到 3 秒把缓冲收回到这段时间内的实际用量，空闲连接收回到 0。通告给对端
  的 TCP 窗口仍然按 `tcp_buffer_size` 算，单条连接的速度不变。
- **全部连接共用一份缓冲内存预算**：新增 `[limits] buffer_memory_mb`，不写时取
  物理内存的 25%。预算用完后，新的增长请求被拒绝，连接退到每个方向 4 KiB 的
  保底继续工作（通告窗口相应变小，对端自己慢下来），不会断，也不会再多占内存。
  SOCKS5 中继缓冲同样改为有数据时才取用、写完就归还，并计入同一份预算。
- **协议栈分片数跟随并发上限**：`[warp] netstack_shards = 0`（默认）时按每个分片
  约 256 条连接推算，30000 条对应 118 个分片（上限从 16 提到 256）。每个包要扫描
  的 socket 数从几千降到几百。

配套的调整：

- `max_concurrent_connections` 的上限从 16384 提到 30000（用户态 TCP 栈有 32768
  个本地端口，其余留给建连阶段的备选连接和关闭中的连接）。不写时的自动值改为
  「物理内存 × 35% ÷ 24 KiB」：512 MiB 约 7600，1 GiB 约 15000，2 GiB 及以上
  30000。自动值不再受 `tcp_buffer_size` / `relay_buffer_size` 影响，并且会给
  `max_pending_dials × (max_parallel_dials − 1)` 让出本地端口。
- 内存护栏按新的模型计算：`并发上限 × 24 KiB + 缓冲预算` 达到物理内存的 80% 时
  拒绝启动。自动算出来的两个值合计不超过 75%。
- 自动值里的「内存」现在取物理内存和 cgroup 内存上限里较小的那个（容器的
  `--memory`、systemd 的 `MemoryMax=`）。此前只看 `/proc/meminfo`，容器里读到的
  是宿主机内存。显式写的值超出 cgroup 上限时只在日志里告警，不拒绝启动。
- 启动时把文件描述符的软上限提到硬上限（每条连接占一个描述符）。仍然不够时把
  并发上限收紧到放得下的数并在日志里说明，而不是让超出的连接在 accept 时失败。
- 已关闭、正在把剩余数据和 FIN 送达的连接（v0.5.0 引入）的数量上限改为全部分片
  合计 2048 条，不再随分片数成倍增加。
- 启动日志新增一行「容量」，写明实际生效的并发上限、缓冲预算、分片数和描述符
  上限。配置里写死的并发上限不到自动值的一半时另有一行提示。
- 新增指标：`warp_rust_max_concurrent_connections`、
  `warp_rust_buffer_memory_bytes`、`warp_rust_buffer_memory_limit_bytes`、
  `warp_rust_buffer_memory_denied_total`、`warp_rust_relay_buffer_small_total`。

### 实测

4 核 16 GiB 的测试机，对端是本机的 wireguard-go，目标是本机的回显服务。不经过
真实的 Cloudflare 线路，数字只用于新旧对比。

用户态协议栈一层，30000 条连接：

| | v0.5.3 | v0.6.0 |
| --- | --- | --- |
| 全部建立后空闲 | 约 300 MiB | 37 MiB |
| 每条连接传 160 KiB 之后再空闲 | 约 3.9 GiB，不归还 | 约 40 MiB |
| 30000 个 4 KiB 请求 | 26.5 秒（CPU 61.6 秒） | 3.5 秒（CPU 7.6 秒） |
| 每条连接各传 160 KiB | 229 秒 | 约 45 秒 |
| 8 条连接同时大流量 | 212 Mbit/s | 约 1100 Mbit/s |

完整的 SOCKS5 路径（发布用的 musl 构建），19000 条连接（测试机每个进程最多 2 万
个描述符）：全部建立后空闲 164 MiB（每条约 8.6 KiB），每条各传 160 KiB 期间最高
358 MiB，传完回到 166 MiB，全部关闭后 23 MiB；8 条连接同时大流量 1141 Mbit/s；
全程没有失败的请求。

压测中还看到一个旧版同样存在的现象，这一版没有处理：每条连接各传 512 KiB、256
条同时进行，把本机对端压到持续丢包时，极少数下载会停住超过 60 秒（v0.6.0：6000
条里 0 条，30000 条里 19 条；v0.5.3：6000 条里 2 条）。

### 升级注意

- **配置里写死了 `max_concurrent_connections` 的机器不会自动受益**，显式写的值
  优先。删掉这一行，或者运行：

  ```bash
  curl -fsSL https://raw.githubusercontent.com/Shannon-x/cf-warp-rust/main/scripts/tune-concurrency.sh | sudo bash
  ```

  `scripts/tune-concurrency.sh` 已经改写：默认动作从「按内存写死一个并发上限」
  变为「把并发上限交还给自动值」，并把旧版 `--profile max-conn` 写下的小缓冲恢复
  成默认值。`--profile` 参数仍然接受，但不再有作用。
- `tcp_buffer_size` / `relay_buffer_size` 现在只决定单条连接最多能用多少缓冲，
  不再决定每条连接占多少内存。为了多放连接而调小过它们的，可以调回默认值。
- 自动并发在大多数机器上变大了。想保持原来的数就显式写上。设了内存上限的容器
  是例外：自动值改按容器的上限算，可能比原来小。
- 空闲连接的内存占用（每条约 9 KiB）不在缓冲预算里；内核为客户端一侧的 socket
  分配的内存也不在。
- 单实例的上限是 30000 条。需要更多仍然要运行多个实例，见 README「高并发部署」。
- `[warp] netstack_shards` 的上限从 16 提到 256。显式写了这一项的配置不受自动
  推算影响；并发上限调高之后建议删掉它。
- 新增依赖 `rustix`（此前已经在依赖树里，现在直接使用）。

## [0.5.3] - 2026-12-09

### 新增：IPv4 / IPv6 出口分开判断，自动选用；可以固定只用 IPv6

一个 WARP 账户的 IPv4 出口和 IPv6 出口是两个不同的 IP，Google 对它们的判断经常
不一样。线上遇到过 IPv4 出口被当成中国大陆 IP（跳香港、Gemini 不可用）而 IPv6
出口可用的机器。此前在这种机器上：

- 拨号是 Happy Eyeballs，IPv6 稍慢一点（默认 200ms）IPv4 就并行发出并可能抢先
  连上，所以总有一部分连接落到有问题的 IPv4 出口上；
- 检测把两族合成一个结论，IPv4 有问题就换 IP。地区问题换不掉，连续 3 轮之后进入
  12 小时的暂停——其实 IPv6 一直能用。

现在两族分开判断，新增 `[egress]` 配置段：

- `family = "auto"`（默认）：按检测结果自动选。只有一族通过就只用那一族；两族都
  通过就两族都用；两族都没通过时用问题较轻的一族（被拦截轻于被当成中国大陆
  IP），并按那一族的问题去换 IP。检测照常每 5 分钟两族都做，结果变了就跟着切换。
- `family = "ipv6"`：只用 IPv6。有 IPv6 地址的目标只走 IPv6，IPv6 再慢也不会退回
  IPv4。`family = "ipv4"` 同理。
- `family = "dual"`：v0.5.2 及之前的行为。
- `strict_family`（默认 `false`）：选定某一族之后，只有另一族地址的目标（比如
  只用 IPv6 时的纯 IPv4 网站）默认仍然走另一族；设为 `true` 则直接拒绝。

选定某一族之后：

- 拨号只在这一族的地址里进行，不再和另一族竞速。TCP 和 UDP 的域名目标都是如此。
- 要不要换 IP 只看这一族。另一族被拦、被当成中国大陆 IP 都不触发换 IP，也不
  计入「因地区换 IP」的 12 小时暂停。
- 换 IP 时候选出口同样只看这一族：IPv4 被当成中国大陆 IP、IPv6 正常的候选，在
  只用 IPv6 时就是合格的。换成功后按新出口的检测结果重新选地址族。
- 日志和 `old_exit` / `new_exit` 里报告的出口 IP 是实际在用那一族的。

`auto` 的细节：

- 启动后隧道一通过健康探针就做第一次检测（此前固定等 20 秒），新连接等这次检测
  出结果再拨号，最多等 5 秒，所以重启后马上发起的连接也走选好的那一族。
- 选中的那一族某一轮探不出结论时选择不变，按 `recheck_delay` 复查；连续 3 轮都
  探不出才放弃这一族、恢复两族都用。
- `[reputation] enabled = false` 时没有检测结果可依，等同于 `dual`。

新增指标：`warp_rust_egress_family_active{family}`、
`warp_rust_reputation_family_status{family}`、
`warp_rust_conns_rejected_family_total`。`warp_rust_reputation_flagged` /
`warp_rust_reputation_cn_region` 现在反映的是实际在用的那一族。

### 升级注意

- 不改配置就是 `auto`。两族都正常的机器行为不变；只有一族有问题的机器，升级后
  不再为它换 IP，而是把新连接引到正常的那一族上。想保持原来的行为：
  `[egress] family = "dual"`。
- 选定一族之后没有另一族兜底：个别网站的 IPv6 地址本身不通，以前会悄悄走
  IPv4，在只用 IPv6 的状态下它会连不上。
- 客户端自己解析域名、把 IP 直接交给代理时（`socks5://` 而不是 `socks5h://`），
  走哪一族由客户端给的 IP 决定，代理无法替它选。
- 「被当成中国大陆 IP」的判定规则和 v0.5.1 一样，仍未在真实受影响的线路上由
  本程序验证过；本次的地址族选择逻辑由单元测试覆盖，没有对真实 Google 实测。

## [0.5.2] - 2026-12-09

### 修复：并发上限留空、buffer 不是默认值时拒绝启动

`max_concurrent_connections` 留空时按物理内存自动推算，但推算用的是**默认的**
buffer 尺寸（128KiB / 32KiB，每连接 320KiB），而启动时的内存护栏按配置里**实际的**
buffer 验。配置里把 buffer 写成 256KiB / 64KiB（仓库里的示例配置长期就是这么写
的）时，每连接实际占 640KiB，自动算出来的并发数乘上去正好是物理内存的 100%，
被护栏以「极可能 OOM」拒绝启动。约 13 GiB 以下的机器都会中，只能靠在配置里写死
并发上限绕过去。

- 自动推算改为按**实际配置的** buffer 尺寸，内存护栏和自动推算共用同一个计算
  口径。
- 自动算出来的值连同建连阶段的 buffer 一起不超过物理内存的 75%（护栏是 80%）：
  任何内存规模、任何 buffer 组合下都能启动。代价是小内存机器上自动并发会低于
  历史下限 1024——例如 512 MiB、默认 buffer 时是 819；此前这种机器用默认配置同样
  会被拒绝启动。
- 极小内存的机器上自动并发低于默认的建连上限（512）时，没写 `max_pending_dials`
  的话它跟着收紧。
- 显式写了 `max_concurrent_connections` 的配置不受影响，原样采用。升级后可以把
  为了绕过这个问题而写死的那一行删掉。
- 默认 buffer 下的自动并发不变（1 GiB → 1638，2 GiB → 3276，4 GiB → 6553 …）。

### 调整：示例配置与脚本和默认值对齐

`config.toml.example`、`config.toml.docker.example` 以及 `scripts/run-binary.sh`、
`scripts/run-docker.sh`、`scripts/quickstart.sh` 生成的配置还停留在 v0.4.7 之前的
内存模型（`tcp_buffer_size = 262144`、`relay_buffer_size = 65536`、
`max_concurrent_connections = 1024`、`max_pending_dials = 128`、
`connect_timeout = "12s"`），写死的 1024 在 MemTotal 不到 880 MiB 的机器上同样会
被内存护栏拒绝。现在与程序默认值、`install.sh` 生成的配置一致：`131072` /
`32768` / 并发留空自适应 / `512` / `8s`。已有的配置文件不会被改动。

### 调整：信誉监测默认同时探测 Google 首页

此前只探搜索页（`/search`）。Google 对首页和搜索页的拦截是分开判断的：线上出现
过首页要求人机验证而搜索页照常返回结果的情况，程序因此没有换 IP。

- `[reputation] urls` 的默认值改为首页加搜索页：
  `["https://www.google.com/", "https://www.google.com/search?q={q}&hl=en"]`。
  任意一个地址在任意一个地址族上被拦截都算被标记；首页同样参与「被当成中国大陆
  IP」的判定。
- 每轮探测因此从 2 个请求变为 4 个（两个地址 × IPv4 / IPv6），间隔仍是 5 分钟。
- 日志里的探测目标带上了路径（`www.google.com/ (IPv4)`、
  `www.google.com/search (IPv6)`），能看出是哪一个地址出了问题。

### 升级注意

- 配置文件里**显式写了** `[reputation] urls` 的（照抄过旧示例配置就是），升级后
  不会自动加上首页，需要自己把 `"https://www.google.com/"` 加进去，或者删掉这
  一行用默认值。
- 其余无需改配置。

## [0.5.1] - 2026-12-09

### 新增：出口 IP 被 Google 当成中国大陆 IP 时自动换 IP

v0.5.0 的检测只认「异常流量 / 人机验证」。Google 把出口 IP 归到中国大陆（俗称
「送中」）时并不弹验证，只是把搜索引到 `google.com.hk`，Gemini、YouTube Premium
等按地区开放的服务随之不可用。v0.5.0 把这一跳当成普通的地区域名跳转，判为
「干净」，所以不会换 IP。这一版补上：

- **判定**：用的还是原来那一个探测请求，不增加请求量。`www.google.com` 返回
  `302`，且跳转目标的**主机名**是 `google.com.hk` / `google.cn`（或其子域名），
  或跳转地址里带 `pref=hkredirect`，即判为被当成中国大陆 IP。其他国家和地区的
  域名跳转、同意页跳转仍然算正常；域名只出现在路径或查询串里不算。
- **处理**：与人机验证走同一套流程。连续 2 次确认后注册新账户，新隧道先在旁路
  建好并探测，**既没被标记、地区也正常才切换**。IPv4、IPv6 出口任意一个被当成
  中国大陆 IP 都会触发；同时还有人机验证时按人机验证处理。
- **止损**：换 IP 对这种情况不一定有用。Cloudflare 让 WARP 出口 IP 的地理位置
  跟随本机的真实位置，本机 IP 自己被归到中国大陆时，换多少个账户拿到的都是
  同一类地址。所以连续 3 轮都换不到地区正常的出口后，暂停因地区换 IP 12 小时，
  期满只再试一轮，仍然换不到就接着暂停。暂停期间检测照常进行；人机验证触发的
  换 IP 也照常进行，只是不再要求新出口的地区正常（否则人机验证会永远换不掉）。
- 新增指标 `warp_rust_reputation_cn_region`（当前是否被当成中国大陆 IP）；
  `warp_rust_reputation_check_total` 新增 `result="cn_region"`；
  `warp_rust_reputation_rotation_total` 新增 `cn_region_gave_up`（进入暂停）和
  `cn_region_paused`（暂停期内跳过）。

### 配置项

| 段 | 键 | 默认值 | 说明 |
| --- | --- | --- | --- |
| `[reputation]` | `detect_cn_region` | `true` | 出口被 Google 当成中国大陆 IP 时是否换 IP |
| `[reputation]` | `cn_region_give_up_after` | `3` | 连续几轮换不到地区正常的出口就暂停 |
| `[reputation]` | `cn_region_pause` | `12h` | 暂停多久之后再试一轮（不能小于 `10m`） |

### 调整

- 同一个问题持续存在时，信誉监测只在第一次确认时打一条 `WARN`，之后的每一轮由
  supervisor 的日志说明换没换、为什么没换。此前冷却期间每轮都重复同一条 `WARN`。
- 「本轮没有找到未被 Google 标记的出口 IP」改为「本轮没有找到通过 Google 检测的
  出口 IP」，并带上有多少个候选是因为地区被丢弃的（`cn_region_rejects`）。

### 已知限制

- 判定规则**没有在真实的「送中」线路上实测**：开发环境连不上 Google。依据是公开
  的检测工具与教程里一致的做法（不带 Cookie、不跟随跳转地请求 `www.google.com`，
  第一跳 `302` 到 `google.com.hk`）。README 里有一条 `curl` 命令可以手动核对；
  发现漏判或误判时，请带上 debug 日志里 `reputation probe response` 那一行反馈。
- 只看 Google 搜索的跳转。YouTube、Gemini 各有自己的地区判断，通常与搜索一致，
  但不保证。
- 本机所在地本来就会被 Google 引到 `google.com.hk` 时（例如部分香港线路），程序
  会在 3 轮之后自动暂停；也可以直接设 `detect_cn_region = false`。

### 升级注意

无需改配置，新行为默认生效。

## [0.5.0] - 2026-12-09

这一版针对「断线、超时、不断重试、扛不住大量并发连接」做根因修复，并新增
**Google 人机验证自动换 IP**。实现上参考了 fscarmen/warp 的做法（Reserved 字段、
注册新账户换 IP、端点/端口回退、有界重试）。升级后无需改配置，新行为默认生效。

### 新增：出口 IP 被 Google 标记时自动换 IP

Google 会把部分 WARP 出口 IP 判为「异常流量」并要求人机验证。代理转发的是 TLS
密文，看不到这件事，所以新增了一个后台监测：

- 每 5 分钟经隧道向 Google 发一次搜索请求（IPv4 / IPv6 出口各一次）。判定只看
  状态码与跳转地址：`302 → /sorry/…` 或 `429` 即为被标记；`200`、同意页跳转为
  正常；连不上、超时、5xx 一律视为「无法判断」，**不会**触发换 IP。
- 连续 2 次被标记后开始换 IP：注册一个新 WARP 账户（新账户通常分到不同的出口
  IP，与 fscarmen/warp 的换 IP 方式相同），**先在旁路把新隧道建好并经它再探测
  一次 Google，确认干净才切换**；不干净就注销这个候选账户，再试下一个（每轮最多
  4 个）。`data/identities/` 里有预注册账户时优先使用它们。
- 切换是无损的：新连接走新隧道，旧隧道保留 5 分钟让在途连接自然结束，之后才
  注销旧账户。
- 有节流：两轮之间至少隔 5 分钟，一轮没找到干净 IP 时冷却翻倍（封顶 1 小时），
  每小时最多 4 轮——整段出口都被标记时不会无休止地注册账户。
- 日志会打印换 IP 前后的出口地址；新增指标 `warp_rust_reputation_check_total`、
  `warp_rust_reputation_flagged`、`warp_rust_reputation_rotation_total`。

全部参数在 `[reputation]`，`enabled = false` 可整体关闭。

### 修复：一次探针抖动就切断全部连接

此前恢复阶梯的「重连」「刷新配置」以及 24 小时周期刷新，都会**新建一个隧道
代际**并在 15 秒后强制退休旧代际——所有在途连接被切断。而且新旧隧道用的是同一
把密钥，Cloudflare 只把回程流量发给最近握手的那个源地址，两套网络栈还会互相
RST 对方的连接。

- **原地重连**：重连只换外层 UDP socket 和 WireGuard 会话，网络栈和上面的全部
  TCP/UDP 连接原样保留，业务侧只经历一次 TCP 重传。备用传输先握手成功才切换，
  全部端点都握手失败时现有传输原封不动。
- 第一次重连先试当前端点；仍然不通则下一次优先换别的 IP / 端口（此前永远先试
  同一个端点）。
- **周期刷新不再动隧道**：身份没变时只更新候选端点列表。
- 只有重新注册 / 轮转身份（密钥真的变了）才新建隧道。

### 修复：并行握手让刚建好的隧道黑洞约 15 秒

建隧道时会同时向两个候选端点握手、先完成的胜出。问题在于落选的那一路也可能已经
握手成功并发出了「握手确认」报文——两路用的是同一把密钥，对端会把**最后确认的
那个会话**当作当前会话，于是回程流量被发往已经丢弃的落选 socket，胜出的隧道在
WireGuard 自己超时重握手之前（约 15 秒）只出不进。8 秒超时的健康探针正好落在这
段时间里，结果就是「刚连上 → 探针失败 → 重连 → 又撞上同样的竞态」的循环。

现在握手确认延后到隧道真正被启用时才发：候选之间只竞争握手，落选的候选从不
确认，对端的当前会话只可能是被选中的那一路。启动建连、重建隧道、原地重连、换
IP 的候选隧道都走这条路径。

### 修复：健康检查误判引发的反复重连

- 探针单轮失败后先隔 `confirm_delay`（默认 3 秒）复核，两轮都失败才上报。此前
  一次丢包就会让代理拒绝所有新连接约 30 秒。
- 探针两轮都失败、但同期真实业务仍在成功建连时，判定为探针目标自身的问题。
- 「业务拨号失败率过高」不再直接触发重建：先经隧道拨 `canary_hosts` 里的知名
  站点，过半可达就说明出口正常、是客户端在拨不通的目标（扫描器、失效订阅）。
  此前这种流量会让好端端的隧道被周期性重建。
- 恢复动作结束后立刻复查，而不是等下一个 30 秒周期；故障期间探测间隔缩短到
  10 秒。恢复动作失败时同样作废排队中的过期探针结果，避免一串旧失败把阶梯连推
  好几级。

### 修复：WARP Reserved 字段从未发出

Cloudflare 用 WireGuard 报文头里的 3 个 reserved 字节（即 `client_id`，wgcf /
sing-box / xray 配置里的 `reserved`）识别设备。代码一直解析了这个值却从没写进
报文。部分地区的入口会因此丢弃握手或在握手后悄悄丢数据，表现为偶发握手超时和
莫名断流。现在每个发出的报文都带上它，收到的报文先清零再交给 WireGuard 状态机。
`[warp] reserved_bytes = false` 可关闭。

### 修复：高并发下整个代理卡死

用户态 TCP/IP 栈（smoltcp）此前只有一个实例加一把全局锁：每个入站包要线性扫描
全部 socket，所有连接的读、写、轮询又都串行在这把锁上，连接数一上去每个包的开销
就线性上涨。调大 `max_concurrent_connections` 对此毫无帮助。

- **网络栈分片**：按 CPU 核数自动拆成最多 8 个分片（`[warp] netstack_shards`），
  每个分片有独立的锁和轮询任务，共用同一条 WireGuard 会话。TCP 连接落在最空的
  分片上，本地端口编码所属分片，入站包按目的端口直接分流。
- **关闭连接不再阻塞也不再丢数据**：此前每关闭一条连接都要在调用方线程上持锁
  跑一次全表轮询，并且发送缓冲里对端窗口还没放行的数据会随 socket 一起被丢掉
  （上传尾部被截断）。现在关闭后的 socket 交给轮询任务收尾：数据和 FIN 被确认后
  立即回收，最多停留 5 秒，超时发 RST；每个分片最多同时收尾 256 个。
- WireGuard 收发改为批量处理；发往隧道的报文一次取一批再加密发送。

### 修复：上传在丢包后卡住几十秒

上传方向（SOCKS5 客户端 → WARP）的 TCP 发送端是用户态协议栈 smoltcp。拿它和
wireguard-go + Linux 内核 TCP 做互通测试时，在有丢包的链路上复现了上传卡死：
4 MiB 的上传平时 0.1 到 1 秒，约一成的传输会原地停 8 到 90 秒。

根因在 smoltcp 0.13.1：每一次快速重传都把重传超时（RTO）翻倍，而且只有测到新的
RTT 才恢复。丢包集中出现时 RTO 几毫秒内就被翻到 60 秒上限，这时只要再丢一个
重传包，连接就要等满 60 秒才会重发。上游 0.14.0 去掉了这个翻倍，但快速重传改成
只补第一个洞，同一个窗口丢两个包以上就只能等 RTO（下限 1 秒），实测每次上传
至少多花 1 秒。

这一版用的是 **带补丁的 smoltcp 0.14.0**（`vendor/smoltcp`，改动和取舍见该目录
的 README）：

- 丢包恢复期间，收到「确认了新数据、但没确认完」的 ACK 就立即重传下一个洞
  （RFC 6582），不再等三个重复 ACK 或超时。
- 超时翻倍之后只要有新数据被确认就恢复，不会在持续丢包的链路上只涨不降。
- RTO 下限从 1 秒降到 200 毫秒（与 Linux 相同；高延迟链路仍按实测 RTT 取更长
  的值）。
- 进入丢包恢复时仍把未确认的数据整体重发一遍（0.13.1 的行为），但每轮恢复只做
  一次，不再被重复 ACK 反复触发。

同一套互通测试的结果（4 MiB 上传并回显的完成时间）：

| 链路 | 0.4.8（smoltcp 0.13.1） | 0.5.0 |
| --- | --- | --- |
| 对端缓冲区很小，突发会被丢掉一截 | 多数 0.1 到 1.2 秒，约一成卡 8 到 90 秒 | 中位 0.28 秒，200 次里最慢 1.1 秒 |
| 单向延迟 10ms，随机丢包 1% | 中位 1.9 秒，20 次里有 1 次卡了 62 秒 | 中位 1.2 秒，最慢 2.5 秒 |
| 单向延迟 10ms，随机丢包 3% | 中位 2.3 秒，最慢 4.6 秒 | 中位 2.0 秒，最慢 3.2 秒 |
| 单向延迟 50ms，随机丢包 1% | 中位 4.9 秒，最慢 6.0 秒 | 中位 4.1 秒，最慢 5.2 秒 |
| 单向延迟 50ms，随机丢包 3%（2 MiB） | 中位 3.7 秒，最慢 4.9 秒 | 中位 3.6 秒，最慢 5.4 秒 |
| 单向延迟 10ms，不丢包 | 0.49 秒 | 0.49 秒 |

下载方向的重传由远端服务器负责，不受这个问题影响，实测新旧版本持平。这些数字
来自本机搭的测试链路，不是真实的 Cloudflare 线路。

### 修复：UDP 收包循环遇错即永久退出

外层 UDP socket 的任何一次接收错误（例如 ICMP 不可达回灌）都会让收包循环直接
返回，隧道从此静默死亡，只能等健康探针发现后重建。现在瞬态错误只计数并继续。
逐包的发送失败日志改为每秒最多一条，避免故障期日志洪水。

### 安全：依赖里的 20 个已知漏洞

对锁文件跑 `cargo audit` 报出 20 个已知漏洞，全部升级到修复版本：

| 依赖 | 版本 | 修复的问题 |
| --- | --- | --- |
| `rustls` | 0.23.40 → 0.23.48 | TLS 1.3 握手消息跨加密级别被接受、未认证的 ServerHello 可让后续连接降级密钥交换等 4 项 |
| `rustls-webpki` | 0.103.13 → 0.103.17 | 证书校验可能接受已被撤销信任的中间证书 |
| `webpki-roots` / `webpki-root-certs` | 1.0.7 → 1.0.12 | 内置根证书仍信任已被撤销信任的 emSign 中间证书 |
| `serde_json` | 1.0.150 → 1.0.157 | 解析不可信输入可栈溢出等 3 项 |
| `url` | 2.5.8 → 2.5.9 | 嵌套 `blob:` URL 导致栈溢出 |
| `quinn-proto` / `quinn-udp` | 0.11.15 → 0.11.19 / 0.5.14 → 0.5.16 | 8 项拒绝服务（只存在于锁文件，未编译进二进制） |

同时升级了审计标为 unsound 或已被撤回的版本：`tokio` 1.52.3 → 1.54.1、`heapless`
0.9.3 → 0.9.4（smoltcp 的内部容器）、`rustix` 1.1.4 → 1.1.6、`chacha20` 0.10.0 →
0.10.2、`pin-project-lite` 0.2.17 → 0.2.19；`aws-lc-rs` 随新版 rustls 的要求升到
1.19.0。

`curve25519-dalek` 4.1.3（RUSTSEC-2026-0620）随 WireGuard 库的大版本升级换成了
5.1.0，审计配置里不再有任何忽略项。

### 依赖与工具链全面升级

- **Rust 1.100**：最低支持版本（MSRV）、CI 和 Docker 构建镜像都升到 1.100。
- **WireGuard 实现 gotatun 0.2 → 0.11**。新版会把明文包补零到 16 字节的整数倍
  （WireGuard 规范的要求，隐藏真实包长），对端也可能这样做，所以解密后的包现在
  按 IP 头里声明的长度裁掉补零，长度对不上的包直接丢弃。
- **TCP/IP 栈 smoltcp 0.13.1 → 0.14.0**（带上面说的丢包恢复补丁）。
- `x25519-dalek` 2 → 3、`metrics` 0.24 → 0.25、`metrics-exporter-prometheus`
  0.18 → 0.19、`notify` 8 → 9、`parking_lot` 0.12 → 0.13、`base64` 0.22 → 0.23，
  其余依赖全部更新到各自最新的兼容版本。
- 没有动的：Rust edition 仍是 2021；TLS 仍用 ring 作为加密后端（新版 rustls 把它
  标为过时并建议换 aws-lc-rs，换后端需要对着真实的 Cloudflare API 验证，留到
  以后）。

升级核心库之后，除单元测试外还和参考实现 wireguard-go + Linux 内核 TCP 做了互通
测试：握手、上传下载、400 条并发连接、传输中连续 6 次原地重连，全部通过。

### CI：稳定性与安全

- **依赖漏洞审计**（新增 `security.yml`）：改动依赖时在 PR 上跑 `cargo audit`，
  另外每周定时跑一次，覆盖「依赖没动、新公告出来了」的情况。
- **Dependabot**（新增）：每周以 PR 形式提出 cargo 依赖与 GitHub Actions 的更新。
- **发布目标提前编译**：musl（x86_64 / aarch64）、Windows、macOS 这四个发布目标
  此前只在打 tag 之后才第一次编译。现在每个 PR 都按同样的 target 构建，并在各
  平台上跑隧道传输层的测试。
- **时序相关的测试连跑 8 轮**（单线程 / 多线程交替），把偶发的竞态拦在合并之前。
- **带补丁的 smoltcp 跑上游全部单元测试**（673 个）加补丁自己的 11 个。
- **workflow 自身的安全**：
  - `GITHUB_TOKEN` 默认只读；创建 Release、推镜像的写权限只发给真正执行这一步的
    job（此前整个 workflow 包括编译阶段都握有写权限）。
  - 手动发布时输入的 tag 不再直接拼进 shell 脚本（脚本注入），改经环境变量传入。
  - checkout 不再把凭据留在工作区；发布构建不再使用可写的共享 cargo 缓存。
  - 新增 `actionlint` 与 `zizmor`（GitHub Actions 安全审计）检查 workflow 本身。
- 所有 job 都设置了超时：卡死的测试不会再占着 runner 6 小时。
- 发布前校验 tag 与 `Cargo.toml` 版本号一致；Docker 镜像按 `Cargo.lock` 构建
  （`--locked`），镜像里的依赖版本与 CI 验证过的完全一致。
- 握手阶段遇到瞬态 UDP 接收错误（Windows 上的 ICMP 不可达回灌）不再直接判握手
  失败，与收包循环的处理一致。

### 配置项

| 表段 | 字段 | 默认 | 说明 |
| --- | --- | --- | --- |
| `[reputation]` | `enabled` | `true` | Google 标记检测与自动换 IP |
| `[reputation]` | `check_interval` / `recheck_delay` / `confirm_checks` | `5m` / `20s` / `2` | 探测节奏与确认次数 |
| `[reputation]` | `urls` / `user_agent` / `timeout` | Google 搜索 / Chrome UA / `10s` | 探测请求 |
| `[reputation]` | `max_candidates_per_rotation` | `4` | 每轮最多尝试的候选账户数 |
| `[reputation]` | `rotation_cooldown` / `max_rotations_per_hour` | `5m` / `4` | 换 IP 节流 |
| `[reputation]` | `delete_replaced_account` | `true` | 换 IP 后注销旧账户 |
| `[warp]` | `reserved_bytes` | `true` | 报文头携带 WARP `client_id` |
| `[warp]` | `netstack_shards` | `0`（自动） | 用户态网络栈分片数 |
| `[health]` | `confirm_delay` | `3s` | 探针失败后的复核间隔 |
| `[health]` | `canary_hosts` | 3 个知名站点 | 业务失败率过高时的对照目标 |

### 升级注意

- **升级后第一次启动可能握手失败一次。** 新旧版本的 WireGuard 库给握手打的时间戳
  差 27 秒（新版的更早），Cloudflare 会把时间戳不比上一次新的握手当作重放丢弃。
  如果旧版本在停止前 27 秒内刚握过手，新版本要等这段时间过去才能握手成功。启动
  时的端点轮询通常已经覆盖了这段时间；万一报「all WARP WireGuard endpoint
  candidates failed」，半分钟后再启动即可，systemd 和 Docker 的自动重启会自己
  处理。只在从 0.4.x 升上来的那一次出现。
- 从源码构建需要 Rust 1.100 或更新版本。
- 换 IP 会注册新的 WARP 账户并把 `data/account.json` 换成新账户。使用 WARP+
  的话请在 `[warp] license_key` 里配置 license，否则新账户是免费账户。
- `delete_replaced_account` 默认开启：换 IP 成功后旧账户会被注销（身份池里的
  账户和 Teams 账户永远不会被注销）。不希望注销请设为 `false`。
- 新增指标：`warp_rust_tunnel_reconnect_in_place_total`、
  `warp_rust_probe_confirm_recovered_total`、
  `warp_rust_probe_overridden_by_traffic_total`、
  `warp_rust_egress_canary_override_total`、`warp_rust_netstack_shards`、
  `warp_rust_netstack_orphans_evicted_total`、`warp_rust_wg_transport_swapped_total`、
  `warp_rust_wg_udp_send_errors_total`、`warp_rust_wg_udp_recv_errors_total`、
  `warp_rust_wg_rx_rejected_total`。

## [0.4.8] - 2026-09-10

### 修复 v0.4.7 会让小内存机器拒绝启动

v0.4.7 把 `max_concurrent_connections` 从 1024 提到**固定的 4096**，配合每连接
320KiB，理论连接缓冲是 1.38 GiB。而同版新增的内存护栏在「满并发缓冲 ≥ 物理内存
80%」时会拒绝启动——于是 1 GiB 的机器算出 138%，**升级即起不来**。1GiB 小 VPS
很常见，这是 v0.4.7 引入的回归。

### 默认并发改为按物理内存自适应

固定值在这里是错的抽象：同一个数字对 1 GiB 机器过大、对 16 GiB 机器又浪费。
现在按「连接缓冲不超过物理内存 50%」推算，留一半给页缓存与其它服务：

| 物理内存 | 默认并发 |
| --- | --- |
| 1 GiB | 1638 |
| 2 GiB | 3276 |
| 4 GiB | 6553 |
| 8 GiB | 13107 |
| 16 GiB+ | 16384（配置层上限）|

下限 1024（不弱于历史默认），上限 16384（`validate` 的硬校验值）。读不到
`/proc/meminfo` 时回退 2048。**8 GiB 以上的机器默认即可超过 10000 并发。**

`install.sh` 的配置模板不再写死这一项；`--update` 会把仍是历史写死值
（1024 / 4096）的配置注释掉并交还给自适应，用户自己设过的值一概保留。

三个回归测试钉住这件事：自适应值必须落在 `validate` 接受的区间内、默认配置
必须能通过自身的内存护栏、推算用的每连接尺寸必须与实际默认 buffer 一致。

### 启动日志打印生效的并发参数

自适应值在不同机器上不一样，不打出来运维就无从判断「连接被拒」是不是上限造成
的。`SOCKS5 listening` 这行现在带 `max_concurrent` / `max_pending_dials` /
`connect_timeout`。

### 脚本修复（v0.4.7 发布后发现）

- **TOML 改写丢失文件权限**：`set_toml` / `write_toml_key` 用 `mv` 落盘，把
  mktemp 的 `0600 root:root` 带到了配置上。配置是 `0640 root:warp-rust`，服务以
  非 root 运行，权限一变就 `fatal: figment: Permission denied`。改为 `cat` 写回
  原 inode，保留权限、属主、ACL 与 SELinux 上下文。新增 CI 回归测试覆盖
  640/600/644 三种模式。
- **systemd 服务检测误判**：判据是 `systemctl list-unit-files | grep`，而该命令
  输出格式在不同 systemd 版本上不一致，现场出现过服务 `active running` 却被判成
  「没装服务」、改完配置直接退出不重启。改用 `systemctl show -p LoadState`。

## [0.4.7] - 2026-09-10

高并发场景（机场/多用户节点）下 `max_concurrent_connections` 默认 1024 会大量拒绝
连接，表现为节点超时、测速失败。本版把并发默认值提上来，并让**存量部署也能真正
吃到新值**。

### 为什么升级过多次也没变

`max_concurrent_connections` 等限流项是 `install.sh` **写死在生成的配置文件里**的，
而 `--update` 只替换二进制、从不改配置。于是无论升级到多新的版本，存量部署都一直
卡在 1024。这一版起 `--update` 会自动升级这些项——但**只改值恰好等于旧默认值的项**
（证明用户从没定制过它），任何手动改过的值原样保留，改动前自动备份并逐项打印。

### 默认值调整

| 项 | 旧 | 新 | 说明 |
| --- | --- | --- | --- |
| `max_concurrent_connections` | 1024 | 4096 | |
| `[warp] tcp_buffer_size` | 256KiB | 128KiB | 每连接内存减半是并发能提上来的前提 |
| `relay_buffer_size` | 64KiB | 32KiB | |
| `max_pending_dials` | 128 | 512 | 决定**建连速率**：`max_pending_dials / connect_timeout` |
| `connect_timeout` | 12s | 8s | 隧道内握手正常 50-300ms，8s 有 25 倍余量 |

每条已建立连接的实际占用从 640KiB 降到 320KiB（`2×tcp_buffer + 2×relay_buffer`，
smoltcp 的 buffer 是创建时预分配、不按需增长），所以 4096 并发的内存预算与旧版
1024 并发相当。

### 新增 scripts/tune-concurrency.sh

按物理内存自动计算安全的并发上限并改配置重启，支持两个档位：`balanced`（默认，
每连接 320KiB）与 `max-conn`（每连接 160KiB，同内存下并发翻倍，代价是单连接吞吐
减半）。自动备份、内存预算 ≥80% 拒绝执行、服务起不来自动回滚。

### 防止配错导致 OOM

启动时按 `/proc/meminfo` 校验：满并发时的连接缓冲若达物理内存 80% 直接拒绝启动
并给出算式，达 50% 打警告。此前只有一个写死的 2GiB 阈值，与机器实际内存无关。

### 端口池上限可见

netstack 的 ephemeral 端口池固定 32768 个，是**单实例并发 TCP 连接的架构天花板**。
此前耗尽只返回一句 `port range exhausted`，容易被误解为「再调大 limits 就好」。现在
错误信息明确指出这是架构上限、出路是多实例，并新增
`warp_rust_ephemeral_port_exhausted_total` 指标。

### 已知上限（配置改不动的部分）

单实例并发 TCP 连接的天花板是 32768（端口池）。而且 netstack 是一把全局锁 + 单线程
poll loop，实测锁内耗时随连接数线性增长（1024 条约 35µs/轮，8192 条约 118µs/轮），
几万并发下它会先于端口池成为瓶颈。**单机几万连接的正解是多实例 + 负载均衡**，
而不是把这个数字调到最大。

## [0.4.6] - 2026-08-08

线上出现过这样一次故障：WARP 线路波动导致去往某类目标的拨号全部超时，但健康探针
一路全绿、隧道数小时不被重建；重建之后旧隧道又占着连接名额整整 5 分钟，把故障
进一步拉长。线路波动只是**触发**，真正把它放大并延长的是下面四个设计缺口。

### 健康判定不再只看探针

- **业务出口成功率成为健康信号。** 此前 supervisor 的恢复决策只有三个输入：探针
  成功、探针失败、刷新定时器——**业务拨号的成败对它的影响是严格的零**。而默认的
  三个探针目标（`1.1.1.1:443` / `8.8.8.8:53` / `9.9.9.9:53`）全是 DNS/CDN anycast，
  与「域名解析 → 第三方 Web 前端」这条真实业务路径不相交，`min_successes = 2` 又
  允许其中一个挂掉。于是出现过业务成功率 ~1% 而探针全绿的组合。
  往 `health.targets` 里加目标补不上这个洞（它是 `Vec<SocketAddr>`，只能填 IP），
  唯一能覆盖业务路径的观测点就是业务本身。现在 SOCKS5 拨号成败直接喂给探针循环：
  **样本 ≥20、失败率 ≥80%、连续 2 轮**即判定为选择性出口故障并推动恢复阶梯。
  新增 `warp_rust_egress_degraded_total`。
- **WireGuard 会话新鲜度成为健康信号。** `time_since_last_handshake()` 这个能力
  vendored crate 一直提供，但在此之前 `src/` 里零调用。活跃会话每 ~120s 重握手，
  超过 180s 未握手成功即判不健康——比等一个完整的 8s 拨号探针超时快得多。
  新增 `warp_rust_handshake_stale_total`。
- 两处防自激：重建窗口内我们自己主动拒绝的 `TunnelNotReady` 不计入失败率，否则
  重建期间的正常拒绝会触发下一轮重建；业务降级要求连续 2 轮而非单轮。

### 故障恢复不再让坏隧道占着名额

- **区分「正常刷新」与「故障恢复」的 drain 窗口。** 此前两者共用同一条路径，旧代际
  一律 drain 5 分钟。但故障恢复时旧隧道是因为被判不健康才被替换的，挂在它上面的
  连接不可能自行恢复，却会一直占着全局 `max_concurrent_connections` 名额，新请求
  被「连接被拒绝：达到 max_concurrent_connections」挡在门外——故障被硬生生延长
  5 分钟。现在 `ReplaceReason::Refresh` 保持 5 分钟，`ReplaceReason::Recovery`
  缩短到 15 秒；恢复窗口同样有非零下限，不会退化成硬切。

### 过载时不再制造日志洪水

- 达到连接上限后**每个**被拒连接都打一条 warn，现场 journald 单窗口压制过 3885 条，
  既淹掉有用日志又白烧 CPU——而过载恰恰是最需要日志可读的时候。改为每秒至多一条，
  期间被抑制的条数随下一条一起汇总，另有
  `warp_rust_conns_rejected_log_suppressed_total` 计数。

### 说明

这批修复解决的是**故障的发现、恢复与放大**。如果根因是出口到某个目标网络本身不通，
它们能让故障被更快发现、更快重建、不再被拉长到 5 分钟，但不能让那个目标变得可达。

## [0.4.5] - 2026-07-24

### UDP 正确性与可观测性

- **UDP 发送缓冲满不再直接丢包。** 每个 UDP socket 增加可写通知，缓冲满时等待并有界重试
  200ms；只有超时才返回明确的 `UdpSendTimeout`。新增 buffer-full、重试恢复和按原因丢弃
  指标，错误也不再误报为 `TCP send failed`。
- **大 UDP 报文明确定义。** 启用 8KiB 上限的 IPv4 分片/重组与有界重组池，
  4096-byte IPv4 UDP payload 可正常交给 netstack 分片；smoltcp 尚不能发送 IPv6 分片，
  因此 IPv6 payload 超过 `MTU - 48`（MTU 1280 时为 1232）会立即返回
  `UdpPacketTooLarge` 并计入 drop 指标，不再“返回成功后静默丢包”。
- **修复大 UDP 报文互相覆盖导致的线路截断。** smoltcp 的 `Fragmenter` 是每个
  `Interface` 唯一一份，且 `dispatch_ip` 在开始新的分片序列时会无条件覆写它。只要
  第二个待分片报文在前一个的分片还没吐完时进入 egress（不同 socket 并发、或同一
  socket 背靠背连发都可以触发），前一个报文就会被永久截断在线路上——末片永远不
  发出，对端占着重组槽直到超时，而 `send_to` 仍返回 `Ok(())`。现在需要分片的报文
  会在同一个 netstack 临界区内把全部分片推完再释放锁；真正 flush 不掉（WireGuard
  出口长期打满）时返回 `UdpFragmentFlush` 并计入 `reason="fragment_flush"`，宁可
  显式丢弃也不发半截数据。新增覆盖两条触发路径的回归测试。
- 升级 smoltcp `0.12.0 → 0.13.1`，采用其 IPv4 非末片 8-byte 对齐修复和重组后包长
  修复；项目源码编译的最低 Rust 版本相应变为 1.91。
- 入站分片重组的 assembler 段数上限从默认 4 提高到 16，给 7 片报文的乱序到达留出
  余量；同时移除两个名不副实的 smoltcp feature：`proto-ipv6-fragmentation` 在
  `medium-ip` 路径下只作用于 6LoWPAN，`reassembly-buffer-size-8192` 在 `std`
  （蕴含 `alloc`）下完全不参与编译。
- 新增 1232、1252、1500、4096 字节边界测试，以及 UDP buffer-full 恢复与超时错误分类测试。
- **client→tunnel 转发与收取解耦。** 转发一个报文可能长时间 await（域名解析、
  隧道 TX 回压的 200ms 等待），过去它直接在 recv 循环里 await，这段时间客户端报文
  堆在**内核** socket buffer 里被静默丢弃，既无指标也无日志。现在两者用深度 64 的
  有界队列拆开：recv 永不阻塞，溢出发生在自己的队列上并计入
  `warp_rust_udp_client_rx_dropped_total`。
- `warp_rust_udp_tx_buffer_full_total` 改为按**报文**计数（此前每次重试都 +1），
  与 recovered / dropped 同量纲，`recovered / buffer_full` 因此成为可用的恢复率 SLI。

### 可靠性与资源上限

- **WARP 故障转移覆盖多个入口 IP。** 保留 DNS 的全部 A/AAAA 与 API 返回的 v4/v6 地址，
  去重后按 `(IP, port)` 组合尝试；先尝试每个 IP 的原始端口，再轮换
  2408/500/1701/4500，不再只在第一个故障 IP 上换四次端口。端点探测并发上限为 2。
- **防火墙 EPERM 提示不再被 IPv6 候选淹掉。** 上一条改动让候选里必然出现 IPv6，
  而纯 IPv4 的 VPS 上 v6 尝试会返回 EAFNOSUPPORT / ENETUNREACH；旧判据要求**每一条**
  失败都是 EPERM，于是这条从 v0.4.3 就有的可操作提示在真实环境里 100% 出不来（单元
  测试只喂纯 IPv4 字符串，所以一直是绿的）。现在先排除「该地址族本机不可用」这类
  与防火墙无关的失败，再判定 EPERM，并且只把**实际被拒绝**的 IP 写进 iptables /
  ip6tables 建议里。
- **旧隧道 generation 有界退休。** 热替换后的旧隧道默认 drain 5 分钟，代际很老时这个
  窗口会被压缩，使总寿命收敛到「创建时刻 + 26 小时」；但压缩有 30 秒下限，绝不会退化
  成立即硬切——在途连接被硬切时 relay 只能把它翻译成对客户端的干净 FIN，流式响应会
  静默截断。到期后取消仍占用旧代际的 TCP/UDP 操作并释放完整 netstack。注意活跃代际
  本身不受任何定时器约束，计时从**被替换**那一刻才开始。新增活跃 generation gauge 与
  强制退休 counter。
- **MTU 配置面统一为 1280。** Rust 默认值、二进制脚本、Docker 脚本、quickstart 与安装器
  全部一致；`install.sh --update` 检测存量非 1280 配置并明确警告，但不擅自覆写用户配置。

### 发布门禁

- 抽出可复用的 `verify` workflow；CI、Linux/Windows Release、macOS Release 与 GHCR
  镜像构建都必须先通过主项目及 vendored fork 的 `cargo fmt --all`、Clippy、测试和
  shell 回归检查。验证失败时，构建/上传任务不会运行。

## [0.4.4] - 2026-07-10

### 修复

- **修复 v0.4.3 引入的防火墙判断误报。** 端点全失败提示用 `contains("os error 1")` 判断是否 EPERM，会把 `os error 10/13/101/111`（网络不可达/权限拒绝/连接拒绝等）误判成防火墙拦截。改用精确 Display 文案 `"Operation not permitted"`，且要求**所有**尝试都是 EPERM 才提示；提示里直接用真实 peer IP 而非硬编码网段。加了回归测试。
- **MTU 1280 之前根本没送达用户。** v0.4.2 只改了 Rust 代码默认值，但 `install.sh`、`config.toml.example`、`config.toml.docker.example`、README 仍写死 `mtu = 1420`，新装用户拿到的还是 1420。现已全部对齐 1280，并修正了原注释里“官方推荐 1280 + 重复计算外层 IP/UDP 开销”的技术错误（1280 = IPv6 最小 MTU 的保守值；Cloudflare 官方客户端约 1381；MTU 对 SYN 小包建连超时通常无效）。注：`--update` 保留旧配置，存量安装需手动改。

### 加固 / 可诊断性

- **终止 crash-loop。** systemd unit 增加 `StartLimitIntervalSec=300` + `StartLimitBurst=30`：配置类错误（端口被占/特权端口）会在几十秒内快速失败达上限后停下并进入 failed 状态，不再像之前那样静默重启上千次；慢速网络重试（每次 ~10s+）在窗口内凑不满，不会误停。
- **SOCKS5 端口提前绑定。** 移到 WARP 账号 API 与 WireGuard 握手**之前**，端口冲突/权限问题在 <1s 内以可操作错误失败，不再每次重启都先跑注册 + 建联再失败。
- **端口绑定错误可操作化。** `Address in use` → 提示用 `ss -tlnp` 定位占用者、改到 `>=1024` 空闲端口；`Permission denied` → 区分“<1024 特权端口(非 root 无 CAP_NET_BIND_SERVICE)”与“>=1024 却被 SELinux/AppArmor/沙箱拦截”。
- **安装向导拒绝坏端口。** 选 <1024 特权端口直接拒绝并要求 >=1024；用 `ss` 预检端口占用，占用则提示换端口，避免装完才 crash-loop。
- **健康探针不再隐藏选择性故障。** 之前 2/3 quorum 一达标就取消其余目标，会把“Google 全挂但 1.1.1.1/9.9.9.9 正常”判成健康且无痕。现在等所有目标完成，quorum 达标也会 `warn!` 记录失败目标，并新增按 target 标签的 `warp_rust_probe_target_failure_total` 指标。
- **CI 现在实际运行 vendored fork 的测试**（`cargo test -p wireguard-netstack -p warp-wireguard-gen --lib`），把 wireguard-netstack 的 socket 泄漏回归测试纳入门禁。

### 已确认但本版未做（诚实记录，后续跟进）

- **端点只轮换端口、不轮换入口 IP**：`resolve_peer_endpoint` 只取 DNS 第一个 A 记录，2408/500/1701/4500 都在同一 IP 上尝试；单个 anycast IP 路由异常时无法逃逸，IPv6-only VPS 也不支持。需要把多个 A 记录/API IP 纳入候选。
- **旧隧道代际资源滞留**：`Arc<ManagedTunnel>` 让旧隧道随长连接/UDP ASSOCIATE 存活，无代际上限/退休期；持续活动的连接可长期保留旧隧道后台任务。属逻辑滞留而非永久泄漏，需加代际上限。
- **供应链完整性**：`install.sh` 镜像回退会同时下载二进制与 SHA256（镜像被控则一起替换）、`run-binary.sh` 不校验、Docker 关了 provenance。需引入独立签名（minisign/Sigstore/GitHub Attestations）。
- 其它：WG TX 队列满时 1ms 重试抖动、隧道 DNS 无 TCP fallback、`--update` 启动失败无回滚、README 版本历史仅到 v0.4.1。

## [0.4.3] - 2026-07-10

### 修复 / 可诊断性

- **SOCKS5 端口绑定失败从「神秘 crash-loop」变为可直接照做的错误。** 端口被占用（`Address in use`，同机已跑 V2bX/Xray/sing-box 等最常见）或选了 <1024 的特权端口（`Permission denied`，服务以非 root 用户运行）时，旧版只抛裸 IO 错误，配合 systemd 无限重启会变成上千次静默失败、根因完全不可见。现在分别给出明确提示：如何用 `ss -tlnp` 定位占用者、为何特权端口绑不了、以及改到 `>=1024` 空闲端口的具体做法。
- **WARP endpoint 全端口 `Operation not permitted` 时提示这是本机防火墙拦截。** 当到 WARP endpoint 的出站 UDP 被 iptables/nftables OUTPUT 规则拦掉（EPERM），聚合错误里追加放行提示（放行 UDP 到 `162.159.192.0/24`、`188.114.96.0/24` 的 `2408/500/1701/4500`）。注意：只要有一个备用端口能过，隧道仍会自动经该端口建联。

## [0.4.2] - 2026-07-10

### 修复

- **恢复状态机在默认（空）身份池下会永久停摆（critical）。** `action_for` 在连续失败数 `n >= rotate_identity_after`（默认 10）之后**永远**返回 `RotateIdentity`，而 `consecutive_failures` 只有探针成功才清零。旧实现（含 v0.3.x/v0.4.0/v0.4.1）在空身份池（默认部署 `data/identities/` 不存在即为空池）时只打印一条 warning 就返回 `Ok(())`，于是从第 10 次连续探针失败起，整个恢复系统再也不会触发带 UDP 端口回退的隧道重建——隧道即使一直在 flap、底层网络后来恢复了，也只能人工重启。现在空池会回退到 reregister（其内部再回退到 rebuild_config），保证顶格恢复动作永远真正尝试重建隧道。这是「拨号全挂、数小时不自愈」的根因之一。
- **WireGuard 接口 MTU 默认从 1420 下调到 1280（WARP 官方推荐值）。** 1420 在很多 VPS/云网络（自身隧道封装、PPPoE、MTU<1500 骨干）上会让满载 WireGuard 数据包（内层 ~1420 + 60 WG 封装 + 28 IP/UDP ≈ 1508 > 1500）在路径上被丢弃：握手/SYN 等小包能过、隧道看似建成，但一旦承载真实数据就卡死。1280 给足余量、与 WARP 官方 / wgcf / wireproxy 默认一致。确认路径 MTU=1500 的环境可手动调回 `[warp].mtu = 1420`。

### 说明

- 生产环境出现「隧道能到 1.1.1.1、但公网出口全部 `TCP connection timeout` + 频繁 `HANDSHAKE(REKEY_TIMEOUT)`」时：若同一版本二进制在另一台 VPS 正常，则该机大概率是**到 WARP endpoint 的 UDP 路径不稳定/被限速**（环境级），本版仅提升健壮性（端口回退 + 恢复不再停摆 + 更安全的 MTU），无法修复本质上丢包的 UDP 链路。此时可考虑：换 VPS/IP、配置 WARP+ `license_key`、或用官方 `warp-cli`/`wgcf` 验证该机是否任何 WARP 客户端都无法稳定建联。

## [0.4.1] - 2026-07-10

### 修复

- 修复重复运行安装向导时仅执行 `systemctl enable --now`、不会重启已经 active 的旧进程的问题。现在安装/重装会备份旧配置、明确 restart/start、打印运行中进程版本，失败不再被 `|| true` 吞掉，并只读取本次启动后的 journal。
- 修复“磁盘已安装 v0.4.x、内存仍运行 v0.3.x、配置却已覆盖为新版”导致的版本/行为混杂；readiness 不再依赖日志窗口恰好出现 `SOCKS5 listening`。
- 修复 WARP 默认 UDP 端点不可达时恢复状态机不断重试同一端口的问题；现在按 API 端口优先，并有界回退 UDP 2408/500/1701/4500，成功端口会写回后续 reconnect 状态。
- 升级间接依赖 `anyhow 1.0.102 → 1.0.103`，消除 `RUSTSEC-2026-0190` 的 `downcast_mut` unsoundness。

### 优化 / 加固

- supervisor 判定隧道不健康后，SOCKS5 TCP/UDP 请求快速返回标准失败，不再为客户端重试风暴持续分配 netstack socket。
- 新增 `[limits].max_pending_dials`（默认 128），把建连阶段与已建立连接分别限流，将坏线路下 Happy Eyeballs 最坏 buffer 峰值限制在固定范围。
- 上游拨号失败日志改为 debug 明细 + 每 2 秒一条聚合 warning；连接失败指标仍逐次精确累计，避免 journald 洪水反过来消耗 CPU/磁盘。
- 新增 `warp_rust_conns_rejected_tunnel_unhealthy_total` 与 `warp_rust_conns_rejected_dial_pressure_total`，可区分隧道故障和建连压力拒绝。
- 新增安装升级、端点回退和建连容量校验回归测试。

## [0.4.0] - 2026-07-10

### 修复

- DNS 现在保留并缓存完整 A/AAAA 记录集；有界 Happy Eyeballs 会错峰尝试全部候选，不再只试首个 v4/v6 地址。
- 修复 smoltcp 临时端口随机碰撞、connect 取消后的端口回收、poll_at 时钟域不一致。
- 用每 socket 的 connect/read/write/UDP 通知替代 1ms 忙轮询和全局惊群通知。
- 多目标多数派出口探针取代单一 1.1.1.1 探针，并丢弃恢复期间排队的过期探针事件。
- 恢复阶梯第一级现在复用内存中已验证配置直接重连；只有更高一级才访问 Cloudflare API。
- TCP/UDP 句柄现在持有创建它的隧道租约，热替换不再中止旧连接的后台驱动任务。
- TCP idle timeout 改为上下行共享活动计时，持续的单向下载/上传不再被误杀。
- 修复 UDP ASSOCIATE 源地址劫持、把会话寿命误当 idle timeout、子任务退出后 relay 残留，以及超时 JoinHandle detach。
- 修复关键服务退出后主进程仍假装健康、WARP API/DNS 请求无总超时、身份轮换/重注册在新隧道握手前覆盖现用账号。
- 隧道 DNS 校验随机 transaction ID、响应源/flags/rcode，并拒绝截断或畸形域名。

### 优化 / 加固

- 默认 TCP 单向 buffer 从 1MiB 调整为 256KiB，relay 每方向从 256KiB 调整为 64KiB。
- DNS 缓存、虚拟设备包队列、拨号候选和候选并发均增加硬上限；缓存满载淘汰为 O(1)。
- 临时端口扩到 32768 个并与配置容量联动校验，高并发 Happy Eyeballs 不会过量承诺。
- WARP API bearer token 不再走可 panic 的 HeaderValue unwrap；SOCKS 密码改为常量时间比较。
- 公网监听强制 16 位、含大小写和数字的密码；`/healthz` 反映真实出口 quorum，`/livez` 保留进程存活检查。
- 未使用的 wireguard-netstack DoH/config 模块改为 feature gate，减少生产二进制攻击面。

## [0.3.3] - 2026-06-29

### 修复（内存泄漏，重点）

- **`TcpConnection::connect` 在「连接成功之前」的失败/取消路径上泄漏 socket buffer。**
  `create_tcp_socket()` 会立即把携带 `rx + tx = 2×tcp_buffer_size`（默认 1MiB → **2MiB**）的
  smoltcp socket 加入 `SocketSet`，而唯一兜底释放的 `Drop for TcpConnection` 只在 `Ok(Self)`
  构造成功后才存在。于是以下三条路径每次都会把 2MiB 永久遗留在主隧道的 `SocketSet` 里，
  跨连接单调累积（现场实测 RSS 涨到 ~1.6 GiB、AnonHugePages ~1.3 GiB 与 THP 2MiB 粒度对齐）：
  - **路径 A**：`netstack.connect()?` 提前返回 `Err`（无 v6 隧道时的 `Ipv6NotSupported` 等）；
  - **路径 B**：happy-eyeballs 双栈拨号时，`tokio::select!` 的败者 future 在 `wait_for_activity().await`
    处被 drop；
  - **路径 H**：健康探针 `timeout()` 到期 drop 仍 park 的 connect future（隧道劣化时即使零客户端
    流量也持续泄漏）。

  修复：在 `connect` 内引入栈上 RAII `SocketGuard`，任何 `?` 早退 / Err 返回 / `await` 取消都会
  触发其 `Drop → remove_socket`；仅在返回 `Ok(Self)` 前 disarm，把所有权交还 `TcpConnection::Drop`。
  一个 guard 同时修复 A/B/H 三条路径。

### 新增

- **指标 `warp_rust_netstack_sockets_active`（gauge）** 与 `NetStack::socket_count()`：暴露 netstack 内
  活跃 socket 数。`create_*_socket` / `remove_socket` 严格配对，活跃连接平稳而该值单调上升即为
  socket 泄漏的直接信号。
- **回归测试** `connect_leak_tests`：无需真实 WARP peer，直接断言路径 A 早退、路径 B 取消后
  `socket_count() == 0`（缺少 guard 时这些测试会失败）。

### 优化 / 变更

- **happy-eyeballs 拨号在隧道无 IPv6 出口时丢弃 v6 候选**（新增 `Tunnel::has_ipv6()`），从源头省掉
  注定 `Ipv6NotSupported` 的无谓拨号（即路径 A 的高频触发）。
- **DNS singleflight** leader 改用 RAII guard 清理 `in_flight` map，取消安全（leader future 被 drop 时
  不再残留条目）。
- **WireGuard 收包回发** 改为在锁外顺序 `send_to().await`，消除原「每个回发包一次 `tokio::spawn`」
  的无界 detached task 与每包一次 `Arc` clone。
- **UDP relay** 纯 v4 associate 不再分配 v6 接收缓冲（省 64 KiB/associate）。
- 内部依赖 `wireguard-netstack` fork 版本 `0.3.1 → 0.3.2`。

### 升级提示

- 升级后**重启**进程以回收已经泄漏的内存（进程内无法回收孤儿 socket）。
- 每条 TCP 连接稳态占用约 `2×tcp_buffer_size`。内存吃紧时可调小：`[warp].tcp_buffer_size`
  `1MiB → 256KiB`、`[limits].relay_buffer_size` `256KiB → 64KiB`。
- 监控新指标 `warp_rust_netstack_sockets_active` 验证修复：它应稳定贴合活跃连接数。

## [0.3.2]

- 七项第二轮修复 + 容器开放代理 BREAKING 收紧（裸 `docker run -p 1080:1080` 默认启动失败，
  需显式 `WARP_RUST_TRUSTED_HOST_NET=1` 或配置 `[server.auth]`）。

## [0.3.1]

- 七项修复 + 高并发吞吐优化（netstack 锁纪律：MB 级 alloc 移出锁外、组合 recv/send 单次取锁等）。

## [0.3.0]

- 提升 WARP SOCKS 吞吐（事件驱动 poll loop、扩大并回压 WG 收发通道）。

## [0.2.3]

- WARP peer endpoint 优先 DNS 解析，IP 仅作 fallback。

[0.4.5]: https://github.com/Shannon-x/cf-warp-rust/releases/tag/v0.4.5
[0.4.4]: https://github.com/Shannon-x/cf-warp-rust/releases/tag/v0.4.4
[0.4.1]: https://github.com/Shannon-x/cf-warp-rust/releases/tag/v0.4.1
[0.4.0]: https://github.com/Shannon-x/cf-warp-rust/releases/tag/v0.4.0
[0.3.3]: https://github.com/Shannon-x/cf-warp-rust/releases/tag/v0.3.3
[0.3.2]: https://github.com/Shannon-x/cf-warp-rust/releases/tag/v0.3.2
[0.3.1]: https://github.com/Shannon-x/cf-warp-rust/releases/tag/v0.3.1
[0.3.0]: https://github.com/Shannon-x/cf-warp-rust/releases/tag/v0.3.0
[0.2.3]: https://github.com/Shannon-x/cf-warp-rust/releases/tag/v0.2.3

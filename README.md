# warp-rust

一个长期常驻、通过 Cloudflare WARP 出口的个人 SOCKS5 代理，用异步 Rust 编写。一次部署，浏览器/CLI 指到 `127.0.0.1:1080`，对外 TCP + UDP 流量就从 Cloudflare 边缘 IP 出去。

## 功能特性

- **首次启动自动注册** Cloudflare WARP 账号；凭据持久化到 `data/account.json`（权限 0600）。后续重启复用同一身份，不会重复消耗注册配额。
- **SOCKS5 CONNECT 与 UDP ASSOCIATE 同时支持。** UDP 报文走 WireGuard 隧道里的用户态 UDP socket，DNS、QUIC 等场景端到端可用，不是只能跑 TCP。
- **用户态 WireGuard**，基于 [`wireguard-netstack`](https://crates.io/crates/wireguard-netstack)（本仓库在 `vendor/` 下做了 fork，新增 UDP 暴露）。**无需 `wg-quick`、无需 TUN 设备、无需 root**。
- **Google 人机验证自动换 IP**（v0.5.0）：后台定期经隧道探测 Google，发现当前 WARP 出口 IP 被判为「异常流量」时，自动注册新账户换一个出口 IP——新隧道先建好、确认没被标记才切换，旧连接不会被切断。v0.5.1 起，出口 IP 被 Google 当成中国大陆 IP（俗称「送中」）时同样会换。v0.5.3 起 IPv4、IPv6 出口分开判断：只有一族有问题时不换 IP，新连接自动只走正常的那一族；也可以固定只用 IPv6 或只用 IPv4。详见下文「出口 IP 被 Google 标记时自动换 IP」。
- **带自愈的 supervisor**，四级恢复阶梯：重连 → 刷新配置 → 重新注册（带 10 分钟冷却防止 Cloudflare 限流）→ 轮转到 `data/identities/` 中的下一个身份。前两级是**原地重连**（v0.5.0）：只换 UDP socket 和 WireGuard 会话，已建立的连接不受影响。默认每 30 秒并发探测 3 个独立公网目标，2 个成功才判定出口健康；WARP 连接会保留全部 DNS A/AAAA 与 API 地址，并按 `(IP, port)` 在 2408/500/1701/4500 间有界故障转移。
- **SIGTERM/SIGINT 优雅停机**，所有子任务响应 CancellationToken，WireGuard 后台任务正常 abort，无残留。
- **Prometheus 指标** 暴露在 `/metrics` 端点（默认 `127.0.0.1:9090`）：连接数、流量字节、探针成败、UDP 回压/丢包、隧道重建与活跃 generation、重注册次数、身份轮转次数、活跃 UDP ASSOCIATE 数。
- **配置变更检测（解析校验，不热应用）** — `config.toml` 改动会被监听并立即重新解析，TOML 语法错或字段错会马上在日志里报告；**但新配置不会自动应用到运行中的进程**，改完后需 `sudo systemctl restart warp-rust` 才生效。`systemd restart` 不会动 `data/account.json`，正在跑的 WARP 凭据/身份轮转状态都会保留。
- **多条隧道分担新连接**（v0.7.0）：`[warp] tunnels = 3` 让一个实例同时用 3 个 WARP 账户、3 条隧道，新连接分给最近新建连接最少的那条。每条隧道各自探测、各自重连、各自换 IP，一条出问题不影响其余几条。默认 1 条，行为和以前一样。详见下文「v0.7.0」。
- **域名解析不依赖单一 DNS**（v0.7.0）：宿主 DNS 查询失败或者 1 秒没回答时改经隧道查询；查询失败只缓存 1 秒，并且沿用刚过期的结果。
- **单实例 3 万条并发连接**（v0.6.0）：连接缓冲按需分配、空闲归还，空闲连接每条约 9 KiB；全部连接共用一份内存预算，预算用完时连接降速而不是多占内存；并发上限按内存自动推算，2 GiB 起就是单实例上限 30000。已建立连接和建连请求分别限流，坏线路下的客户端重试不会无界放大内存占用。详见下文「高并发部署」。
- **DoS 防护**（v0.1.1）：内置最大并发上限、握手超时、idle 超时、鉴权失败延迟（防暴破），全部可在 `[limits]` 调
- **开放代理保护**（v0.1.1 + v0.3.2 收紧）：启动前校验，**拒绝**「非 loopback bind + 无 auth」组合启动。可通过 `WARP_RUST_ALLOW_OPEN_PROXY=1` 整体跳过校验（高风险）；**容器场景**还可通过 `WARP_RUST_TRUSTED_HOST_NET=1` 仅放行「容器内 0.0.0.0 + 宿主 `-p 127.0.0.1:...` 限定」这一窄场景。仓库 `scripts/run-docker.sh` / `docker-compose.yml` / `scripts/quickstart.sh` 已默认注入；**裸 `docker run -p 1080:1080 ghcr.io/...` 启动失败**（v0.3.2 BREAKING：必须显式 opt-in，杜绝意外把无鉴权 SOCKS5 挂到宿主 INADDR_ANY）。
- **DNS 可选隧道隔离**（v0.1.1）：`[dns].mode = "tunnel"` 开启后，Domain ATYP 解析只走 WARP，不向宿主 DNS 泄漏
- **多架构发布**：每个 release 自动发布 Docker 镜像（linux/amd64 + linux/arm64）与预编译二进制（Linux x86_64-musl / Linux aarch64-musl / Windows x86_64 / macOS Apple Silicon）。

## v0.7.0：多条隧道分担新连接，域名解析不再放大故障

| 现象 | 根因 | 现在 |
| --- | --- | --- |
| 连接数不高，但每秒新建连接一多，新连接就大量超时（已建立的连接正常） | 一个实例只有一个 WARP 账户、一条隧道，所有新连接都从它出去 | `[warp] tunnels = N`：N 个账户、N 条隧道，新连接分给最近 1 秒新建最少的那条 |
| 健康探测失败一轮，所有新连接被拒绝约 7 秒 | 一轮失败就把整个服务判成不健康，直到重连、复查完成 | 连续 2 轮失败才停止给**那一条**隧道分新连接；所有隧道都不健康才拒绝（只有一条隧道时同样受益） |
| 每个请求 IPv4、IPv6 各拨一次，新建连接数翻倍 | 两族地址都有的目标按 Happy Eyeballs 两族几乎同时拨 | 每条隧道记着最近哪一族连得成，先只拨那一族，失败或 2 秒没连上才换另一族 |
| 宿主 DNS 一阵一阵超时，这段时间大量请求「域名解析不出地址」 | 只问宿主 DNS；一次超时被当成「没有这个域名」缓存 5 秒；缓存一过期，刚解析出来过的地址也用不上 | 宿主 DNS 失败或 1 秒没回答就经隧道查询；失败只缓存 1 秒；查询失败时沿用过期不超过 1 小时的结果 |

### 开启多条隧道

```toml
[warp]
tunnels = 3
```

重启后的过程：

1. 现有账户（`data/account.json`）是第 0 条隧道，照常启动，不会被替换。
2. 第 1、2 条隧道各注册一个新的免费 WARP 账户，存到 `data/t1/account.json`、`data/t2/account.json`。两次注册之间隔 `tunnel_register_spacing`（默认 30 秒），期间已经就绪的隧道照常服务。以后重启直接用盘上的账户，不再注册。
3. 每条隧道通过第一次健康探测后开始接新连接（日志 `隧道就绪，开始接新连接 tunnel=1`）。账户已经在盘上的几条，启动时会一起等到就绪再开始接新连接（最多等 15 秒），免得刚启动的连接全压在第 0 条上。

之后每条隧道各管各的：

- **分配**：新连接分给健康的隧道里最近 1 秒新建连接最少的那条（`tunnel_select = "round_robin"` 改为轮流）。已经建立的连接不会被挪动；同一个客户端、同一个域名的连接不保证走同一条隧道，也就是不保证从同一个出口 IP 出去。
- **故障**：一条隧道连续 `[health] unhealthy_after`（默认 2）轮探测失败，就不再给它分新连接，并且只重连它自己；它上面已有的连接不动，其余隧道照常。探测要几十秒才能下结论，所以另有一条更快的规则：一条隧道上连续 3 个请求都拨不通、而别的隧道可用时，新连接先分给别的隧道，只每秒放一个请求过去试探，拨通一次就恢复。
- **换 IP 和地区检测**：每条隧道各自检测、各自换账户。`[reputation] max_rotations_per_hour` 是全部隧道合计的上限。`data/identities/` 身份池由全部隧道共用，同一个账户不会同时用在两条隧道上。
- **IPv4 / IPv6**：`[egress] family` 对每条隧道分别生效（`auto` 时各看各的检测结果）；`family_per_tunnel = ["auto", "auto", "v4"]` 可以逐条指定。
- **日志和指标**：多条隧道时，每条隧道的日志带 `tunnel{id=N}`；连接数、拨号、探测、换 IP 等指标带 `tunnel` 标签。

**回退**：把 `tunnels` 改回 1 重启，只用原来的账户；`data/t1`、`data/t2` 留在盘上，下次调大时接着用。换回 v0.6.0 的二进制也可以，配置不用改：旧版不认识的配置项会被忽略，读的是同一个 `data/account.json`。

**几条合适**：没有自动伸缩，按机器手工设。每条隧道多占一个 UDP socket 和一套用户态协议栈；并发上限（单实例 30000）是全部隧道合计的，不随隧道数增加。上限 16 条。

**没有在真实线路上验证过的部分**：多条隧道的分配、单条故障和恢复是用本机的 wireguard-go 对端实测的（见 [CHANGELOG](CHANGELOG.md)）；同一个 IP 注册并同时使用多个免费 WARP 账户，Cloudflare 会不会限流或另眼相看，需要在线上少量机器上先观察。建议先用 `tunnels = 1` 升级确认行为没变，再挑机器调大。

### 域名解析

`[dns] mode = "system"`（默认）时的顺序：

1. 先问宿主 DNS。它明确回答了（有地址，或者没有这个域名）就用它的。
2. 它报错、或者 1 秒还没回答，同时经隧道去问 `[dns] servers`（默认 1.1.1.1 和 1.0.0.1），谁先给出地址用谁的。隧道内的查询 0.4 秒没有回答就向下一个服务器再发一次，多条隧道时换一条隧道发。
3. 都没问到：这个域名不久前（`stale_ttl`，默认 1 小时内）解析出来过，就继续用那一份地址。
4. 还是没有才失败，并且只记 `failure_ttl`（默认 1 秒），之后的请求会重新查。

`warp_rust_dns_fallback_total` 持续增长说明宿主 DNS 有问题（只是没有影响到请求），`warp_rust_dns_lookup_failed_total` 增长才是请求真的受到了影响。不想让任何查询经隧道走，设 `fallback = false`。`mode = "tunnel"` 时只经隧道查询，不会回头问宿主 DNS。

## v0.6.0：单实例 3 万条并发连接

| 现象 | 根因 | 现在 |
| --- | --- | --- |
| 连接数停在一两千条，新连接全部被拒绝 | 每条连接一建立就预分配 320 KiB 缓冲，并发上限只能按内存往小里算，旧的调优脚本还会把它写死在配置里 | 缓冲按需分配，并发上限的自动值 2 GiB 内存起就是 30000 |
| 内存只涨不落 | 缓冲用过一次就驻留到连接关闭：3 万条连接各传过 160 KiB 后占约 3.9 GiB | 每 2 到 3 秒把缓冲收回到实际用量，空闲连接收回到 0 |
| 连接越多越慢 | 用户态 TCP 栈每个包都要扫描同一分片里的全部 socket，分片数只跟 CPU 核数走 | 分片数跟随并发上限（约每 256 条连接一个分片） |
| 大流量连接多了内存不可控 | 每条连接各占各的缓冲，没有总量限制 | 全部连接共用一份缓冲预算（默认内存的 25%），用完后连接降速，不断开 |

**升级后要做的一件事**：配置里写死了 `max_concurrent_connections` 的机器不会自动受益，显式写的值优先。删掉这一行，或者运行下面的脚本（它只做这一件事，并在改动前备份）：

```bash
curl -fsSL https://raw.githubusercontent.com/Shannon-x/cf-warp-rust/main/scripts/tune-concurrency.sh | sudo bash
```

启动日志里的「容量」一行写着实际生效的并发上限。实测数字和完整说明见下文「高并发部署」和 [CHANGELOG](CHANGELOG.md)。

## v0.5.0：断线、反复重连、高并发卡死的根因修复

| 现象 | 根因 | 现在 |
| --- | --- | --- |
| 隔一阵所有连接一起断 | 每次「重连」和 24h 周期刷新都新建隧道，15 秒后强制切断旧隧道上的全部连接；新旧隧道共用一把密钥还会互相 RST | 原地重连：只换 UDP socket + WireGuard 会话，连接保留；周期刷新不再动隧道 |
| 刚连上就探针失败、接着反复重连 | 建隧道时两个端点并行握手，落选的一路也发了握手确认，对端把回程流量发给已丢弃的 socket，新隧道约 15 秒只出不进 | 握手确认延后到隧道被启用时才发，落选的候选从不确认 |
| 偶尔一次丢包就拒绝新连接 30 秒 | 探针单轮失败立即判故障，且要等下一个 30 秒周期才恢复 | 失败先复核；恢复动作结束后立刻复查 |
| 隧道被周期性重建 | 客户端拨不通的目标（扫描器、失效订阅）拉高业务失败率，被当成出口故障 | 先拨金丝雀站点对照，出口正常就不重建 |
| 偶发握手超时、莫名断流 | WARP 的 `reserved`（client_id）字节解析了却从没写进报文 | 每个报文都携带 |
| 连接数一多整体变卡 | 用户态网络栈只有一个实例 + 一把全局锁，每个包线性扫描全部 socket | 按 CPU 核数拆成多个分片，各有独立的锁和轮询任务 |
| 上传偶尔被截断 | 关闭连接时未发完的数据随 socket 一起被丢弃 | 关闭后由轮询任务把数据和 FIN 送达再回收 |
| 上传偶尔卡住几十秒 | TCP 栈（smoltcp 0.13.1）每次快速重传都把重传超时翻倍，丢包集中时几毫秒内翻到 60 秒上限 | 换成带丢包恢复补丁的 smoltcp 0.14.0：立即重传下一个洞，超时下限 200 毫秒，有进展就撤销翻倍 |
| 隧道静默死亡 | UDP 收包循环遇到任何一次接收错误就永久退出 | 瞬态错误只计数并继续 |

完整说明见 [CHANGELOG](CHANGELOG.md)。

### 出口 IP 被 Google 标记时自动换 IP

Google 会把部分 WARP 出口 IP 判为「异常流量」，访问时弹出人机验证。v0.5.0 起默认开启自动处理：

1. 每 5 分钟经隧道向 Google 首页和搜索页各发一次请求（IPv4、IPv6 出口各一次）。任意一个被 `302` 到 `/sorry/…` 或返回 `429` 即为这一族的出口被标记；连不上、超时等情况不算。v0.5.3 起两族分开下结论，要不要换 IP 只看实际在用的那一族（见下文「IPv4 / IPv6 出口分开判断」）。v0.5.2 起默认加上了首页：Google 对首页和搜索页的拦截是分开判断的，出现过首页要求人机验证而搜索页正常的情况。配置文件里显式写了 `[reputation] urls` 的，需要自己把 `"https://www.google.com/"` 加进去。
2. 最近 30 分钟内有 2 次被标记（不要求连续，v0.7.4 起），注册一个新的 WARP 账户（新账户通常会分到不同的出口 IP）。`data/identities/` 里有预注册账户时优先用它们。
3. 新账户的隧道先在旁路建好，并经它连着探测 3 遍 Google（v0.7.4 起，此前只测一遍）。全部干净才切换；不干净就注销这个候选账户再换下一个，每轮最多 4 个。
4. 切换后新连接走新隧道，旧隧道最多保留 30 分钟（v0.7.4 起，此前 5 分钟）让在途连接自己结束，随后注销旧账户。

日志里会看到类似：

```text
WARN Google 判定当前出口 IP 为异常流量，申请更换出口 IP
INFO 候选出口 IP 没有通过 Google 检测，丢弃 attempt=1 exit=104.28.x.x (colo=LAX, warp=on)
INFO 出口 IP 已更换：新出口通过 Google 检测，新连接已切换到新隧道 old_exit=104.28.a.b ... new_exit=104.28.c.d ...
```

需要知道的几点：

- **换 IP 有节流**：换成功后至少停留 30 分钟（`min_exit_dwell`）；新出口很快又不行时，下一次停留 1 小时、再下一次 2 小时，封顶 2 小时。一轮没找到干净 IP 时现有连接不受影响，5 分钟后再试，之后翻倍（封顶 1 小时）。全部隧道合计每小时最多 4 轮。一个地区的出口段整体被标记时，换账户也可能换不出干净 IP，此时程序会保持当前隧道并按冷却重试，而不是无休止地注册。
- **WARP+ 用户**请在 `[warp] license_key` 配置 license，否则换出来的新账户是免费账户。
- 换 IP 成功后旧账户默认会被注销（`[reputation] delete_replaced_account`）；身份池里的账户和 Teams 账户不会被注销。
- 检测到的是「这个出口 IP 现在被 Google 标记」，换 IP 后新 IP 之后仍可能被标记，届时会再次自动更换。
- 不需要这个功能：`[reputation] enabled = false`。

对应指标：`warp_rust_reputation_flagged`（当前是否被标记）、`warp_rust_reputation_check_total{result}`、`warp_rust_reputation_rotation_total{result}`。

### 出口 IP 被 Google 当成中国大陆 IP 时自动换 IP（v0.5.1）

Google 自己的 IP 定位库有时会把海外的 WARP 出口 IP 归到中国大陆（俗称「送中」）：搜索被引到 `google.com.hk`，Gemini、YouTube Premium 等按地区开放的服务不可用。这种情况不弹人机验证，上面的检测发现不了，v0.5.1 起一并处理：

- **判定**：用的还是上面那些探测请求，不增加请求量。`www.google.com` 返回 `302`，且跳转目标的主机名是 `google.com.hk` / `google.cn`，或跳转地址里带 `pref=hkredirect`，即判为被当成中国大陆 IP。其他国家和地区的域名跳转不算。
- **处理**：与人机验证相同。最近 30 分钟内有 2 次就注册新账户，新出口既没被标记、地区也正常才切换。v0.5.3 起只看实际在用的那一族：IPv4 出口被当成中国大陆 IP 而 IPv6 出口正常时不换 IP，新连接改为只走 IPv6（见下一节）。
- **止损**：换 IP 对这种情况不一定有用。Cloudflare 让 WARP 出口 IP 的地理位置跟随本机的真实位置，本机 IP 自己被归到中国大陆时，换多少个账户拿到的都是同一类地址。所以连续 3 轮（`cn_region_give_up_after`）候选全是中国大陆 IP 后（有的是、有的不是时不算，v0.7.4 起），程序暂停因地区换 IP 12 小时（`cn_region_pause`），期满再试一轮。暂停期间检测照常进行；人机验证触发的换 IP 也照常进行，只是不再要求新出口的地区正常。
- 不需要这项检测：`[reputation] detect_cn_region = false`。

日志里会看到类似：

```text
WARN Google 把当前出口 IP 当成中国大陆 IP，申请更换出口 IP reason="www.google.com/ (IPv6): HTTP 302 跳转到 https://www.google.com.hk/url?sa=p&hl=zh-CN&pref=hkredirect…"
INFO 出口 IP 被 Google 当成中国大陆 IP，开始更换出口 IP
WARN 连续多轮换到的出口仍被 Google 当成中国大陆 IP，暂停因地区换 IP。… rounds=3 pause=43200s
```

想手动确认当前出口在 Google 眼里是哪里（把端口换成你的 SOCKS5 端口）：

```bash
curl -s -o /dev/null -D - -A 'Mozilla/5.0' -x socks5h://127.0.0.1:1080 \
  'https://www.google.com/search?q=weather&hl=en' | grep -iE '^(HTTP|location)'
```

只有一行 `HTTP/… 200` 是正常；`location` 指向 `google.com.hk` 就是被当成了中国大陆 IP，指向 `/sorry/` 是人机验证。

对应指标：`warp_rust_reputation_cn_region`（当前是否被当成中国大陆 IP）、`warp_rust_reputation_check_total{result="cn_region"}`；`warp_rust_reputation_rotation_total` 新增两个 `result`：`cn_region_gave_up`（进入暂停）、`cn_region_paused`（暂停期内跳过）。

### IPv4 / IPv6 出口分开判断，自动选用（v0.5.3）

一个 WARP 账户有一个 IPv4 出口和一个 IPv6 出口，这是两个不同的 IP，Google 对它们的判断经常不一样。现场遇到的典型情况：IPv4 出口被当成中国大陆 IP（跳香港、Gemini 不可用），同一个账户的 IPv6 出口完全正常。v0.5.2 及之前在这种机器上有两个问题：

- 拨号是 Happy Eyeballs：IPv6 先发，稍慢一点（默认 200ms）就并行试 IPv4，谁先连上用谁，所以总有一部分连接落到 IPv4 出口上；
- 检测把两族合在一起下结论：IPv4 有问题就换 IP，而地区问题换不掉，三轮之后暂停 12 小时——其实 IPv6 一直能用。

v0.5.3 起两族分开判断，用哪一族由 `[egress] family` 决定：

| `family` | 行为 |
| --- | --- |
| `"auto"`（默认） | 按检测结果自动选。只有一族通过就只用那一族；两族都通过就两族都用；两族都没通过时用问题较轻的一族（被拦截轻于被当成中国大陆 IP），并按那一族的问题去换 IP |
| `"ipv6"` | 只用 IPv6：有 IPv6 地址的目标只走 IPv6，IPv6 再慢也不会退回 IPv4 |
| `"ipv4"` | 只用 IPv4 |
| `"dual"` | 两族都用、任意一族有问题都换 IP。v0.7.0 起两族不再竞速：先拨这条隧道最近连得成的那一族，它失败或者 `[limits] family_fallback_delay`（默认 2 秒）还没连上才换另一族 |

选定某一族之后：

- **拨号**：有这一族地址的目标只走这一族，不再和另一族竞速。TCP 和 UDP 的域名目标都是如此。
- **检测**：只看这一族决定要不要换 IP，候选出口也只要这一族正常就算合格。另一族被拦、被当成中国大陆 IP 都不触发换 IP，也不计入上一节的 12 小时暂停。一个例外：选定只用 IPv6、但最近的请求里有 10% 以上是客户端直接给的 IPv4 地址时，这些连接只能从 IPv4 出口出去，IPv4 出口有问题也会换（v0.7.4 起按实际流量判断；指标 `warp_rust_ipv4_literal_share`）。
- **只有另一族地址的目标**（比如只用 IPv6 时访问一个只有 IPv4 地址的网站，这样的网站很多）默认仍走另一族，否则它们会全部打不开。`[egress] strict_family = true` 时改为直接拒绝。
- **域名查询失败不算「只有另一族地址」**（v0.7.0）。只用 IPv6 时，一个域名的 IPv6 地址查询超时了、只查到 IPv4 地址，这个请求会失败（日志 `address resolution failed`），不会改从 IPv4 出口出去；下一个请求会重新查。此前这种情况会悄悄走 IPv4。

`auto` 的几个细节：

- 检测照常每 5 分钟两族都做，结果变了就跟着切换，切换时日志里有一行：

  ```text
  INFO 出口地址族：有 IPv6 地址的目标只走 IPv6 出口 ipv4="被 Google 当成中国大陆 IP" ipv6="正常"
  ```

- 启动后隧道一通就做第一次检测（此前固定等 20 秒），新连接会等这次检测出结果再拨号，最多等 5 秒。所以重启后马上发起的连接也走选好的那一族。
- 选中的那一族某一轮探不出结论（超时之类）时选择不变，20 秒后复查；连续 3 轮都探不出才放弃这一族、恢复两族都用。
- 换 IP 成功后按新出口的检测结果重新选，新隧道上的第一条连接就走对的那一族。
- 需要 `[reputation] enabled = true`。关掉检测时 `auto` 等同于 `dual`。
- 切换只影响新连接，已经建立的连接留在原来的出口上直到结束。

需要知道的几点：

- **域名要交给代理解析。** 客户端自己解析域名、把 IP 直接交给代理时（`socks5://` 而不是 `socks5h://`），走哪一族是客户端给的那个 IP 决定的，代理没法替它选。curl 请用 `socks5h://` 或 `--socks5-hostname`。
- **选定一族后没有另一族兜底。** 个别网站的 IPv6 地址本身不通，以前会悄悄走 IPv4，在只用 IPv6 的状态下它会连不上。遇到这种情况可以设 `family = "dual"`。
- 已经知道某台机器的 IPv4 出口有问题，可以直接写 `family = "ipv6"`，不依赖检测。
- 想确认当前实际走的是哪一族，可以看出口 IP（返回 IPv6 地址就是走了 IPv6）：

  ```bash
  curl -s -x socks5h://127.0.0.1:1080 https://www.cloudflare.com/cdn-cgi/trace | grep '^ip='
  ```

对应指标：`warp_rust_egress_family_active{family}`（这一族当前是否用于两族地址都有的目标）、`warp_rust_reputation_family_status{family}`（每一族最近一次的判定：0 正常、1 被拦截、2 被当成中国大陆 IP、-1 不知道）、`warp_rust_conns_rejected_family_total`（`strict_family` 拒绝的连接数）。`warp_rust_reputation_flagged` / `warp_rust_reputation_cn_region` 现在反映的是实际在用的那一族。

## v0.4.1：针对大量连接超时与日志洪水的修复

现场日志同时暴露了两类问题：`HANDSHAKE(REKEY_TIMEOUT)` 表示 VPS 到 WARP peer 的 UDP 握手没有及时收到响应；大量 `peer=127.0.0.1` 的 Google 请求则来自本机客户端失败后的并发重试。v0.4.1 修复程序能够控制的放大链路：

- 重复运行安装向导会真正重启现有服务，不再出现“文件是新版、内存仍跑旧版”的混合状态。
- WARP API 返回的端口失败后，自动尝试 [Cloudflare WireGuard 文档列出的](https://developers.cloudflare.com/cloudflare-one/team-and-resources/devices/cloudflare-one-client/deployment/firewall/) UDP 2408/500/1701/4500，并记住成功端口供后续重连使用。
- 隧道不健康时 SOCKS5 快速失败；新增 `max_pending_dials = 128` 单独限制建连阶段，避免大量超时请求同时占用 Happy Eyeballs socket buffer。
- 单条失败仍计入 Prometheus，但 warning 每 2 秒聚合一次，避免 journald 日志洪水。
- 升级 `anyhow`，修复 `RUSTSEC-2026-0190` unsoundness。

这些优化不能让外部已屏蔽的 Google/WARP 路由凭空恢复，但会自动寻找可用 WARP UDP 端口，并防止外部线路故障演变成进程内存、CPU 和磁盘压力。

## v0.4.0 相对 v0.3.3：连接可靠性与高并发改进

v0.4.0 的重点是解决“DNS 已经解析成功，但新连接仍然反复 TCP timeout”类问题。它不改变 SOCKS5 协议或使用方式，主要重做拨号、连接生命周期与健康判定。完整条目见 [v0.4.0 发布说明](https://github.com/Shannon-x/cf-warp-rust/releases/tag/v0.4.0)。

| 维度 | v0.3.3 之前 | v0.4.0 改进 |
| --- | --- | --- |
| 域名拨号 | 只保留首个 A/AAAA 地址，其余 DNS 候选不会被尝试 | 缓存完整 A/AAAA 记录集，交错排列并错峰尝试最多 8 个候选。一个 IP 超时时会继续尝试其他候选 |
| 高并发拨号 | 临时端口随机抽取，高并发时可能碰撞；所有 socket 共享唤醒 | 32768 个无冲突端口、TCP/UDP 分离；每 socket 独立事件唤醒，移除 1ms 忙轮询与全局惊群 |
| 稳态内存 | 默认单连接缓冲约 2.5 MiB（2 x 1 MiB TCP + 2 x 256 KiB relay） | 默认约 640 KiB（2 x 256 KiB TCP + 2 x 64 KiB relay），更适合高并发场景 |
| 长连接 / idle | 上下行单独计时，单向持续下载或上传也可能被误杀 | 任一方向成功传输都会续期，只有双向无进展才超时；UDP 也使用真正的活动 idle |
| 隧道热替换 | 替换旧隧道可以中止仍存活连接的后台驱动 | TCP/UDP 句柄持有旧隧道租约；新连接走新隧道，旧连接可自然结束 |
| 自愈与就绪性 | 单一 1.1.1.1 探针，第一级恢复就会访问 API | 3 个公网目标的 2/3 quorum；第一级只复用已验证配置重连，更高阶段才请求 API |
| 取消与账号安全 | 某些取消路径会 detach 子任务；身份切换先覆盖本地账号 | relay 子任务 abort-on-drop 并回收；候选身份先完成握手，再原子持久化与切换 |
| 网络与协议防护 | 隧道 DNS 校验较少，UDP ASSOCIATE 的客户端源地址约束不足 | DNS 随机事务 ID 及回包来源/flags/rcode 校验；UDP 绑定 TCP peer IP 与首个源端口；密码使用常量时间比较 |
| 运维可观测性 | 只能以端口连通判断健康 | `/healthz` 反映公网出口 quorum，`/livez` 只判断进程存活；增加拨号尝试/失败/超时指标 |

### 从 v0.3.3 升级时的注意事项

- 旧 `config.toml` 如果显式写了 `tcp_buffer_size = 1048576` 或 `relay_buffer_size = 262144`，升级不会自动改掉这些值。想使用 v0.4.0 的默认内存模型，请改为 262144 和 65536。
- 为了让域名多候选拨号生效，建议在 `[limits]` 显式配置 `connect_timeout = "12s"`、`happy_eyeballs_delay = "200ms"`、`max_dial_candidates = 8` 和 `max_parallel_dials = 2`。
- systemd 部署请用 `/healthz` 做 readiness 探测，用 `/livez` 做进程存活检查。升级到 v0.4.1 后建议增加 `max_pending_dials = 128`；旧配置缺少该字段时也会自动使用此默认值。

---

## 高并发部署（机场 / 多用户节点）

v0.6.0 起单实例可以承载 3 万条并发 TCP 连接，默认配置在 2 GiB 及以上内存的机器上
就是这个数，不需要调参数。需要确认的只有三件事：

1. **配置里没有写死 `max_concurrent_connections`。** 旧版的调优脚本和部分部署
   脚本会写死它（常见的是 1024 的倍数），显式写的值优先于自动值。症状是连接数
   停在某个整数上、日志里大量「连接被拒绝：达到 max_concurrent_connections」。

   ```bash
   # 先看会改什么
   curl -fsSL https://raw.githubusercontent.com/Shannon-x/cf-warp-rust/main/scripts/tune-concurrency.sh \
     | sudo bash -s -- --dry-run

   # 把并发上限交还给自动值并重启服务（改动前备份，起不来自动回滚）
   curl -fsSL https://raw.githubusercontent.com/Shannon-x/cf-warp-rust/main/scripts/tune-concurrency.sh \
     | sudo bash
   ```

2. **文件描述符够用。** 每条连接占一个描述符。程序启动时会把软上限提到硬上限，
   一键安装脚本的 systemd 单元是 `LimitNOFILE=65535`，足够 3 万条。自己写的
   systemd 单元或 Docker 需要保证硬上限不低于「并发上限 + 512」
   （Docker：`--ulimit nofile=65535:65535`）。不够时程序会把并发上限收紧到放得下
   的数，并在日志里说明。
3. **看启动日志确认。** 有一行写着实际生效的值：

   ```text
   INFO 容量：并发上限、连接缓冲的内存预算、协议栈分片数 max_concurrent=30000 buffer_memory_mb=1024 tcp_buffer_kib=128 netstack_shards=118 nofile=65535
   ```

### 内存怎么算

内存分成两部分：

- **每条连接的固定开销**：空闲连接实测约 9 KiB（socket 结构和转发任务），不随
  流量变化。3 万条空闲连接约 260 MiB。
- **缓冲**：只有正在传数据的连接才占，按 4 KiB 起、每次翻倍长到
  `tcp_buffer_size`（默认每个方向 128 KiB），停下来 2 到 3 秒后收回。全部连接的
  缓冲合计不超过 `[limits] buffer_memory_mb`。

预算用完时，新的增长请求被拒绝，连接退到每个方向 4 KiB 的保底继续工作：通告给
对端的 TCP 窗口变小，对端自己慢下来。连接不会断，内存也不会再涨。
`warp_rust_buffer_memory_denied_total` 持续增长就说明预算偏小。

不写这两项时的自动值（内存指物理内存和 cgroup 上限里较小的那个，容器的
`--memory`、systemd 的 `MemoryMax=` 都会被考虑）：

| 内存 | 并发上限 | 缓冲预算 |
| --- | --- | --- |
| 512 MiB | 约 7600 | 128 MiB |
| 1 GiB | 约 15000 | 256 MiB |
| 2 GiB | 30000 | 512 MiB |
| 4 GiB | 30000 | 1 GiB |
| 8 GiB 及以上 | 30000 | 内存的 25% |

- 并发上限 = `内存 × 35% ÷ 24 KiB`，最高 30000。24 KiB 是每条连接固定开销的
  上限估计：空闲时的 9 KiB，加上预算用完后仍然保证的收发缓冲保底。
- 缓冲预算 = 内存的 25%；和「并发上限 × 24 KiB」合计不超过内存的 75%，最少
  16 MiB。
- 两项都可以显式写。`并发上限 × 24 KiB + 缓冲预算` 达到物理内存的 80% 时程序
  拒绝启动。
- 内核为客户端一侧的 socket 分配的内存不在这个预算里。

`tcp_buffer_size` / `relay_buffer_size` 现在只决定单条连接最多能用多少缓冲
（也就是单条连接的最高速度，约为 `tcp_buffer_size ÷ RTT`），不再决定每条连接
占多少内存。此前为了多放连接而调小过它们的，可以调回默认值，上面的脚本会把旧版
`--profile max-conn` 写下的值恢复。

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
个描述符）：全部建立后空闲 164 MiB，每条各传 160 KiB 期间最高 358 MiB，传完回到
166 MiB，全部关闭后 23 MiB；8 条连接同时大流量 1141 Mbit/s；没有失败的请求。

### 硬上限：单实例 30000 条

用户态 TCP 栈有 **32768** 个本地端口，每条连接占一个，建连阶段的备选连接和刚关闭、
还在收尾的连接也各占一个，所以并发上限最高 30000，配置调不动。

**更多连接需要多实例**：单机运行多个 warp-rust，各自监听不同端口、各自独立的
WARP 账户和隧道，前面用 V2bX 多 outbound 或 nginx stream 做负载均衡，N 个实例
就是 N × 30000 条。每个实例是一条独立的 WireGuard 隧道，总带宽也随实例数增加。
盯 `warp_rust_ephemeral_port_exhausted_total`，非零就说明该加实例了。

连接数上万之后还要看内核一侧：客户端到代理的每条 TCP 连接在内核里也有一个
socket；机器上开着 conntrack 的话，`net.netfilter.nf_conntrack_max` 要高于预期的
连接数。

## ⚡️ 一行命令安装（Linux + systemd 服务器，最推荐）

不用 git clone、不用装 cargo、不用编译——脚本自动检测 x86_64 / aarch64，从 GitHub Release 下载预编译二进制，装 systemd 服务，开机自启。**默认绑 `127.0.0.1` 不需要密码**。

```bash
# === 本机使用（默认 127.0.0.1:1080，无密码）===
curl -fsSL https://raw.githubusercontent.com/Shannon-x/cf-warp-rust/main/install.sh | sudo bash

# === 对外暴露端口（自动生成 24 位强密码并打印）===
curl -fsSL https://raw.githubusercontent.com/Shannon-x/cf-warp-rust/main/install.sh \
  | sudo bash -s -- --port 1080 --expose

# === 对外暴露 + 自己指定强密码（≥16 位，含大小写+数字）===
curl -fsSL https://raw.githubusercontent.com/Shannon-x/cf-warp-rust/main/install.sh \
  | sudo bash -s -- --port 1080 --expose --user me --pass 'MyVeryStrong16Pass'

# === 更新到最新版（保留配置）===
curl -fsSL https://raw.githubusercontent.com/Shannon-x/cf-warp-rust/main/install.sh \
  | sudo bash -s -- --update

# === 卸载（保留配置文件，方便重装；要彻底清理脚本最后会提示）===
curl -fsSL https://raw.githubusercontent.com/Shannon-x/cf-warp-rust/main/install.sh \
  | sudo bash -s -- --uninstall
```

安装后会有：
- 二进制在 `/usr/local/bin/warp-rust`
- 配置在 `/etc/warp-rust/config.toml`（权限 0640，仅 root 与服务用户可读）
- 数据在 `/var/lib/warp-rust/`（含 WARP 凭据，权限 0750）
- systemd 服务 `warp-rust.service`，已启用并启动；重复安装时会明确重启现有进程，带完整安全 hardening

常用命令：

```bash
sudo systemctl status warp-rust          # 看状态
sudo systemctl restart warp-rust         # 重启
sudo journalctl -u warp-rust -f          # 跟日志
curl --socks5-hostname 127.0.0.1:1080 https://1.1.1.1/cdn-cgi/trace   # 验证（期望 warp=on）
```

确认磁盘与正在运行的进程版本一致：

```bash
/usr/local/bin/warp-rust --version
PID=$(systemctl show warp-rust -p MainPID --value)
sudo /proc/$PID/exe --version
```

---

## 🛠 仓库内脚本（开发场景）

如果你 `git clone` 了仓库，`scripts/` 下另有三个脚本，按场景挑：

| 脚本 | 用法 | 适合场景 |
| --- | --- | --- |
| **`install.sh`** | 一行 `curl …\| sudo bash` 装 systemd 服务 | **生产 Linux 部署（推荐）** |
| **`quickstart.sh`** | 全交互式，逐步问你端口 / 暴露范围 / 鉴权 | 第一次跑、本机调试 |
| **`run-binary.sh`** | 一行带参数；有 `cargo` 就编译，没有就自动下载 release | 本机 / 服务器前台跑 |
| **`run-docker.sh`** | 一行带参数；自动 `docker pull` 或 build | 想用容器隔离 |

### 30 秒上手：本机自用、**无需密码**

```bash
git clone https://github.com/Shannon-x/cf-warp-rust.git
cd cf-warp-rust

# 二进制方式（前台跑；没装 cargo 会自动从 Release 拉对应平台二进制）
./scripts/run-binary.sh
# → 监听 127.0.0.1:1080，无任何鉴权（loopback only，外人到不了）

# 或容器方式（后台跑，自动重启）
./scripts/run-docker.sh
# → 拉 ghcr.io/shannon-x/cf-warp-rust:latest，映射到 127.0.0.1:1080
```

验证一下流量真的从 Cloudflare 出去：

```bash
curl --socks5-hostname 127.0.0.1:1080 https://1.1.1.1/cdn-cgi/trace
# 关键字段：
#   ip=<Cloudflare 出口 IP>     ← 不是你的真实 IP
#   warp=on                      ← 走了 WARP
#   colo=NRT                     ← 出口数据中心代码
```

### ⚠️ 密码什么时候才需要？

**只有把端口绑到 `0.0.0.0` 让外部能访问时（加 `--expose`），脚本才会强制要求密码。** 默认 `127.0.0.1` 模式下完全不要密码：

| 绑定地址 | 谁能访问 | 鉴权 |
| --- | --- | --- |
| `127.0.0.1`（默认） | 仅本机其它进程 | ❌ **不需要密码** |
| `0.0.0.0`（`--expose`） | 互联网/局域网都能访问 | ✅ **强制强密码** |

设计哲学：默认安全且方便——本地无打扰，对外不裸奔。

### 详细用法：`run-binary.sh`

```bash
# 用法：./scripts/run-binary.sh [PORT] [--expose [--user U] [--pass P]]
# PORT 不传默认 1080

# 最简：默认端口 1080，本机无鉴权
./scripts/run-binary.sh

# 换端口
./scripts/run-binary.sh 8964

# 对外暴露 + 自动生成 24 位强密码（推荐做法）
./scripts/run-binary.sh 1080 --expose
# 输出示例：
#   ✓ 自动生成强密码：a8KZmpQfXn5RvtLs0cYHbW3D
#     请立即妥善保存。
#   ▸ SOCKS5 监听：0.0.0.0:1080
#   ▸ 鉴权：warp / 密码见上方或 ./config.runbin.toml

# 对外暴露 + 自定义强密码（≥16 位、含大写+小写+数字，否则拒绝启动）
./scripts/run-binary.sh 1080 --expose --user shannon --pass 'MyVeryStrong16Pass'
```

### 详细用法：`run-docker.sh`

```bash
# 用法：./scripts/run-docker.sh [PORT] [--expose [--user U] [--pass P]] | --stop

# 启动（默认本机 127.0.0.1:1080）
./scripts/run-docker.sh

# 启动到 8964 端口
./scripts/run-docker.sh 8964

# 对外暴露 + 自动强密码
./scripts/run-docker.sh 1080 --expose

# 对外暴露 + 自定义强密码
./scripts/run-docker.sh 1080 --expose --user me --pass 'MyVeryStrong16Pass'

# 停止
./scripts/run-docker.sh --stop

# 指定镜像版本（默认 :latest）
WARP_RUST_IMAGE=ghcr.io/shannon-x/cf-warp-rust:v0.1.0 ./scripts/run-docker.sh
```

容器以 `--restart unless-stopped` 启动，机器重启会自动拉起；镜像优先 `docker pull`，拉不到（如离线）会自动用本地 Dockerfile 构建作为兜底。

### 详细用法：`quickstart.sh`（完全交互式）

```bash
./scripts/quickstart.sh
```

会依次问你：

1. **运行模式**：1=二进制（cargo build），2=Docker 容器
2. **SOCKS5 端口**：默认 1080
3. **绑定范围**：L=仅本机 `127.0.0.1`（推荐），E=对外 `0.0.0.0`
   - 选 E 时会进入密码流程：输入或留空自动生成
4. 若 `config.toml` 已存在，是否覆盖

最后自动生成配置并启动。

### 三种用法对照

```bash
# 本机自用，最简
./scripts/run-binary.sh

# 本机自用 + Docker
./scripts/run-docker.sh

# 公网对外（自动强密码）
./scripts/run-binary.sh 1080 --expose
./scripts/run-docker.sh 1080 --expose

# 公网对外 + 自带密码
./scripts/run-binary.sh 1080 --expose --user me --pass 'MyVeryStrong16Pass'
./scripts/run-docker.sh 1080 --expose --user me --pass 'MyVeryStrong16Pass'
```

---

## 📦 直接下载预编译二进制（不用 cargo）

去 [GitHub Releases](https://github.com/Shannon-x/cf-warp-rust/releases) 下载对应平台的 tar.gz：

| 平台 | 文件名 |
| --- | --- |
| Linux x86_64（musl，静态链接，适合任何发行版） | `warp-rust-vX.Y.Z-x86_64-unknown-linux-musl.tar.gz` |
| Linux aarch64（musl，树莓派/Graviton 等） | `warp-rust-vX.Y.Z-aarch64-unknown-linux-musl.tar.gz` |
| macOS Intel | `warp-rust-vX.Y.Z-x86_64-apple-darwin.tar.gz` |
| macOS Apple Silicon（M1/M2/M3+） | `warp-rust-vX.Y.Z-aarch64-apple-darwin.tar.gz` |

每个包都附带 `.sha256` 校验文件。解压后内含 `warp-rust` 二进制、`config.toml.example`、`scripts/` 与文档。

```bash
# 例：M1 Mac
curl -sSL -O https://github.com/Shannon-x/cf-warp-rust/releases/latest/download/warp-rust-v0.1.0-aarch64-apple-darwin.tar.gz
tar xzf warp-rust-v0.1.0-aarch64-apple-darwin.tar.gz
cd warp-rust-v0.1.0-aarch64-apple-darwin

# 仍然可以用一键脚本（脚本会检测到二进制已存在，跳过 cargo build）
./scripts/run-binary.sh

# 或直接跑
cp config.toml.example config.toml
./warp-rust --config config.toml
```

---

## 🐳 Docker 镜像

多架构镜像自动发布到 GitHub Container Registry：

```bash
# 拉取最新 latest（main 分支构建）
docker pull ghcr.io/shannon-x/cf-warp-rust:latest

# 或指定版本
docker pull ghcr.io/shannon-x/cf-warp-rust:v0.1.0

# 直接 docker run（参考脚本的等价写法）
docker run -d \
  --name warp-rust \
  --restart unless-stopped \
  -p 127.0.0.1:1080:1080 \
  -p 127.0.0.1:9090:9090 \
  -v $(pwd)/data:/app/data \
  -v $(pwd)/config.toml:/app/config.toml:ro \
  -e WARP_RUST_TRUSTED_HOST_NET=1 \
  ghcr.io/shannon-x/cf-warp-rust:latest
```

> 提示：v0.3.2 起若 `config.toml` 里 `[server].bind = 0.0.0.0:...` 且无 `[server.auth]`，必须显式 `-e WARP_RUST_TRUSTED_HOST_NET=1` 才能启动（声明宿主已用 `-p` 限定 loopback）。仓库脚本会自动注入；裸 `docker run` 需要自己加。或者改用 `[server.auth]` username/password 方式，则不再需要 trust env。
>
> 提示：如果 `./config.toml` 不存在又传了 `-v $(pwd)/config.toml:/app/config.toml:ro`，docker 会把它当空目录挂入，容器启动会失败。先 `cp config.toml.docker.example config.toml`，或者干脆不传那行 `-v config.toml` 让容器用镜像内置默认。

镜像内默认 `bind = 0.0.0.0:1080`（来自 `config.toml.docker.example`，是**容器命名空间内**的 0.0.0.0，不等于宿主公网）。对外是否暴露完全由宿主 `docker run -p` 决定：

- `-p 127.0.0.1:1080:1080`（**推荐的默认安全姿势**）→ 仅本机可访问，外部用 SSH/Tailscale 转发；
- `-p 0.0.0.0:1080:1080` 或 `-p 1080:1080` → 暴露到所有网卡。此时**强烈建议**在 `config.toml` 配 `[server.auth]`（≥16 位强密码）。

v0.3.2 起新增 `WARP_RUST_TRUSTED_HOST_NET=1`：声明「宿主已用 `-p 127.0.0.1` 限定，我对宿主网络负责」。容器内 `0.0.0.0` + 无 `[server.auth]` 时**必须**设此 env 才能启动，否则被 `Config::validate` 拒绝（启动失败、stderr 明示）。仓库自带的 `scripts/run-docker.sh`、`docker-compose.yml`、`scripts/quickstart.sh` 已自动注入。

如果想自定义配置：`cp config.toml.docker.example config.toml`（**不要**用 `config.toml.example`，那份是给宿主直跑的，默认 `127.0.0.1` 在容器内拿不到 `-p` 转发，正是 bug3 根因），改完再 `docker run -e WARP_RUST_TRUSTED_HOST_NET=1 -v $(pwd)/config.toml:/app/config.toml:ro ...`。

---

## 手动编译

需要 Rust 1.100 或更新版本。

```bash
cp config.toml.example config.toml
cargo build --release
./target/release/warp-rust --config config.toml
```

## 配置项

`config.toml.example` 已带详细注释。重点参数：

| 表段 | 字段 | 说明 |
| --- | --- | --- |
| `[server]` | `bind` | SOCKS5 监听地址。默认 `127.0.0.1:1080` |
| `[server.auth]` | `username` / `password` | 可选；整个表段省略则无认证（loopback 推荐） |
| `[warp]` | `license_key` | WARP+ 订阅密钥，可选 |
| `[warp]` | `refresh_interval` | 周期刷新 WireGuard 配置的间隔。默认 24h |
| `[warp]` | `register_cooldown` | 两次重注册之间的最小间隔。默认 10m |
| `[warp]` | `mtu` | WireGuard 隧道 MTU。默认 1280（IPv6 最小 MTU，最保守，wgcf 同）；确认路径 MTU 足够时可上调，范围 576..=1420 |
| `[warp]` | `tcp_buffer_size` | 每条连接每个方向的 TCP 缓冲上限，也是通告给对端的最大窗口。默认 131072。v0.6.0 起缓冲按需分配，它只决定单条连接最多用多少 |
| `[warp]` | `reserved_bytes` | v0.5.0：在 WireGuard 报文头携带 WARP `client_id`（即其它客户端配置里的 `reserved`）。默认 `true` |
| `[warp]` | `netstack_shards` | v0.5.0：用户态网络栈分片数。默认 `0` = 自动：v0.6.0 起按并发上限推算（约每 256 条连接一个分片，不少于按 CPU 核数算出的值，上限 256） |
| `[warp]` | `tunnels` / `tunnel_select` / `tunnel_register_spacing` | v0.7.0：同时使用几条隧道（默认 `1`，上限 16），每条一个 WARP 账户；新连接的分配方式（默认 `"least_new_conns"`，可选 `"round_robin"`）；新增隧道注册账户的间隔（默认 `30s`） |
| `[limits]` | `max_concurrent_connections` / `max_pending_dials` | 总连接上限与建连阶段上限。默认 按内存自动推算（2 GiB 起为 30000，范围 1..=30000）/ 512 |
| `[limits]` | `buffer_memory_mb` | v0.6.0：全部连接的收发缓冲和中继缓冲合计最多占用的内存（MiB）。默认 `0` = 自动（内存的 25%）。用完后连接降速，不断开 |
| `[limits]` | `relay_buffer_size` | SOCKS TCP 每方向中继缓冲的大小。默认 32768。v0.6.0 起只在有数据要转发时才占用 |
| `[limits]` | `relay_close_grace` | v0.3.2：双向 relay 中一侧退出后给对端的优雅窗口；超时 abort 兜底。默认 `500ms` |
| `[limits]` | `connect_timeout` / `happy_eyeballs_delay` | 全候选总超时与同一族候选的错峰拨号间隔 |
| `[limits]` | `family_fallback_delay` | v0.7.0：先拨的那一族过了这么久还没连上，才去拨另一族。默认 `2s`；设成和 `happy_eyeballs_delay` 一样就是原来的两族几乎同时拨 |
| `[limits]` | `max_dial_candidates` / `max_parallel_dials` | 每个目标的候选数和同时在飞拨号硬上限 |
| `[health]` | `interval` / `timeout` / `targets` / `min_successes` | 多目标 quorum 公网出口探针 |
| `[health]` | `unhealthy_after` / `reject_when` | v0.7.0：一条隧道连续几轮探测失败才停止给它分新连接（默认 `2`；`1` = 原来的行为）；什么时候拒绝新连接（默认 `"all_unhealthy"` = 所有隧道都不健康时，`"never"` = 从不） |
| `[health]` | `confirm_delay` / `canary_hosts` | v0.5.0：探针失败后的复核间隔（默认 `3s`）；业务失败率过高时用来对照的知名站点 |
| `[reputation]` | `enabled` / `check_interval` / `confirm_checks` | v0.5.0：Google 标记检测。默认开启、每 `5m` 探测、最近 `confirm_window`（`30m`）内 2 次被标记才换 IP |
| `[reputation]` | `candidate_checks` / `min_exit_dwell` | v0.7.4：候选要连续通过几遍检测（默认 3）；换成功后至少停留多久（默认 `30m`，很快又不行时翻倍，封顶 2 小时） |
| `[reputation]` | `max_candidates_per_rotation` / `rotation_cooldown` / `max_rotations_per_hour` | 换 IP 的节流：每轮候选数 4、没换成时 `5m` 后再试、每小时最多 4 轮 |
| `[reputation]` | `urls` / `user_agent` / `delete_replaced_account` | 探测 URL（默认 Google 首页和搜索页）、请求 UA、换 IP 后是否注销旧账户 |
| `[reputation]` | `detect_cn_region` / `cn_region_give_up_after` / `cn_region_pause` | v0.5.1：出口被 Google 当成中国大陆 IP 时也换 IP。默认开启；连续 3 轮换不到地区正常的出口后暂停 `12h` |
| `[egress]` | `family` / `strict_family` | v0.5.3：新连接走 IPv4 出口还是 IPv6 出口。`"auto"`（默认，按检测结果自动选）/ `"dual"` / `"ipv6"` / `"ipv4"`；`strict_family = true` 时拒绝只有另一族地址的目标（默认 `false`） |
| `[egress]` | `family_per_tunnel` | v0.7.0：逐条隧道指定 `family`，例如 `["auto", "auto", "v4"]`；没写到的隧道用 `family` |
| `[dns]` | `mode` / `max_cache_entries` | 宿主/隧道 DNS 选择与有界缓存 |
| `[dns]` | `fallback` | v0.7.0：`mode = "system"` 时，宿主 DNS 查询失败或 1 秒没回答就经隧道问 `servers`。默认 `true` |
| `[dns]` | `negative_ttl` / `failure_ttl` / `stale_ttl` | DNS 明确回答「没有这个域名」之后缓存多久（默认 `5s`）；v0.7.0：查询没有得到回答之后隔多久再查（默认 `1s`）；查询没有得到回答时过期多久以内的旧结果继续用（默认 `1h`，`0s` 关闭） |
| `[recovery]` | `reconnect_after` 等四档 | 触发每一级恢复动作的连续失败次数阈值 |
| `[metrics]` | `enabled` / `bind` | Prometheus `/metrics` 端点 |
| `[hot_reload]` | `enabled` | 是否监听配置文件变化 |

所有字段都可以用环境变量覆盖：`WARP_RUST_SERVER__BIND=0.0.0.0:1080`、`WARP_RUST_WARP__LICENSE_KEY=...`（`__` 分隔表段与字段名）。

## 身份池（多账号轮转）

当恢复阶梯到达最高一级时，supervisor 会从 `data/identities/` 取下一个身份替换当前账号。生成身份池：

```bash
mkdir -p data/identities
# 反复注册若干次，每次把生成的 account.json 拷进 identities/
for i in 0 1 2 3; do
  rm -rf data/account.json
  ./target/release/warp-rust --config config.toml &
  sleep 6
  kill %1
  wait %1 2>/dev/null
  cp data/account.json data/identities/$i.json
done
```

轮转采用 round-robin；身份池为空时回退到重新注册 / 重连，不会停摆。

多条隧道（v0.7.0）共用这一个身份池，同一个账户不会同时用在两条隧道上。

身份池同时也是「换出口 IP」的首选候选来源：出口 IP 被 Google 标记时，会先逐个试身份池里的账户（同样要通过 Google 检测才会被采用），用完了才现场注册新账户。身份池里的账户永远不会被程序注销。

## 部署

### systemd（Linux 长驻）

```ini
[Unit]
Description=warp-rust SOCKS5 proxy
After=network-online.target
Wants=network-online.target

[Service]
ExecStart=/usr/local/bin/warp-rust --config /etc/warp-rust/config.toml
WorkingDirectory=/var/lib/warp-rust
Restart=always
RestartSec=5
User=warp-rust
StateDirectory=warp-rust
LimitNOFILE=65535

[Install]
WantedBy=multi-user.target
```

### Docker Compose

```bash
docker compose up -d
# SOCKS5 暴露在 127.0.0.1:1080，/metrics 在 127.0.0.1:9090，数据持久化到 ./data
```

## 可观测性

### 查看日志

`install.sh` 安装后服务跑在 systemd 下，日志走 **systemd-journald**（不是文件），用 `journalctl` 看：

```bash
# 实时跟随（推荐排错用，Ctrl-C 退出）
sudo journalctl -u warp-rust -f

# 最近 100 行
sudo journalctl -u warp-rust -n 100

# 看某个时间窗口
sudo journalctl -u warp-rust --since '1 hour ago'
sudo journalctl -u warp-rust --since today
sudo journalctl -u warp-rust --since '2026-06-01 06:00' --until '2026-06-01 07:00'

# 只看错误及以上级别
sudo journalctl -u warp-rust -p err

# 看 boot 以来的日志
sudo journalctl -u warp-rust -b

# 持续占用磁盘多少
sudo journalctl --disk-usage
```

**手动跑二进制时**（开发场景，不用 systemd），日志直接打到 stdout/stderr，用 `tee` 落盘：

```bash
RUST_LOG=info,warp_rust=info ./target/release/warp-rust --config config.toml 2>&1 | tee warp-rust.log
```

### 日志级别 / 格式

`config.toml` 的 `[logging]` 段：

```toml
[logging]
# tracing env-filter 表达式；RUST_LOG 环境变量优先于此
level = "warn,warp_rust=info"
# 输出格式：compact（默认精简）/ pretty（开发友好彩色）/ json（机器友好）
format = "compact"
```

**install.sh 安装的服务**默认是 `warn,warp_rust=info`——第三方依赖只 warn 以上，自己模块 info，正常运行几乎不写日志，每天通常 <100 KB。要更详细：

```bash
sudo sed -i 's|^level = .*|level = "info,warp_rust=debug,wireguard_netstack=info"|' /etc/warp-rust/config.toml
sudo systemctl restart warp-rust
sudo journalctl -u warp-rust -f
```

**JSON 格式**（导入 Loki/ELK）：

```toml
[logging]
level = "info,warp_rust=info"
format = "json"
```

### Prometheus 指标

```bash
curl -s http://127.0.0.1:9090/metrics | grep ^warp_rust
# readiness：多目标出口 quorum 通过才返回 200；livez 只检查进程存活
curl -f http://127.0.0.1:9090/healthz
curl -f http://127.0.0.1:9090/livez
```

v0.7.0 起，说的是某一条隧道的指标都带 `tunnel` 标签（隧道编号，只有一条隧道时是 `tunnel="0"`）：连接数、字节数、拨号、健康探针、恢复动作、隧道代际、信誉检测与换 IP、地址族。不按标签筛选的查询（`sum(rate(warp_rust_conns_opened_total[5m]))` 之类）结果和以前一样；直接按完整的指标名取单个序列的面板需要加上 `sum()` 或 `tunnel="0"`。`/healthz` 在至少有一条隧道健康时返回 200。

关键指标：

| 指标 | 类型 | 含义 |
| --- | --- | --- |
| `warp_rust_conns_opened_total` / `conns_closed_total` | counter | SOCKS5 TCP 累计开/关数 |
| `warp_rust_conns_rejected_total` | counter | 所有资源/健康原因的累计拒绝数 |
| `warp_rust_conns_rejected_tunnel_unhealthy_total` | counter | 所有隧道都不健康（或者启动时还没有隧道就绪）时的快速拒绝数 |
| `warp_rust_tunnels` | gauge | v0.7.0：配置的隧道条数 |
| `warp_rust_tunnel_healthy{tunnel}` | gauge | v0.7.0：这条隧道现在是否接新连接（1 = 是） |
| `warp_rust_tunnel_suspect{tunnel}` | gauge | v0.7.0：这条隧道上最近的请求是否连续拨不通（1 = 是）。为 1 时只要别的隧道可用，新连接先分给它们 |
| `warp_rust_tunnel_assigned_total{tunnel}` | counter | v0.7.0：分给这条隧道的请求数。几条隧道的速率应当接近 |
| `warp_rust_tunnel_connections{tunnel}` / `warp_rust_tunnel_pending_dials{tunnel}` | gauge | v0.7.0：这条隧道上正在转发的连接数 / 还在建连中的请求数。某一条的后者明显偏高，说明它上面的握手在变慢 |
| `warp_rust_conns_rejected_dial_pressure_total` | counter | 达到 `max_pending_dials` 后的快速拒绝数 |
| `warp_rust_conns_rejected_family_total` | counter | v0.5.3：`[egress] strict_family = true` 时，因目标没有选定那一族的地址而拒绝的连接数 |
| `warp_rust_egress_family_active{family}` | gauge | v0.5.3：`ipv4` / `ipv6` 出口当前是否用于「两族地址都有」的目标（1 = 在用）。`family = "auto"` 时随检测结果变化 |
| `warp_rust_reputation_family_status{family}` | gauge | v0.5.3：每一族出口最近一次的 Google 检测结果：0 正常、1 被拦截、2 被当成中国大陆 IP、-1 不知道 |
| `warp_rust_bytes_up_total` / `bytes_down_total` | counter | 上下行累计字节 |
| `warp_rust_probe_success_total` / `probe_failure_total` | counter | 健康探针成败数 |
| `warp_rust_dial_attempt_total` / `dial_failure_total` / `dial_timeout_total` | counter | 多候选拨号尝试、失败与整体超时 |
| `warp_rust_tunnel_rebuild_total` | counter | 隧道重建数（自愈触发） |
| `warp_rust_ephemeral_port_exhausted_total{proto}` | counter | netstack ephemeral 端口池耗尽次数。端口池固定 32768，是**单实例并发 TCP 连接的架构天花板**；这个指标非零说明需要拆多实例 |
| `warp_rust_max_concurrent_connections` | gauge | v0.6.0：实际生效的并发上限（配置值或自动值，描述符不够时是收紧后的值） |
| `warp_rust_buffer_memory_bytes` / `warp_rust_buffer_memory_limit_bytes` | gauge | v0.6.0：连接缓冲当前占用的内存 / 缓冲预算。前者长期贴着后者说明预算偏小 |
| `warp_rust_buffer_memory_denied_total` | counter | v0.6.0：因预算用完而被拒绝的缓冲增长次数。偶尔增长正常；持续增长说明大流量连接在被限速，需要加内存或调大 `buffer_memory_mb` |
| `warp_rust_relay_buffer_small_total` | counter | v0.6.0：预算用完时，中继改用 4 KiB 保底缓冲的次数 |
| `warp_rust_handshake_stale_total` | counter | WireGuard 会话超过 180s 未成功握手、被判定不健康的次数。活跃会话每 ~120s 重握手，持续增长说明隧道会话反复失效 |
| `warp_rust_egress_degraded_total` | counter | 「拨号探针通过、但业务出口成功率低于 20%」这类选择性故障被判定的次数。**持续增长意味着探针目标可达而业务目标不可达**——要么出口被对端选择性屏蔽，要么 `health.targets` 选得不能代表业务路径 |
| `warp_rust_conns_rejected_log_suppressed_total` | counter | 达到连接上限被拒的连接中，因日志限速未单独打印的条数。与 `conns_rejected_total` 一起看可还原真实过载规模 |
| `warp_rust_reregister_total` | counter | WARP 重注册数 |
| `warp_rust_rotate_identity_total` | counter | 身份池轮转数 |
| `warp_rust_udp_associates_active` | gauge | 当前活跃 UDP ASSOCIATE |
| `warp_rust_udp_tx_buffer_full_total` | counter | 因 netstack UDP 发送缓冲满而进入等待/重试的**报文数**（每报文至多 +1；与下面两项同量纲，可直接算 `recovered / buffer_full` 恢复率） |
| `warp_rust_udp_tx_recovered_total` | counter | UDP 发送缓冲满后在 200ms 窗口内恢复成功的报文数 |
| `warp_rust_udp_tx_dropped_total{reason}` | counter | UDP 最终丢弃数；原因包括 `buffer_timeout`、`packet_too_large`、`send_error`、`generation_retired`、`fragment_flush` |
| `warp_rust_udp_client_rx_dropped_total{reason}` | counter | client→tunnel 方向在入队前丢弃的客户端报文数。`queue_full`：转发队列积压（隧道回压或域名解析慢），持续非零说明上行速率超过隧道承载能力；`oversized`：报文超过隧道能携带的上限，转发侧必然拒绝，通常是客户端未遵守 MTU |
| `warp_rust_effective_mtu` | gauge | 实际下发给 WireGuard 隧道的 MTU。升级后确认配置是否真的生效：`curl -s localhost:9090/metrics \| grep effective_mtu`，v0.4.5 起应为 1280 |
| `warp_rust_netstack_sockets_active` | gauge | 当前 netstack 内 socket 数（TCP+UDP）。**内存健康核心指标**：稳态应贴合活跃连接数；若活跃连接平稳而此值单调上升，即为 socket 泄漏（v0.3.3 已修） |
| `warp_rust_active_tunnel_generations` | gauge | 当前仍被新旧连接持有的完整隧道/netstack 代际数；热替换时可短暂大于 1 |
| `warp_rust_tunnel_generation_forced_retire_total` | counter | drain deadline、绝对寿命或显式清理触发的旧 generation 强制退休次数 |
| `warp_rust_dns_query_total` / `dns_cache_hit_total` | counter | DNS 查询 / 缓存命中 |
| `warp_rust_dns_fallback_total` | counter | v0.7.0：宿主 DNS 没问到、改经隧道问到的查询数。持续增长说明宿主 DNS 有问题，只是没有影响到请求 |
| `warp_rust_dns_lookup_failed_total` | counter | v0.7.0：没有得到回答的查询数（能问的都问过了）。持续增长说明解析真的在失败，不是客户端在查不存在的域名 |
| `warp_rust_dns_stale_served_total` | counter | v0.7.0：查询失败、沿用了过期结果的次数 |
| `warp_rust_wg_tx_backpressure_total` | counter | WG 出口通道满时触发回压重试次数 |
| `warp_rust_wg_tx_dropped_total` | counter | WG 出口通道关闭时丢弃的包（异常预警） |
| `warp_rust_netstack_rx_queue_dropped_total` | counter | netstack 有界 RX 队列满时丢包（持续增长表示 CPU/带宽过载） |
| `warp_rust_handshake_timeout_total` / `idle_timeout_total` / `auth_fail_total` | counter | DoS 防护各类拦截 |

进程 RSS / CPU / 文件描述符不由本程序伪造导出；Linux 部署可另外采集 `node_exporter` 或 `process-exporter`，也可把 systemd/cgroup 指标与上述业务指标联图。

### 内存 / CPU 速查

> 内存自查：`warp_rust_netstack_sockets_active` 应稳定贴合活跃连接数，它随时间单调上升而并发
> 连接数平稳说明有 socket 未释放。v0.6.0 起每条空闲连接约 9 KiB；正在传数据的连接另占缓冲，
> 合计看 `warp_rust_buffer_memory_bytes`，上限是 `warp_rust_buffer_memory_limit_bytes`。
> 进程 RSS 约等于「连接数 × 9 KiB + 缓冲占用」再加几十 MiB 的基础占用。

```bash
# systemctl 自带（最简单）
sudo systemctl status warp-rust   # 直接显示 Memory + CPU

# 即时一行
ps -o pid,user,%cpu,%mem,rss,etime -p $(pgrep warp-rust)

# 30s 间隔持续观察（含 RSS 历史峰值）
while :; do
  PID=$(pgrep warp-rust) && printf '%s  RSS=%6sKB  HWM=%6sKB  CPU=%s%%\n' \
    "$(date +%H:%M:%S)" \
    "$(awk '/^VmRSS/{print $2}' /proc/$PID/status)" \
    "$(awk '/^VmHWM/{print $2}' /proc/$PID/status)" \
    "$(ps -p $PID -o %cpu= | tr -d ' ')"
  sleep 30
done
```

### 几个常用排查命令

```bash
# 服务整体状态（含最近 10 行日志）
sudo systemctl status warp-rust

# 看上次启动失败原因
sudo journalctl -u warp-rust --since '5 min ago' -p warning

# 验证流量真的走 WARP
curl --socks5-hostname 127.0.0.1:1080 https://1.1.1.1/cdn-cgi/trace | grep -E '^(ip|warp|colo)='

# 看 SOCKS5 端口监听状态
ss -tlnp | grep warp-rust
```

### `HANDSHAKE(REKEY_TIMEOUT)` 与 Google 大量超时

- `HANDSHAKE(REKEY_TIMEOUT)` 是 WireGuard 握手发出后约 5 秒没有收到 peer 响应，不是 DNS 报错。v0.4.1 会在重连时尝试备用 UDP 端口；如果所有端口都失败，继续检查 VPS 安全组、宿主防火墙和上游 UDP 策略。
- `peer=127.0.0.1` 表示请求来自服务器本机。Chrome、Android/Google 服务或自动化程序失败后可能快速重试；v0.4.1 会在隧道不健康或建连压力过高时快速拒绝并聚合日志。
- 默认健康探针是 3 个目标取 2 个成功。因此 `probe ok` 代表通用出口 quorum 恢复，不保证某一家网络（例如 Google）的所有端口都可达。可在 `[health].targets` 加入业务关键 IP:port，并相应提高 `min_successes`。

```bash
# Cloudflare 与 Google 分别测试；前者成功而后者失败通常是选择性出口/路由问题
curl --max-time 15 --socks5-hostname 127.0.0.1:1080 https://1.1.1.1/cdn-cgi/trace
curl --max-time 15 --socks5-hostname 127.0.0.1:1080 https://www.google.com/generate_204 -v

# 观察实际 WARP UDP 端口及握手恢复
sudo journalctl -u warp-rust --since '5 min ago' | grep -E 'fallback UDP port|HANDSHAKE|probe|recovery'
```

## 已知限制与注意事项

- **支持 IPv4 与 IPv6 出口（v0.2.0+）。** WARP 给的 `addresses.v6` 会被解析并配置到 netstack；SOCKS5 客户端给 IPv6 目标地址、或 SOCKS5 UDP ATYP=0x04，都能通过 WARP IPv6 出口访问。Domain ATYP 会保留完整 A/AAAA 集合并按 Happy Eyeballs 错峰尝试。v0.5.3 起，`[egress] family` 选定了只用某一族时，有这一族地址的目标只在这一族的地址里错峰尝试。
- **`DOMAIN` 类型目标地址先走宿主机 DNS。** 这样最快、与 `/etc/resolv.conf` 一致，但解析查询本身不走 WARP（v0.7.0 起，宿主 DNS 问不到时会改经隧道查询，见「域名解析」）。如果宿主机上已经有别的 VPN 客户端劫持了 `cloudflare.com` 等常用域名（macOS 上的 1.1.1.1 客户端就会这样），请用 `curl --resolve` 或者直接传 IP 来验证；这是宿主机环境问题，不是代理本身的 bug。开启 `[dns].mode = "tunnel"` 后域名只走隧道内 1.1.1.1:53。
- **SOCKS5 BIND 与 SOCKS5 `FRAG != 0` 不支持。** 这指 SOCKS5 自身的应用层分片字段。隧道
  netstack 已支持有界 IPv4 IP 分片/重组，IPv4 UDP payload 上限为 8164 bytes；smoltcp
  尚不能发送 IPv6 分片，所以 IPv6 UDP payload 上限为 `MTU - 48`（默认 MTU 1280 时为
  1232 bytes），超限会明确报错并计入 `packet_too_large`，不会静默丢包。
- **单实例最多 30000 条并发 TCP 连接。** 用户态 TCP 栈只有 32768 个本地端口。需要更多请运行多个实例，见「高并发部署」。`[warp] tunnels` 增加的是出口，不是这个上限。
- **多条隧道时出口 IP 不固定。** 同一个客户端的连接会分到不同的隧道，从不同的 WARP 出口 IP 出去。按 IP 绑定登录状态的网站可能因此要求重新验证；遇到这种情况把 `tunnels` 设回 1。
- **许可证。** 本二进制链接了两个 GPL-3.0 crate（`warp-wireguard-gen` 与本地 fork 的 `wireguard-netstack`），因此最终二进制为 **GPL-3.0-or-later**。详见 `LICENSE` 与 [SECURITY.md](SECURITY.md)。

## 代码结构

```
src/
├── main.rs                  入口；CLI 解析 + 启动序列
├── config.rs                配置 schema + figment 分层加载
├── config_watch.rs          基于 notify 的配置文件监听（v1 仅校验，不热应用）
├── error.rs                 跨模块统一 Error 类型
├── telemetry.rs             tracing-subscriber 初始化
├── signals.rs               SIGTERM/SIGINT → CancellationToken
├── fdlimit.rs               启动时提高文件描述符上限，不够时收紧并发上限
├── tunnel.rs                ArcSwap<ManagedTunnel>；提供 dial_tcp / bind_udp
├── pool.rs                  隧道池：多条隧道，新连接分给谁，各自的健康状态
├── dns.rs                   域名解析：宿主 DNS / 隧道内查询，缓存，失败时的后备
├── proxy/
│   ├── mod.rs
│   ├── tcp.rs               SOCKS5 CONNECT（并分派 UDP ASSOCIATE）
│   ├── relay_buf.rs         中继缓冲池：有数据时才取用，计入共用的内存预算
│   └── udp.rs               SOCKS5 UDP 数据转发：拆/装包并走隧道
├── warp/
│   ├── account.rs           注册 / 刷新 / 重注册（带冷却）
│   ├── identity_pool.rs     data/identities/ 的 round-robin 轮转
│   └── persistence.rs       0600 权限的 JSON 原子写
├── health.rs                探针循环 → SupervisorEvent
├── reputation.rs            出口 IP 信誉监测：经隧道探测 Google，IPv4 / IPv6 分开判定
├── family.rs                出口地址族的选择：新连接走 IPv4 出口还是 IPv6 出口
├── supervisor.rs            每条隧道一个状态机 + 恢复阶梯
└── metrics.rs               Prometheus exporter + axum /metrics 端点

vendor/
├── wireguard-netstack/      上游 fork：新增 smoltcp UDP socket 暴露、分片、弹性缓冲（见 Cargo.toml）
├── warp-wireguard-gen/      上游 fork：API 解析 IPv6 字段
└── smoltcp/                 上游 0.14.0 加丢包恢复补丁和按需分配的 TCP 缓冲（见其 README）

scripts/
├── quickstart.sh            一键交互式启动
├── run-binary.sh            一键二进制启动（参数化）
├── run-docker.sh            一键容器启动（参数化）
└── tune-concurrency.sh      把配置里写死的并发上限交还给自动值（v0.6.0 改写）

.github/workflows/
├── ci.yml                   fmt + clippy + test + release build
├── docker.yml               多架构镜像构建（amd64 + arm64）推 GHCR
└── release.yml              多平台二进制构建 + 发布到 Releases
```

## 许可证

GPL-3.0-or-later，详见 `LICENSE`。

## 安全

详细安全模型（零侵入网络、对宿主路由的影响、强密码策略、漏洞报告渠道）见 [SECURITY.md](SECURITY.md)。

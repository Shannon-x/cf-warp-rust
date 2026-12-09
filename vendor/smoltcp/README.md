# smoltcp 0.14.0（带丢包恢复补丁的 vendored fork）

这里是 [smoltcp](https://github.com/smoltcp-rs/smoltcp) 0.14.0（上游 commit
`cbfe05f835cfc75bf781addc1c0eb2e1a0df1ea3`，0BSD 许可，见 `LICENSE-0BSD.txt`）
加上一个很小的补丁。只有 `vendor/wireguard-netstack` 依赖它。

## 为什么要 fork

本项目的上传方向（SOCKS5 客户端 → WARP）由 smoltcp 充当 TCP 发送端。发送端没有
启用拥塞控制，一次会把对端窗口允许的数据全部发出去；smoltcp 也不使用对端回报的
SACK 信息来决定重传什么。上游的两个版本在丢包时各有一个问题：

- **0.13.1**：第三个重复 ACK 会把未确认的数据整体重发，但每次这样的快速重传都把
  重传超时（RTO）翻倍，而且只有测到新的 RTT 才会恢复。丢包集中出现时 RTO 几毫秒
  内就被翻到 60 秒上限，这时只要再丢一个重传包，连接就原地卡满 60 秒。
- **0.14.0**：快速重传不再翻倍 RTO，但改成只重传第一段，也没有实现 RFC 6582 的
  partial ACK 处理。同一个窗口丢两个包以上就只能等 RTO，而 RTO 下限是 1 秒；超时
  之后的翻倍同样要等新的 RTT 样本才恢复，持续丢包的链路上很久都等不到。

实测（上传 4 MiB 并回显，对端是 wireguard-go + Linux 内核 TCP；数字是完成时间）：

| 链路 | 0.13.1 | 0.14.0 原版 | 0.14.0 + 本补丁 |
| --- | --- | --- | --- |
| 本机直连，对端接收缓冲区很小，一次突发会被丢掉一截 | 多数 0.1 到 1.2 秒，约一成卡 8 到 90 秒 | 每次至少 1 秒，常见 2 到 10 秒 | 中位 0.28 秒，200 次里最慢 1.1 秒 |
| 单向延迟 10ms，随机丢包 1% | 中位 1.9 秒，20 次里有 1 次卡了 62 秒 | 未测 | 中位 1.2 秒，最慢 2.5 秒 |
| 单向延迟 10ms，随机丢包 3% | 中位 2.3 秒，最慢 4.6 秒 | 未测 | 中位 2.0 秒，最慢 3.2 秒 |
| 单向延迟 50ms，随机丢包 1% | 中位 4.9 秒，最慢 6.0 秒 | 未测 | 中位 4.1 秒，最慢 5.2 秒 |
| 单向延迟 50ms，随机丢包 3%（2 MiB） | 中位 3.7 秒，最慢 4.9 秒 | 未测 | 中位 3.6 秒，最慢 5.4 秒 |
| 单向延迟 10ms，不丢包 | 0.49 秒 | 未测 | 0.49 秒 |

## 改了什么

全部改动都在 `src/socket/tcp.rs`，每一处都带 `[cf-warp-rust]` 标记，
`grep -n 'cf-warp-rust' src/socket/tcp.rs` 可以列出来。

1. **丢包恢复按“回合”进行（RFC 6582 的 `recover`）。** 第三个重复 ACK 进入恢复时
   记下当时的 SND.NXT，直到这之前发出的数据全部被确认、或者重传定时器触发，才算
   结束。恢复期间新到的重复 ACK 不再触发快速重传。
2. **partial ACK 立即重传下一个洞。** 恢复期间收到的 ACK 如果确认了新数据、但还
   没到 `recover`，说明紧接着的那一段也丢了，立刻重传它，不等三个重复 ACK，也
   不等 RTO。
3. **“Impatient” 变体。** 恢复期间只有第一个 partial ACK 会重置重传定时器。一次丢
   很多包时，每个往返补一个洞太慢，定时器会在大约一个 RTO 后触发，把未确认的
   数据整体重发。
4. **有进展就撤销 RTO 的指数退避。** 超时翻倍之后，只要有新数据被确认，RTO 就回到
   按 SRTT / RTTVAR 算出的值（BSD 系协议栈的做法）。上游要等到下一个 RTT 样本，
   而样本在每次重传时都会被作废（Karn 算法），持续丢包时 RTO 只涨不降。
5. **可选：`Socket::set_fast_retransmit_flight(true)`。** 进入恢复时把未确认的数据
   整体重发一遍（0.13 及更早版本的行为），每个恢复回合只做一次。默认关闭，即
   上游 0.14.0 的行为（只重传第一段）。netstack 打开了它：不用 SACK 的发送端每个
   往返只能知道一个洞，随机丢包的链路上只重传第一段会比 0.13.1 慢（实测 1% 到
   3% 丢包时慢三成到一倍）。
6. **可选：`Socket::set_rto_floor(Some(..))`。** 默认行为不变（RFC 6298：
   `SRTT + max(5ms, 4·RTTVAR)`，不低于 1 秒）。设置后按 Linux 的算法计算：
   `SRTT + max(floor, 4·RTTVAR)`。首次测得 RTT 之前的初始 RTO（1 秒）和指数退避
   都不变。netstack 设的是 200 毫秒，与 Linux 相同。
7. `reset()` 现在会清掉重复 ACK 计数和待发的快速重传标记（上游漏了这两项）。

拥塞控制器（Reno / CUBIC）没有改动，本项目也没有启用它们。

已知的不足：整体重发会浪费带宽（重发的大部分数据对端其实已经收到）。更好的做法
是用对端的 SACK 信息只重传真正丢失的段，这需要在发送端维护 SACK 记分板，留待以后。

## 与上游目录的差别

只保留了 `src/`、`build.rs` 和许可证。examples、benches、fuzz、`tests/netsim.rs`
没有带进来，`Cargo.toml` 里对应的 target 声明和只有它们用到的 dev-dependencies
也去掉了。feature 表与上游一致。

## 测试

```bash
cargo test --manifest-path vendor/smoltcp/Cargo.toml --lib --locked
```

这会跑上游的全部单元测试（673 个）加补丁自己的 11 个（`tcp.rs` 测试模块里
“Loss recovery” 一节）。CI 的 verify 流程里有这一步。

这个目录不做 `cargo fmt --check` / `clippy -D warnings`：代码风格跟随上游。

## 以后怎么升级

Dependabot 不会更新这个目录。上游出新版本时：

1. 先看上游是否已经实现了 RFC 6582 的 partial ACK 重传（搜 `partial` /
   `recover`）以及可配置的最小 RTO。都有了就删掉这个目录，让
   `vendor/wireguard-netstack/Cargo.toml` 直接依赖 crates.io 上的版本。
2. 否则用新版本的 `src/`、`build.rs` 覆盖这里，把带 `[cf-warp-rust]` 标记的改动和
   测试重新加回去，更新本文件开头的版本号和 commit。
3. 升级后除了单元测试，还要拿真实的内核 TCP 对端在有丢包的链路上测一次上传
   （例如 wireguard-go 加一个回显服务），确认没有秒级的停顿。

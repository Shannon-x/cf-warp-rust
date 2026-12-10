#!/usr/bin/env bash
#
# tune-concurrency.sh — 把 warp-rust 的并发上限交还给自动值（v0.6.0 起）
#
# 为什么需要它：v0.6.0 之前每条连接启动时就预分配 320 KiB 缓冲，并发上限只能
# 按内存往小里写，本脚本的旧版本和部分部署脚本因此把 `max_concurrent_connections`
# **写死**在了配置里（常见的是 1024 的倍数，比如 2048）。v0.6.0 起缓冲按需分配、
# 空闲归还，自动值在 2 GiB 内存的机器上就是单实例上限 30000 —— 但配置里写死的
# 值优先，升级后仍然会卡在旧数字上，日志里是「连接被拒绝：达到
# max_concurrent_connections」。本脚本把这一行注释掉并重启服务。
#
# 它做的事：
#   · 注释掉 [limits] max_concurrent_connections（改用自动值：约
#     物理内存 × 35% ÷ 24 KiB，上限 30000）
#   · 旧版 `--profile max-conn` 写下的小缓冲（tcp_buffer_size = 65536、
#     relay_buffer_size = 16384）恢复为默认的 131072 / 32768。缓冲按需分配后
#     调小它们换不来更多连接，只会让单条连接变慢
#   · 其他配置一概不动；改动前备份，服务起不来自动回滚
#
# 仍然存在的限制：
#   · 单实例上限 30000 条（用户态 TCP 栈只有 32768 个本地端口）。需要更多请
#     运行多个实例，见 README「高并发部署」
#
# 用法：
#   sudo bash tune-concurrency.sh               # 交还给自动值
#   sudo bash tune-concurrency.sh --max 20000   # 手动钉死并发上限（1..=30000）
#   sudo bash tune-concurrency.sh --dry-run     # 只看会改什么，不落盘
#   sudo bash tune-concurrency.sh --revert      # 回滚到最近一次备份
#   sudo bash tune-concurrency.sh --conf PATH   # 配置文件不在默认位置时

set -euo pipefail

CONF_FILE="${WARP_RUST_CONF:-/etc/warp-rust/config.toml}"
BIN_FILE="${WARP_RUST_BIN:-/usr/local/bin/warp-rust}"
SERVICE_NAME="warp-rust"
DRY_RUN=0
REVERT=0
FORCE_MAX=""

# 与 src/config.rs 保持一致
MIN_VERSION="0.6.0"
CONFIG_CEILING=30000          # MAX_CONCURRENT_CONNECTIONS
CONNECTION_FIXED_BYTES=24576  # CONNECTION_FIXED_BYTES
ADAPTIVE_CONNECTIONS_PERCENT=35
DEFAULT_TCPBUF=131072
DEFAULT_RELAY=32768
# 旧版 --profile max-conn 写下的值
LEGACY_TCPBUF=65536
LEGACY_RELAY=16384

RED=$'\033[31m'; GREEN=$'\033[32m'; YELLOW=$'\033[33m'; CYAN=$'\033[36m'; BOLD=$'\033[1m'; RESET=$'\033[0m'
die()  { echo "${RED}✗ $*${RESET}" >&2; exit 1; }
info() { echo "${CYAN}▸${RESET} $*"; }
warn() { echo "${YELLOW}!${RESET} $*"; }
ok()   { echo "${GREEN}✓${RESET} $*"; }

while [ $# -gt 0 ]; do
  case "$1" in
    --max)     FORCE_MAX="${2:?--max 需要一个数值}"; shift ;;
    --profile)
      # v0.6.0 之前的参数。缓冲按需分配后不再有「用小缓冲换并发」的档位。
      : "${2:?--profile 需要一个值}"
      warn "--profile 自 v0.6.0 起不再需要，已忽略（缓冲按需分配，不用再拿单连接速度换并发）"
      shift ;;
    --dry-run) DRY_RUN=1 ;;
    --revert)  REVERT=1 ;;
    --conf)    CONF_FILE="${2:?--conf 需要路径}"; shift ;;
    -h|--help) sed -n '2,30p' "$0"; exit 0 ;;
    *) die "未知参数：$1（用 --help 看帮助）" ;;
  esac
  shift
done

[ "$(id -u)" -eq 0 ] || die "请用 root 运行（sudo bash $0）"
[ -f "$CONF_FILE" ] || die "找不到配置文件 $CONF_FILE（可用 --conf 指定）"

# ── 回滚 ────────────────────────────────────────────────────────────────────
if [ "$REVERT" -eq 1 ]; then
  latest="$(find "$(dirname "$CONF_FILE")" -maxdepth 1 -name "$(basename "$CONF_FILE").tune-bak.*" \
            -type f 2>/dev/null | sort | tail -1)"
  [ -n "$latest" ] || die "没有找到备份文件"
  cp -a "$latest" "$CONF_FILE"
  ok "已回滚到 $latest"
  systemctl restart "$SERVICE_NAME" && ok "服务已重启"
  exit 0
fi

# ── 版本检查 ────────────────────────────────────────────────────────────────
# 自动值到 30000、缓冲按需分配都是 v0.6.0 才有的。在更早的版本上去掉写死的
# 并发上限，得到的是旧的自动值（最高 16384，且每条连接预分配 320 KiB）。
version_ge() {
  [ "$(printf '%s\n%s\n' "$2" "$1" | sort -V | head -n 1)" = "$2" ]
}
if [ -x "$BIN_FILE" ]; then
  BIN_VERSION="$("$BIN_FILE" --version 2>/dev/null | awk '{print $NF; exit}' || true)"
  if [ -n "$BIN_VERSION" ] && ! version_ge "$BIN_VERSION" "$MIN_VERSION"; then
    die "已安装的 warp-rust 是 ${BIN_VERSION}，本脚本需要 v${MIN_VERSION} 及以上。请先升级：
    curl -fsSL https://raw.githubusercontent.com/Shannon-x/cf-warp-rust/main/install.sh | sudo bash -s -- --update"
  fi
else
  warn "没有找到 $BIN_FILE，无法确认版本（Docker 或自定义路径部署可以忽略；本脚本针对 v${MIN_VERSION} 及以上）"
fi

# ── 读取现有值 ──────────────────────────────────────────────────────────────
# 在指定 [section] 内读一个 key 的值（去注释、去空白）。找不到输出空串。
read_toml() {
  local file="$1" section="$2" key="$3"
  awk -v sect="$section" -v key="$key" '
    $0 ~ "^[[:space:]]*\\[" sect "\\][[:space:]]*(#.*)?$" { inside=1; next }
    inside && /^[[:space:]]*\[/ { exit }
    inside {
      line=$0; sub(/#.*/, "", line)
      if (line ~ "^[[:space:]]*" key "[[:space:]]*=") {
        sub(/^[^=]*=/, "", line)
        gsub(/^[[:space:]]+|[[:space:]]+$/, "", line)
        gsub(/"/, "", line)
        print line; exit
      }
    }
  ' "$file"
}

# 在指定 [section] 内设置 key=value；key 不存在则在段末插入，段不存在则追加。
set_toml() {
  local file="$1" section="$2" key="$3" value="$4" tmp
  tmp="$(mktemp)"
  awk -v sect="$section" -v key="$key" -v val="$value" '
    BEGIN { inside=0; done=0; seen_section=0 }
    {
      if ($0 ~ "^[[:space:]]*\\[" sect "\\][[:space:]]*(#.*)?$") {
        inside=1; seen_section=1; print; next
      }
      # 离开目标段：若还没写入，先补一行再输出当前行
      if (inside && $0 ~ /^[[:space:]]*\[/) {
        if (!done) { print key " = " val; done=1 }
        inside=0; print; next
      }
      if (inside && !done) {
        line=$0; sub(/#.*/, "", line)
        if (line ~ "^[[:space:]]*" key "[[:space:]]*=") {
          print key " = " val; done=1; next
        }
      }
      print
    }
    END {
      if (inside && !done) { print key " = " val; done=1 }
      if (!seen_section) { print ""; print "[" sect "]"; print key " = " val }
      else if (!done)    { print key " = " val }
    }
  ' "$file" > "$tmp"
  # 关键：用 cat 写回**原文件**，而不是 mv 覆盖。
  # mv 会把 mktemp 生成的 0600 root:root 权限与属主一并带到配置文件上，而
  # /etc/warp-rust/config.toml 是 0640 root:warp-rust —— 服务以非 root 的
  # warp-rust 用户运行，权限一变就再也读不了配置，启动直接
  # `fatal: figment: Permission denied (os error 13)`。
  # cat 重定向保留原 inode、权限、属主、ACL 与 SELinux 上下文。
  cat "$tmp" > "$file"
  rm -f "$tmp"
}

# 把 [section] 内的某个 key 整行注释掉，并在其上方留一行说明。
# 与 set_toml 一样用 awk + cat 写回原文件，保留权限、属主与 SELinux 上下文。
comment_out_toml() {
  local file="$1" section="$2" key="$3" note="$4" tmp
  tmp="$(mktemp)"
  awk -v sect="$section" -v key="$key" -v note="$note" '
    BEGIN { inside=0 }
    {
      if ($0 ~ "^[[:space:]]*\\[" sect "\\][[:space:]]*(#.*)?$") { inside=1; print; next }
      if (inside && $0 ~ /^[[:space:]]*\[/) { inside=0; print; next }
      if (inside) {
        line=$0; sub(/#.*/, "", line)
        if (line ~ "^[[:space:]]*" key "[[:space:]]*=") {
          print "# " note
          print "# " $0
          next
        }
      }
      print
    }
  ' "$file" > "$tmp"
  cat "$tmp" > "$file"
  rm -f "$tmp"
}

CUR_MAX="$(read_toml "$CONF_FILE" limits max_concurrent_connections)"
CUR_TCPBUF="$(read_toml "$CONF_FILE" warp tcp_buffer_size)"
CUR_RELAY="$(read_toml "$CONF_FILE" limits relay_buffer_size)"
CUR_DIALS="$(read_toml "$CONF_FILE" limits max_pending_dials)"
CUR_PARALLEL="$(read_toml "$CONF_FILE" limits max_parallel_dials)"

# ── 自动值：与程序里的算法一致，仅用于展示，实际以启动日志为准 ──────────────
MEM_KB="$(awk '/^MemTotal:/ {print $2; exit}' /proc/meminfo 2>/dev/null || echo 0)"
case "$MEM_KB" in ''|*[!0-9]*) MEM_KB=0 ;; esac
MEM_BYTES=$(( MEM_KB * 1024 ))
if [ "$MEM_BYTES" -gt 0 ]; then
  # 先除后乘是有意的：和程序里的整数运算顺序一致，算出来的数才一样。
  # shellcheck disable=SC2017
  AUTO_MAX=$(( MEM_BYTES / 100 * ADAPTIVE_CONNECTIONS_PERCENT / CONNECTION_FIXED_BYTES ))
  [ "$AUTO_MAX" -gt "$CONFIG_CEILING" ] && AUTO_MAX=$CONFIG_CEILING
  [ "$AUTO_MAX" -lt 1 ] && AUTO_MAX=1
else
  AUTO_MAX=2048   # 程序读不到物理内存时的保守值
fi

if [ -n "$FORCE_MAX" ]; then
  case "$FORCE_MAX" in
    ''|*[!0-9]*) die "--max 必须是正整数：$FORCE_MAX" ;;
  esac
  [ "$FORCE_MAX" -ge 1 ] && [ "$FORCE_MAX" -le "$CONFIG_CEILING" ] \
    || die "--max 必须在 1..=${CONFIG_CEILING} 之间（单实例上限；需要更多请运行多个实例）"
  NEW_MAX_LABEL="$FORCE_MAX"
  EFFECTIVE_MAX="$FORCE_MAX"
else
  NEW_MAX_LABEL="自动（本机约 ${AUTO_MAX}）"
  EFFECTIVE_MAX="$AUTO_MAX"
fi

# 只恢复「恰好等于旧 max-conn 档」的缓冲：别的值是用户自己定的，不动。
NEW_TCPBUF=""
NEW_RELAY=""
[ "$CUR_TCPBUF" = "$LEGACY_TCPBUF" ] && NEW_TCPBUF="$DEFAULT_TCPBUF"
[ "$CUR_RELAY" = "$LEGACY_RELAY" ] && NEW_RELAY="$DEFAULT_RELAY"

CHANGES=0
[ -n "$FORCE_MAX" ] && [ "$CUR_MAX" != "$FORCE_MAX" ] && CHANGES=1
[ -z "$FORCE_MAX" ] && [ -n "$CUR_MAX" ] && CHANGES=1
[ -n "$NEW_TCPBUF" ] && CHANGES=1
[ -n "$NEW_RELAY" ] && CHANGES=1

echo
echo "${BOLD}════════ warp-rust 并发上限 ════════${RESET}"
if [ "$MEM_BYTES" -gt 0 ]; then
  printf "  物理内存 : %.1f GiB\n" "$(awk -v b="$MEM_BYTES" 'BEGIN{print b/1073741824}')"
else
  echo "  物理内存 : 读不到 /proc/meminfo"
fi
echo
printf "  %-28s %-12s → %s\n" "max_concurrent_connections" "${CUR_MAX:-<自动>}" "$NEW_MAX_LABEL"
[ -n "$NEW_TCPBUF" ] && printf "  %-28s %-12s → %s\n" "[warp] tcp_buffer_size" "$CUR_TCPBUF" "$NEW_TCPBUF"
[ -n "$NEW_RELAY" ]  && printf "  %-28s %-12s → %s\n" "relay_buffer_size" "$CUR_RELAY" "$NEW_RELAY"
echo "${BOLD}════════════════════════════════════${RESET}"
echo

# 建连阶段的备选连接也占本地端口：并发上限 + max_pending_dials ×
# (max_parallel_dials − 1) 不能超过 32768。自动值会自己让出位置，手动值不会。
if [ -n "$FORCE_MAX" ]; then
  DIAL_PORTS=$(( ${CUR_DIALS:-512} * (${CUR_PARALLEL:-2} - 1) ))
  if [ $(( FORCE_MAX + DIAL_PORTS )) -gt 32768 ]; then
    die "--max ${FORCE_MAX} 加上建连阶段占用的 ${DIAL_PORTS} 个端口超过了 32768。请把 --max 调到 $(( 32768 - DIAL_PORTS )) 以内，或者不带 --max 使用自动值"
  fi
fi

if [ "$CHANGES" -eq 0 ]; then
  ok "配置已经是这样，不需要改动"
  exit 0
fi

if [ "$DRY_RUN" -eq 1 ]; then
  info "--dry-run：未改动任何文件"
  exit 0
fi

BACKUP="${CONF_FILE}.tune-bak.$(date +%Y%m%d-%H%M%S)"
cp -a "$CONF_FILE" "$BACKUP"
ok "配置已备份到 $BACKUP"

if [ -n "$FORCE_MAX" ]; then
  set_toml "$CONF_FILE" limits max_concurrent_connections "$FORCE_MAX"
elif [ -n "$CUR_MAX" ]; then
  # 注释掉而不是删除：保留痕迹，一眼能看出这里发生过什么。
  comment_out_toml "$CONF_FILE" limits max_concurrent_connections \
    "max_concurrent_connections 已交还给自动值（v0.6.0：按物理内存，上限 30000）；如需钉死请取消下一行注释"
fi
[ -n "$NEW_TCPBUF" ] && set_toml "$CONF_FILE" warp   tcp_buffer_size   "$NEW_TCPBUF"
[ -n "$NEW_RELAY" ]  && set_toml "$CONF_FILE" limits relay_buffer_size "$NEW_RELAY"
ok "配置已更新"

# 判断 systemd 服务是否存在。
#
# 不能只用 `list-unit-files | grep "^name.service"`：不同 systemd 版本的输出
# 格式与列宽并不一致，现场遇到过服务明明 `active running`、`list-units` 里
# 看得见，却匹配不上 `list-unit-files` 的情况，于是脚本误判成「没装服务」、
# 改完配置就退出，用户拿到一份改好却没生效的配置。
# `systemctl show -p LoadState` 是稳定的程序化接口，作为首选；仍保留旧判据
# 作为兜底，两者任一成立即认为服务存在。
service_unit_exists() {
  [ "$(systemctl show "$SERVICE_NAME" -p LoadState --value 2>/dev/null)" = "loaded" ] && return 0
  systemctl list-unit-files 2>/dev/null | grep -q "^${SERVICE_NAME}\.service" && return 0
  return 1
}

if ! service_unit_exists; then
  warn "未检测到 systemd 服务 ${SERVICE_NAME}；配置已改，请自行重启进程"
  exit 0
fi

# 重启前先自检：服务以非 root 用户运行，配置必须对它可读。
# v0.4.7 早期版本就是在这里栽过——改写落盘丢了属主/权限，systemd 起不来才发现。
SVC_USER="$(systemctl show "$SERVICE_NAME" -p User --value 2>/dev/null || true)"
if [ -n "$SVC_USER" ] && [ "$SVC_USER" != "root" ] && command -v runuser >/dev/null 2>&1; then
  if ! runuser -u "$SVC_USER" -- test -r "$CONF_FILE" 2>/dev/null; then
    warn "服务用户 $SVC_USER 读不了 $CONF_FILE，立即回滚"
    cp -a "$BACKUP" "$CONF_FILE"
    die "已回滚（配置权限异常）。请检查：ls -l $CONF_FILE"
  fi
  ok "服务用户 $SVC_USER 可读配置"
fi

# 每条连接占一个文件描述符。程序启动时会把软上限提到硬上限，这里只看
# systemd 给的硬上限够不够；不够的话程序会自己把并发上限收紧并在日志里说明。
NOFILE="$(systemctl show "$SERVICE_NAME" -p LimitNOFILE --value 2>/dev/null || true)"
case "$NOFILE" in
  ''|*[!0-9]*) ;;
  *)
    if [ "$NOFILE" -lt $(( EFFECTIVE_MAX + 512 )) ]; then
      warn "systemd 的 LimitNOFILE=${NOFILE} 小于并发上限 + 512；程序会把并发上限收紧到 $(( NOFILE - 512 ))。"
      warn "要用满请在 /etc/systemd/system/${SERVICE_NAME}.service 的 [Service] 里写 LimitNOFILE=65535，然后 systemctl daemon-reload"
    fi
    ;;
esac

info "重启服务..."
systemctl restart "$SERVICE_NAME"
sleep 2
if systemctl is-active --quiet "$SERVICE_NAME"; then
  ok "服务已重启并在运行"
  echo
  info "验证生效（启动日志里有一行「容量」，写着实际的并发上限和缓冲预算）："
  echo "    journalctl -u ${SERVICE_NAME} -n 40 --no-pager | grep -E '容量|SOCKS5 listening'"
  echo
  info "持续观察这几个指标："
  echo "    watch -n5 \"curl -s localhost:9090/metrics | grep -E 'conns_rejected|max_concurrent_connections|buffer_memory|ephemeral_port_exhausted'\""
  echo
  echo "  · conns_rejected_total 仍在涨          → 并发上限还是不够；已是 30000 就需要多实例"
  echo "  · buffer_memory_denied_total 持续在涨  → 缓冲预算偏小，大流量连接被限速；加内存或调大 buffer_memory_mb"
  echo "  · ephemeral_port_exhausted_total 非零  → 本地端口用完，需要多实例"
else
  warn "服务未能启动，正在回滚配置..."
  cp -a "$BACKUP" "$CONF_FILE"
  systemctl restart "$SERVICE_NAME" || true
  die "已回滚。请看 journalctl -u ${SERVICE_NAME} -n 50"
fi

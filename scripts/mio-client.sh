#!/usr/bin/env bash
# ============================================================
# MIO 客户端一键脚本 (orgmio/mio) — macOS (Apple Silicon) / Linux
# 把服务端脚本输出的分享链接粘进来即可, 不用手写 config.toml
#
# 用法:
#   bash mio-client.sh 'mio://IP:端口?dest=...&public_key=...#名字'
#       首次: 下载客户端 + 按链接写配置 + 后台启动 + 自动验出口 IP
#       之后再跑同一条 = 换节点/重启; 不带链接直接跑 = 用已有配置启动
#   bash mio-client.sh test        只验出口 IP (经 socks5)
#   bash mio-client.sh stop        停掉后台客户端
#   bash mio-client.sh uninstall   停掉并删除 ~/.mio 全部文件
#
# 可选环境变量:
#   MIO_SOCKS_PORT=10808   本地 socks5 端口 (默认 10808)
#   MIO_UPDATE=1           强制重新下载最新版客户端二进制
#
# 启动后让终端工具走代理 (当前终端):
#   export ALL_PROXY=socks5h://127.0.0.1:10808
# ============================================================
set -eu

DIR="$HOME/.mio"
BIN="$DIR/mio"
CONF="$DIR/config.toml"
PIDFILE="$DIR/mio.pid"
LOG="$DIR/mio.log"
SOCKS_PORT="${MIO_SOCKS_PORT:-10808}"
REPO=orgmio/mio

log() { echo "[mio-client] $*"; }
die() { echo "[mio-client] 错误: $*" >&2; exit 1; }

stop_client() {
  if [ -f "$PIDFILE" ]; then
    pid=$(cat "$PIDFILE" 2>/dev/null || true)
    if [ -n "${pid:-}" ] && kill -0 "$pid" 2>/dev/null; then
      kill "$pid" 2>/dev/null || true
      log "已停止后台客户端 (pid $pid)"
    fi
    rm -f "$PIDFILE"
  fi
}

test_exit() {
  log "经 socks5://127.0.0.1:$SOCKS_PORT 验证出口 IP ..."
  ip=$(curl -s -m 15 --socks5-hostname "127.0.0.1:$SOCKS_PORT" https://api.ipify.org || true)
  if [ -n "$ip" ]; then
    log "出口 IP: $ip  (应等于你的 VPS IP, 一致即节点通了)"
  else
    log "没拿到出口 IP。排查顺序: 1) 云控制台是否放行了服务端随机端口的 TCP+UDP"
    log "  2) VPS 上 systemctl status mio 是否 running  3) 本机日志: tail -20 $LOG"
    return 1
  fi
}

case "${1:-}" in
  stop) stop_client; exit 0 ;;
  test) test_exit; exit $? ;;
  uninstall)
    stop_client
    rm -rf "$DIR"
    log "已删除 $DIR (二进制/配置/日志全清)"
    exit 0 ;;
esac

# ---------- 解析分享链接 (给了才解析; 没给就用已有配置) ----------
LINK="${1:-}"
if [ -n "$LINK" ]; then
  case "$LINK" in
    mio://*) ;;
    *) die "链接应以 mio:// 开头, 请粘贴服务端脚本输出的完整分享链接 (记得加引号)" ;;
  esac
  rest=${LINK#mio://}
  rest=${rest%%#*}                 # 去掉 #名字
  hostport=${rest%%\?*}            # IP:端口
  query=""
  case "$rest" in *\?*) query=${rest#*\?} ;; esac
  SERVER=${hostport%:*}
  SERVER_PORT=${hostport##*:}
  DEST=""; PUBKEY=""
  oldIFS=$IFS; IFS='&'
  # shellcheck disable=SC2086
  set -- $query
  IFS=$oldIFS
  for kv in "$@"; do
    case "$kv" in
      dest=*)       DEST=${kv#dest=} ;;
      public_key=*) PUBKEY=${kv#public_key=} ;;
    esac
  done
  # URL 解码 (%XX); 字面 + 保留 (服务端脚本生成的链接不编码, 公钥里的 + 是真字符)
  urldecode() { printf '%b' "$(printf '%s' "$1" | sed 's/%/\\x/g')"; }
  DEST=$(urldecode "$DEST")
  PUBKEY=$(urldecode "$PUBKEY")
  [ -n "$SERVER" ] && [ -n "$SERVER_PORT" ] || die "链接里解析不到服务器 IP/端口"
  case "$SERVER_PORT" in *[!0-9]*) die "端口不是数字: $SERVER_PORT" ;; esac
  [ -n "$DEST" ]   || die "链接里缺 dest 参数"
  [ -n "$PUBKEY" ] || die "链接里缺 public_key 参数"

  mkdir -p "$DIR"; chmod 700 "$DIR"
  cat > "$CONF" <<EOF
[outbounds]
socks_listen = "127.0.0.1"
socks_listen_port = $SOCKS_PORT
server = "$SERVER"
server_port = $SERVER_PORT
transport = "auto"
dest = "$DEST"
public_key = "$PUBKEY"
EOF
  chmod 600 "$CONF"
  log "配置已写入 $CONF (服务器 $SERVER:$SERVER_PORT, dest $DEST)"
elif [ ! -f "$CONF" ]; then
  die "还没有配置。请带分享链接运行: bash mio-client.sh 'mio://...'"
else
  log "使用已有配置 $CONF"
fi

# ---------- 下载客户端二进制 (缺失或 MIO_UPDATE=1 时) ----------
if [ ! -x "$BIN" ] || [ "${MIO_UPDATE:-}" = "1" ]; then
  os=$(uname -s); arch=$(uname -m)
  case "$os/$arch" in
    Darwin/arm64)        ASSET=mio-darwin-arm64v8.5 ;;
    Linux/x86_64|Linux/amd64)  ASSET=mio-linux-amd64 ;;
    Linux/aarch64|Linux/arm64) ASSET=mio-linux-arm64 ;;
    *) die "暂不支持 $os/$arch (Windows 请用 sing-box 客户端, 或在 WSL 里跑本脚本)" ;;
  esac
  mkdir -p "$DIR"
  log "下载客户端 $ASSET ..."
  curl -fL --retry 3 -o "$BIN.new" "https://github.com/$REPO/releases/latest/download/$ASSET" \
    || die "下载失败, 检查网络后重试"
  chmod 755 "$BIN.new"
  "$BIN.new" version >/dev/null 2>&1 || { rm -f "$BIN.new"; die "二进制无法运行, 架构可能不匹配"; }
  mv -f "$BIN.new" "$BIN"
  log "客户端就绪: $("$BIN" version 2>/dev/null | awk '/Binary version/{print $3}')"
fi

# ---------- 后台启动 + 验证 ----------
stop_client >/dev/null 2>&1 || true
nohup "$BIN" run -c "$CONF" > "$LOG" 2>&1 &
echo $! > "$PIDFILE"
sleep 2
if ! kill -0 "$(cat "$PIDFILE")" 2>/dev/null; then
  tail -20 "$LOG" >&2 || true
  die "客户端启动后立即退出, 上面是日志末尾"
fi
log "客户端已后台启动 (pid $(cat "$PIDFILE")), 本地 socks5: 127.0.0.1:$SOCKS_PORT"
test_exit || true
cat <<EOF

让当前终端的工具走这个节点:
  export ALL_PROXY=socks5h://127.0.0.1:$SOCKS_PORT
取消: unset ALL_PROXY
停止客户端: bash mio-client.sh stop
EOF

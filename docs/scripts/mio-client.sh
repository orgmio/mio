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
#   bash mio-client.sh uninstall   停掉并删除受管客户端文件
#
# 可选环境变量:
#   MIO_SOCKS_PORT=10808   本地 socks5 端口 (默认 10808)
#   MIO_UPDATE=1           强制重新下载最新版客户端二进制
#
# 启动后让终端工具走代理 (当前终端):
#   export ALL_PROXY=socks5h://127.0.0.1:10808
# ============================================================
set -euo pipefail
umask 077

DIR="$HOME/.mio"
BIN="$DIR/mio"
CONF="$DIR/config.toml"
PIDFILE="$DIR/mio.pid"
LOG="$DIR/mio.log"
log() { echo "[mio-client] $*"; }
# 逐字节解码一次，禁止控制字符进入命令替换。
decode_param() {
  local LC_ALL=C rest=$1 prefix hex byte
  [[ "$rest" != *[[:cntrl:]]* && "$rest" != *\\* ]] || return 1
  while [[ "$rest" == *%* ]]; do
    prefix=${rest%%\%*}
    rest=${rest#*%}
    hex=${rest:0:2}
    [[ "$hex" =~ ^[0-9A-Fa-f]{2}$ ]] || return 1
    (( 16#$hex >= 32 && 16#$hex <= 126 && 16#$hex != 92 )) || return 1
    printf -v byte "\\x$hex"
    printf '%s%s' "$prefix" "$byte"
    rest=${rest:2}
  done
  printf '%s' "$rest"
}

die() { echo "[mio-client] 错误: $*" >&2; exit 1; }

stop_client() {
  [ -f "$PIDFILE" ] || return 0
  local pid cmd
  pid=$(cat "$PIDFILE")
  [[ "$pid" =~ ^[1-9][0-9]*$ ]] || die "PID 文件无效"
  if kill -0 "$pid" 2>/dev/null; then
    cmd=$(ps -ww -p "$pid" -o command=) || die "无法确认客户端进程"
    [ "$cmd" = "$BIN run -c $CONF" ] || die "PID 已被其他进程使用，拒绝停止"
    kill "$pid"
    for _ in {1..50}; do
      kill -0 "$pid" 2>/dev/null || break
      sleep 0.1
    done
    if kill -0 "$pid" 2>/dev/null; then die "等待客户端退出超时"; fi
  fi
  rm -f "$PIDFILE"
}

test_exit() {
  log "通过 127.0.0.1:$SOCKS_PORT 验证出口 IP"
  local ip
  ip=$(curl -fsS --noproxy "" -m 15 --socks5-hostname "127.0.0.1:$SOCKS_PORT" https://api.ipify.org) ||
    die "出口验证失败，请检查节点或 $LOG"
  [[ "$ip" =~ ^[0-9a-fA-F:.]+$ ]] || die "出口 IP 响应无效"
  log "出口 IP: $ip，请核对是否与服务器一致"
}

case "${1:-}" in
  stop) stop_client; exit 0 ;;
  uninstall)
    [ -f "$DIR/.managed" ] || die "未检测到安装标记，请手动检查 $DIR"
    stop_client
    rm -f "$BIN" "$CONF" "$LOG" "$DIR/.managed"
    rmdir "$DIR" 2>/dev/null || true
    exit 0 ;;
  ""|test|mio://*) ;;
  *) die "请输入完整的 mio:// 链接或 test、stop、uninstall" ;;
esac

download() {
  local release=latest digest url
  if [ -n "${MIO_VERSION:-}" ]; then
    [[ "$MIO_VERSION" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] || die "版本格式应为 v1.0.9"
    release="tags/$MIO_VERSION"
  fi
  log "下载并校验 $ASSET"
  curl -fsSL --retry 3 --max-time 45 "https://api.github.com/repos/orgmio/mio/releases/$release" -o "$tmp/release.json"
  # 同一资产的摘要和下载地址必须成对出现。
  awk -v asset="$ASSET" -F'"' '
    BEGIN { RS = "}" }
    {
      hash = url = ""
      for (i = 2; i + 2 <= NF; i += 2) {
        if ($i == "digest") hash = $(i+2)
        if ($i == "browser_download_url") url = $(i+2)
      }
      n = split(url, path, "/")
      if (path[n] == asset && hash ~ /^sha256:[0-9a-f]+$/) print substr(hash, 8), url
    }
  ' "$tmp/release.json" > "$tmp/asset"
  read -r digest url < "$tmp/asset" || die "发布文件缺失或没有 SHA-256 校验值"
  [[ "$digest" =~ ^[0-9a-f]{64}$ ]] || die "SHA-256 格式错误"
  [[ "$url" == https://github.com/orgmio/mio/releases/download/* ]] || die "下载地址异常"
  curl -fSL --connect-timeout 15 --retry 3 --proto '=https' -o "$tmp/mio" "$url"
  local actual
  if command -v sha256sum >/dev/null; then
    actual=$(sha256sum < "$tmp/mio")
  else
    actual=$(shasum -a 256 < "$tmp/mio")
  fi
  [ "${actual%% *}" = "$digest" ] || die "SHA-256 校验失败"
  chmod 755 "$tmp/mio"
  "$tmp/mio" version
}

mkdir -p "$DIR"
chmod 700 "$DIR"
tmp=$(mktemp -d "$DIR/.install.XXXXXXXX")
trap 'rm -rf "$tmp"' EXIT
if [[ "${1:-}" == mio://* ]]; then
  SOCKS_PORT=${MIO_SOCKS_PORT:-10808}
  link=${1#mio://}
  link=${link%%#*}
  pattern='^(\[[0-9a-fA-F:]+\]|[a-zA-Z0-9.-]+):([1-9][0-9]{0,4})\?(.+)$'
  [[ "$link" =~ $pattern ]] || die "服务器地址或端口无效"
  server=${BASH_REMATCH[1]}
  port=${BASH_REMATCH[2]}
  query=${BASH_REMATCH[3]}
  server=${server#\[}
  server=${server%\]}
  (( port <= 65535 )) || die "服务器端口无效"
  dest="" key=""
  [[ "$query" != *$'\n'* && "$query" != *$'\r'* && "$query" != *\\* ]] || die "分享链接格式错误"
  IFS='&' read -r -a params <<< "$query"
  for param in "${params[@]}"; do
    case "$param" in
      dest=*) [ -z "$dest" ] || die "重复的 dest"; dest=${param#dest=} ;;
      public_key=*) [ -z "$key" ] || die "重复的 public_key"; key=${param#public_key=} ;;
    esac
  done
  dest=$(decode_param "$dest") || die "dest 编码无效"
  key=$(decode_param "$key") || die "公钥编码无效"
  # 兼容标准 Base64 的 32 字节公钥，写入配置前转成无填充 Base64URL。
  if [[ "$key" =~ ^[a-zA-Z0-9+/]{43}=?$ ]]; then
    key=${key%=}
    key=${key//+/-}
    key=${key//\//_}
  fi
  [[ "$dest" =~ ^[a-zA-Z0-9.-]+$ && "$key" =~ ^[a-zA-Z0-9_-]{43}$ ]] || die "dest 或公钥无效"
  cat > "$tmp/config" <<TOML
[outbounds]
socks_listen = "127.0.0.1"
socks_listen_port = $SOCKS_PORT
server = "$server"
server_port = $port
transport = "auto"
dest = "$dest"
public_key = "$key"
TOML
else
  [ -f "$CONF" ] || die "请先传入 mio:// 分享链接"
  SOCKS_PORT=$(sed -nE 's/^[[:space:]]*socks_listen_port[[:space:]]*=[[:space:]]*([0-9]+)[[:space:]]*(#.*)?$/\1/p' "$CONF")
fi
[[ "$SOCKS_PORT" =~ ^[1-9][0-9]{0,4}$ ]] && (( SOCKS_PORT <= 65535 )) || die "本地端口必须为 1-65535"
if [ "${1:-}" = test ]; then test_exit; exit 0; fi

if [ ! -x "$BIN" ] || [ "${MIO_UPDATE:-}" = 1 ]; then
  case "$(uname -s)/$(uname -m)" in
    Darwin/arm64) ASSET=mio-darwin-arm64v8.5 ;;
    Linux/x86_64|Linux/amd64) ASSET=mio-linux-amd64 ;;
    Linux/aarch64|Linux/arm64) ASSET=mio-linux-arm64 ;;
    *) die "不支持当前平台" ;;
  esac
  download
fi

start_client() {
  nohup "$BIN" run -c "$CONF" > "$LOG" 2>&1 &
  echo $! > "$PIDFILE"
  sleep 2
  kill -0 "$(cat "$PIDFILE")" 2>/dev/null
}
running=0
if [ -f "$PIDFILE" ] && kill -0 "$(cat "$PIDFILE")" 2>/dev/null; then running=1; fi
for file in mio config.toml; do
  if [ -f "$DIR/$file" ]; then cp -p "$DIR/$file" "$tmp/$file.old"; fi
done
stop_client
if [ -f "$tmp/mio" ]; then mv -f "$tmp/mio" "$BIN"; fi
if [ -f "$tmp/config" ]; then mv -f "$tmp/config" "$CONF"; fi
if ! start_client; then
  tail -20 "$LOG" >&2 || true
  rm -f "$PIDFILE"
  for file in mio config.toml; do
    if [ -f "$tmp/$file.old" ]; then mv -f "$tmp/$file.old" "$DIR/$file"; else rm -f "$DIR/$file"; fi
  done
  if [ "$running" = 1 ]; then start_client || die "旧客户端恢复失败"; fi
  die "客户端启动失败，已撤销更新"
fi
touch "$DIR/.managed"
log "客户端已后台启动，停止命令: bash mio-client.sh stop"
echo "export ALL_PROXY=socks5h://127.0.0.1:$SOCKS_PORT"
test_exit

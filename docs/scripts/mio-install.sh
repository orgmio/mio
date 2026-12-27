#!/usr/bin/env bash
# ============================================================
# MIO 服务端一键部署脚本 (orgmio/mio)
# 适用: Ubuntu/Debian + systemd 的 VPS (x86_64 / arm64), root 运行
#
# 用法:
#   bash mio-install.sh              # 安装 / 升级 (已有配置则保留密钥)
#   bash mio-install.sh uninstall    # 卸载 (含配置与密钥, 不可恢复)
#
# 可选环境变量:
#   MIO_PORT=23456      监听端口 (TCP+UDP 同端口; 默认随机高位端口 20000-60000)
#   MIO_DEST=one.one.one.one   伪装目标 dest (须为支持 TLS 1.3 的真实站点)
#   MIO_VERSION=v1.0.5  指定版本 (默认装最新版)
#   MIO_ADOPT=1         明确接管旧安装，包括卸载时删除配置
#   MIO_REGEN=1         强制重新生成密钥与配置 (旧配置自动备份)
#
# 例: MIO_DEST=www.microsoft.com bash mio-install.sh
# ============================================================
set -euo pipefail
umask 077
log() { echo "[mio] $*"; }
die() { echo "[mio] 错误: $*" >&2; exit 1; }

[ "$(id -u)" = 0 ] || die "请用 root 运行"
case "${1:-}" in ""|uninstall) ;; *) die "仅支持安装或 uninstall" ;; esac
DIR=/etc/mio
BIN=/usr/bin/mio
UNIT=/etc/systemd/system/mio.service
command -v systemctl >/dev/null || die "请在 systemd 系统运行"
CONF=$DIR/config.toml
MARK=$DIR/.managed-install
[ ! -L "$DIR" ] || die "$DIR 不能是符号链接"
exec 9>/run/mio-install.lock
flock -n 9 || die "另一个安装程序正在运行"
existing=0
[ ! -L "$UNIT" ] || die "拒绝覆盖服务符号链接"
if [ -f "$UNIT" ] || systemctl cat mio >/dev/null 2>&1; then existing=1; fi
if [ "${1:-}" = uninstall ]; then
  [ -f "$MARK" ] || die "未找到安装标记，拒绝删除已有部署"
  systemctl disable --now mio
  rm -f "$UNIT"
  systemctl daemon-reload
  rm -f "$BIN" "$CONF" "$MARK"
  rmdir "$DIR" 2>/dev/null || true
  log "已卸载。备份及已有防火墙规则请按需手动清理。"
  exit 0
fi

if [ ! -f "$MARK" ] && [ "${MIO_ADOPT:-}" != 1 ]; then
  if [ -e "$BIN" ] || [ -e "$CONF" ] || [ "$existing" = 1 ]; then
    die "已有部署，请备份并确认路径，设置 MIO_ADOPT=1 可接管"
  fi
fi
for file in "$CONF" "$BIN" "$MARK"; do
  [ ! -L "$file" ] || die "不支持符号链接: $file"
done
case "$(uname -m)" in
  x86_64|amd64) ASSET=mio-linux-amd64 ;;
  aarch64|arm64) ASSET=mio-linux-arm64 ;;
  *) die "不支持的架构" ;;
esac
for tool in curl awk ss; do
  command -v "$tool" >/dev/null || die "请先安装 $tool"
done
valid_port() { [[ "$1" =~ ^[1-9][0-9]{0,4}$ ]] && (( $1 <= 65535 )); }
if [ -n "${MIO_PORT:-}" ]; then valid_port "$MIO_PORT" || die "端口必须为 1-65535"; fi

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
tmp=$(mktemp -d)
rollback=0
cleanup() {
  local rc=$?
  trap - EXIT
  if [ "$rollback" = 1 ]; then
    set +e
    log "启动失败，恢复原部署，备份位于 $tmp"
    systemctl stop mio
    restore "$BIN" bin
    restore "$CONF" config
    restore "$UNIT" unit
    systemctl daemon-reload
    if [ "$active" = 1 ]; then systemctl start mio; fi
  else
    rm -rf "$tmp"
  fi
  exit "$rc"
}
trap cleanup EXIT
trap 'exit 1' INT TERM HUP

read_config() {
  "$tmp/mio" check -c "$1" >/dev/null || die "配置校验失败，请检查 $1"
  local line
  line=$(awk '
    /^[[:space:]]*\[/ {
      sec = $0
      sub(/^[[:space:]]*\[[[:space:]]*/, "", sec)
      sub(/[[:space:]]*\]([[:space:]]*(#.*)?)?$/, "", sec)
      in_in = (sec == "inbounds")
      next
    }
    !in_in || /^[[:space:]]*(#|$)/ { next }
    {
      idx = index($0, "=")
      if (idx == 0) next
      k = substr($0, 1, idx - 1)
      v = substr($0, idx + 1)
      gsub(/^[[:space:]]+|[[:space:]]+$/, "", k)
      sub(/^[[:space:]]+/, "", v)
      if (substr(v, 1, 1) == "\"" || substr(v, 1, 1) == "\047") {
        q = substr(v, 1, 1)
        v = substr(v, 2)
        end = index(v, q)
        if (end > 0) v = substr(v, 1, end - 1)
      } else {
        sub(/[[:space:]]*(#.*)?$/, "", v)
      }
      if (k == "listen_port") port = v
      else if (k == "dest") dest = v
      else if (k == "transport") transport = v
      else if (k == "dest_port") dest_port = v
    }
    END {
      if (transport == "") transport = "auto"
      if (dest_port == "") dest_port = port
      printf "%s\t%s\t%s\t%s\n", port, dest, transport, dest_port
    }
  ' "$1")
  IFS=$'\t' read -r PORT DEST TRANSPORT DEST_PORT <<< "$line"
  valid_port "$PORT" || die "配置中的端口无效"
  valid_port "$DEST_PORT" || die "配置中的目标端口无效"
  case "$TRANSPORT" in
    auto|tcp|udp) ;;
    *) die "配置中的传输模式无效" ;;
  esac
  [[ "$DEST" =~ ^[a-zA-Z0-9.:-]+$ ]] || die "配置中的 dest 无效"
}

download
PUBKEY=""
if [ -f "$CONF" ] && [ "${MIO_REGEN:-}" != 1 ]; then
  cp "$CONF" "$tmp/config"
  read_config "$tmp/config"
else
  PORT=${MIO_PORT:-}
  if [ -z "$PORT" ] && [ -f "$CONF" ]; then read_config "$CONF"; fi
  if [ -z "$PORT" ]; then
    sockets=$(ss -H -tuln)
    for _ in {1..20}; do
      candidate=$(shuf -i 20000-60000 -n 1)
      if ! grep -Eq "[:.]${candidate}[[:space:]]" <<< "$sockets"; then PORT=$candidate; break; fi
    done
    [ -n "$PORT" ] || die "找不到空闲端口"
  fi
  DEST=${MIO_DEST:-one.one.one.one}
  TRANSPORT=auto
  DEST_PORT=443
  [[ "$DEST" =~ ^[a-zA-Z0-9.:-]+$ ]] || die "dest 应为主机名或 IP 地址"
  keys=$("$tmp/mio" keygen)
  key=$(awk '/^PrivateKey:/{print $2}' <<< "$keys")
  PUBKEY=$(awk '/^PublicKey:/{print $2}' <<< "$keys")
  [[ "$key" =~ ^[A-Za-z0-9_-]{43}$ ]] || die "私钥生成失败"
  [[ "$PUBKEY" =~ ^[A-Za-z0-9_-]{43}$ ]] || die "公钥生成失败"
  cat > "$tmp/config" <<TOML
[log]
level = "info"

[inbounds]
listen = "0.0.0.0"
listen_port = $PORT
transport = "auto"
dest = "$DEST"
dest_port = 443
private_key = "$key"
TOML
fi
case "$TRANSPORT" in
  tcp) PROTOCOLS=TCP ;;
  udp) PROTOCOLS=UDP ;;
  auto) PROTOCOLS="TCP + UDP" ;;
  *) die "未知传输模式" ;;
esac
id mio >/dev/null 2>&1 || useradd --system --user-group --shell /usr/sbin/nologin mio
install -d -o root -g mio -m 0750 "$DIR"
if [ -f "$CONF" ] && [ "${MIO_REGEN:-}" = 1 ]; then
  backup=$(mktemp "$DIR/config.toml.bak.XXXXXXXX")
  cp "$CONF" "$backup"
  log "旧配置已备份至 $backup"
fi
save() { if [ -f "$1" ]; then cp -p "$1" "$tmp/$2.old"; fi; }
restore() {
  if [ -f "$tmp/$2.old" ]; then
    cp -p "$tmp/$2.old" "$1.restore" && mv -f "$1.restore" "$1"
  else
    rm -f "$1"
  fi
}
save "$BIN" bin
save "$CONF" config
save "$UNIT" unit
active=0
if systemctl is-active --quiet mio; then active=1; fi
rollback=1
install -m 755 "$tmp/mio" "$BIN.new"
mv -f "$BIN.new" "$BIN"
install -o root -g mio -m 0640 "$tmp/config" "$CONF.new"
mv -f "$CONF.new" "$CONF"
cat > "$tmp/unit" <<'UNIT'
[Unit]
Description=MIO proxy
After=network-online.target

[Service]
User=mio
Group=mio
StateDirectory=mio
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
AmbientCapabilities=CAP_NET_BIND_SERVICE
NoNewPrivileges=yes
ExecStart=/usr/bin/mio run -c /etc/mio/config.toml
Restart=on-failure
RestartSec=10s
LimitNOFILE=infinity

[Install]
WantedBy=multi-user.target
UNIT
install -m 644 "$tmp/unit" "$UNIT"
systemctl daemon-reload
systemctl restart mio
sleep 2
systemctl is-active --quiet mio || die "启动失败，请查看 journalctl -u mio"
systemctl enable mio
touch "$MARK"
rollback=0


if command -v ufw >/dev/null && ufw status | grep -q "Status: active"; then
  for proto in tcp udp; do
    if [[ "$TRANSPORT" == auto || "$TRANSPORT" == "$proto" ]]; then
      ufw allow "$PORT/$proto" || log "请检查 ufw 规则"
    fi
  done
fi
if [ -n "$PUBKEY" ]; then
  PUBIP=""
  for u in https://api.ipify.org https://ifconfig.me/ip https://ipinfo.io/ip; do
    PUBIP=$(curl -4 -fsS -m 4 "$u" || true)
    [[ "$PUBIP" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]] && break
    PUBIP=""
  done
  PUBIP=${PUBIP:-<服务器IP>}
  NAME="MIO-$(hostname -s)"
  # DEST（可能含 IPv6 冒号）与节点名按字节做 URI 百分号编码。
  encode_uri() {
    local LC_ALL=C value=$1 i ch n
    for ((i=0; i<${#value}; i++)); do
      ch=${value:i:1}
      case "$ch" in
        [a-zA-Z0-9._~-]) printf '%s' "$ch" ;;
        *) printf -v n "%d" "'$ch"; printf '%%%02X' "$((n & 255))" ;;
      esac
    done
  }
  LINK="mio://$PUBIP:$PORT?dest=$(encode_uri "$DEST")&public_key=$PUBKEY#$(encode_uri "$NAME")"

  cat <<EOF
================ MIO 部署完成 ================
版本      : mio $("$BIN" version -n)
监听端口  : $PORT ($PROTOCOLS, transport=$TRANSPORT)
伪装 dest : $DEST:$DEST_PORT
公钥      : $PUBKEY
分享链接  : $LINK

客户端配置 (mio 客户端 config.toml):
  [outbounds]
  socks_listen = "127.0.0.1"
  socks_listen_port = 10808
  server = "$PUBIP"
  server_port = $PORT
  transport = "$TRANSPORT"
  dest = "$DEST"
  public_key = "$PUBKEY"

sing-box 出站 (JSON):
  {"type":"mio","tag":"$NAME","server":"$PUBIP","server_port":$PORT,"dest":"$DEST","public_key":"$PUBKEY"}

提醒:
  1. 请按服务端传输模式检查云防火墙和本机端口 $PORT 的放行规则 ($PROTOCOLS)
  2. 公钥和分享链接仅在生成密钥时显示，不会另存，请妥善保存; 泄漏或遗忘时用 MIO_REGEN=1 换密钥
  3. 常用命令: systemctl status mio | systemctl restart mio | journalctl -u mio -f
  4. 卸载: bash mio-install.sh uninstall
==============================================
EOF
else
  cat <<EOF
================ MIO 升级完成 ================
版本      : mio $("$BIN" version -n)
监听端口  : $PORT ($PROTOCOLS, transport=$TRANSPORT)
伪装 dest : $DEST:$DEST_PORT
配置路径  : $CONF (已保留现有配置与密钥)

提醒:
  1. 请按服务端传输模式检查云防火墙和本机端口 $PORT 的放行规则 ($PROTOCOLS)
  2. 如需重新生成密钥并输出新的分享链接，请运行: MIO_REGEN=1 bash mio-install.sh
  3. 常用命令: systemctl status mio | systemctl restart mio | journalctl -u mio -f
  4. 卸载: bash mio-install.sh uninstall
==============================================
EOF
fi

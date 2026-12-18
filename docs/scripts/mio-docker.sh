#!/usr/bin/env bash
# ============================================================
# MIO 服务端 Docker 一键部署脚本 (orgmio/mio)
# 官方无镜像: 本脚本下载静态二进制, 用 alpine 容器挂载运行
# 适用: 已装 Docker 的 Linux VPS (x86_64 / arm64), root 运行
#
# 用法:
#   bash mio-docker.sh              # 安装 / 升级 (已有配置则保留密钥)
#   bash mio-docker.sh uninstall    # 删除受管容器与配置 (不可恢复)
#
# 可选环境变量:
#   MIO_PORT=23456      监听端口 (TCP+UDP 同端口; 默认随机高位端口 20000-60000)
#   MIO_DEST=one.one.one.one   伪装目标 dest (须为支持 TLS 1.3 的真实站点)
#   MIO_VERSION=v1.0.5  指定版本 (默认装最新版)
#   MIO_ADOPT=1         明确接管旧安装，包括卸载时删除配置
#   MIO_REGEN=1         强制重新生成密钥与配置 (旧配置自动备份)
#
# 例: MIO_DEST=www.microsoft.com bash mio-docker.sh
# ============================================================
set -euo pipefail
umask 077
log() { echo "[mio] $*"; }
die() { echo "[mio] 错误: $*" >&2; exit 1; }

[ "$(id -u)" = 0 ] || die "请用 root 运行"
case "${1:-}" in ""|uninstall) ;; *) die "仅支持安装或 uninstall" ;; esac
DIR=/opt/mio
BIN=$DIR/mio
NAME=mio
IMAGE=${MIO_IMAGE:-alpine:latest}
command -v docker >/dev/null || die "请先安装 Docker"
CONF=$DIR/config.toml
INFO=$DIR/node-info.txt
MARK=$DIR/.managed-docker
[ ! -L "$DIR" ] || die "$DIR 不能是符号链接"
exec 9>/run/mio-docker.lock
flock -n 9 || die "另一个安装程序正在运行"
existing=0
running=false
old=mio-backup-$$
containers=$(docker ps -a --format '{{.Names}}')
if grep -Fxq "$NAME" <<< "$containers"; then
  existing=1
  running=$(docker inspect -f '{{.State.Running}}' "$NAME")
  if [ -f "$MARK" ]; then
    [ "$(docker inspect -f '{{.Id}}' "$NAME")" = "$(cat "$MARK")" ] || die "同名容器已改变，拒绝覆盖"
  fi
fi
if [ "${1:-}" = uninstall ]; then
  [ -f "$MARK" ] || die "未找到安装标记，拒绝删除已有部署"
  if [ "$existing" = 1 ]; then docker rm -f "$NAME"; fi
  rm -f "$BIN" "$CONF" "$INFO" "$MARK"
  rmdir "$DIR" 2>/dev/null || true
  log "已卸载。备份及已有防火墙规则请按需手动清理。"
  exit 0
fi

if [ ! -f "$MARK" ] && [ "${MIO_ADOPT:-}" != 1 ]; then
  if [ -e "$BIN" ] || [ -e "$CONF" ] || [ -e "$INFO" ] || [ "$existing" = 1 ]; then
    die "已有部署，请备份并确认路径，设置 MIO_ADOPT=1 可接管"
  fi
fi
for file in "$CONF" "$INFO" "$BIN" "$MARK"; do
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
    if [ "$created" = 1 ]; then docker rm -f "$id"; fi
    restore "$BIN" bin
    restore "$CONF" config
    if [ "$renamed" = 1 ]; then
      docker rename "$old" "$NAME"
      if [ "$running" = true ]; then docker start "$NAME"; fi
    fi
  else
    rm -rf "$tmp"
  fi
  exit "$rc"
}
trap cleanup EXIT
trap 'exit 1' INT TERM HUP

read_config() {
  "$tmp/mio" node-info -c "$1" > "$tmp/fields" ||
    die "读取配置失败，请检查配置并使用支持 node-info 的 Mio 版本"
  read -r PORT DEST PUBKEY < "$tmp/fields"
  valid_port "$PORT" || die "配置中的端口无效"
}

download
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
  [[ "$DEST" =~ ^[a-zA-Z0-9.-]+$ ]] || die "dest 应为主机名"
  keys=$("$tmp/mio" keygen)
  key=$(awk '/^PrivateKey:/{print $2}' <<< "$keys")
  PUBKEY=$(awk '/^PublicKey:/{print $2}' <<< "$keys")
  [[ "$key" =~ ^[A-Za-z0-9_-]{43}$ ]] || die "私钥生成失败"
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
[[ "$PUBKEY" =~ ^[A-Za-z0-9_-]{43}$ ]] || die "公钥无效"
[[ "$DEST" =~ ^[a-zA-Z0-9.-]+$ ]] || die "dest 应为主机名"
install -d -m 700 "$DIR"
if [ -z "${MIO_IMAGE:-}" ] && [ "$existing" = 1 ]; then
  IMAGE=$(docker inspect -f '{{.Image}}' "$NAME")
else
  docker pull "$IMAGE"
fi
image_id=$(docker image inspect -f '{{.Id}}' "$IMAGE")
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
renamed=0
created=0
rollback=1
install -m 755 "$tmp/mio" "$BIN.new"
mv -f "$BIN.new" "$BIN"
install -m 600 "$tmp/config" "$CONF.new"
mv -f "$CONF.new" "$CONF"
if [ "$existing" = 1 ]; then
  docker rename "$NAME" "$old"
  renamed=1
  if [ "$running" = true ]; then docker stop "$old"; fi
fi
id=$(docker create --name "$NAME" --restart unless-stopped \
  -p "$PORT:$PORT/tcp" -p "$PORT:$PORT/udp" \
  -v "$BIN:/usr/bin/mio:ro" -v "$CONF:/etc/mio/config.toml:ro" \
  "$image_id" /usr/bin/mio run -c /etc/mio/config.toml)
created=1
docker start "$id"
sleep 2
[ "$(docker inspect -f '{{.State.Running}}:{{.RestartCount}}' "$id")" = true:0 ] || die "容器启动失败"
echo "$id" > "$MARK.new"
mv -f "$MARK.new" "$MARK"
rollback=0
if [ "$renamed" = 1 ]; then docker rm "$old" || log "请手动清理 $old"; fi

if command -v ufw >/dev/null && ufw status | grep -q "Status: active"; then
  ufw allow "$PORT/tcp" && ufw allow "$PORT/udp" || log "请检查 ufw 规则"
fi
PUBIP=""
for u in https://api.ipify.org https://ifconfig.me/ip https://ipinfo.io/ip; do
  PUBIP=$(curl -4 -fsS -m 4 "$u" || true)
  [[ "$PUBIP" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]] && break
  PUBIP=""
done
PUBIP=${PUBIP:-<服务器IP>}
NODE_NAME="MIO-$(hostname -s)"
# 仅编码分享链接，配置文件保留原始公钥。
link_key=${PUBKEY//+/%2B}
link_key=${link_key//\//%2F}
link_key=${link_key//=/%3D}
LINK="mio://$PUBIP:$PORT?dest=$DEST&public_key=$link_key#$NODE_NAME"

cat > "$tmp/info" <<EOF
port = $PORT
dest = $DEST
public_key = $PUBKEY
share_link = $LINK
EOF
install -m 600 "$tmp/info" "$INFO"

cat <<EOF

================ MIO (Docker) 部署完成 ================
版本      : mio $("$BIN" version -n)
容器      : $NAME (镜像 $IMAGE, restart=unless-stopped)
监听端口  : $PORT (TCP + UDP, transport=auto 自动升降级 QUIC)
伪装 dest : $DEST:443
公钥      : $PUBKEY
分享链接  : $LINK

客户端配置 (mio 客户端 config.toml):
  [outbounds]
  socks_listen = "127.0.0.1"
  socks_listen_port = 10808
  server = "$PUBIP"
  server_port = $PORT
  transport = "auto"
  dest = "$DEST"
  public_key = "$PUBKEY"

sing-box 出站 (JSON):
  {"type":"mio","tag":"$NODE_NAME","server":"$PUBIP","server_port":$PORT,"dest":"$DEST","public_key":"$PUBKEY"}

提醒:
  1. 云厂商控制台 (GCP/Oracle 安全组) 需放行 $PORT 的 TCP 和 UDP, 缺一不可
  2. 公钥即访问凭据, 分享链接不要外传; 泄漏时用 MIO_REGEN=1 换密钥
  3. 常用命令: docker ps | docker logs -f mio | docker restart mio
  4. 配置与节点信息在 $DIR; 删除: bash mio-docker.sh uninstall
=======================================================
EOF

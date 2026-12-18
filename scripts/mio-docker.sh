#!/usr/bin/env bash
# ============================================================
# MIO 服务端 Docker 一键部署脚本 (orgmio/mio)
# 官方无镜像: 本脚本下载静态二进制, 用 alpine 容器挂载运行
# 适用: 已装 Docker 的 Linux VPS (x86_64 / arm64), root 运行
#
# 用法:
#   bash mio-docker.sh              # 安装 / 升级 (已有配置则保留密钥)
#   bash mio-docker.sh uninstall    # 删除容器与全部配置 (不可恢复)
#
# 可选环境变量:
#   MIO_PORT=23456      监听端口 (TCP+UDP 同端口; 默认随机高位端口 20000-60000)
#   MIO_DEST=one.one.one.one   伪装目标 dest (须为支持 TLS 1.3 的真实站点)
#   MIO_VERSION=v1.0.5  指定版本 (默认装最新版)
#   MIO_REGEN=1         强制重新生成密钥与配置 (旧配置自动备份)
#
# 例: MIO_DEST=www.microsoft.com bash mio-docker.sh
# ============================================================
set -euo pipefail

DIR=/opt/mio
BIN=$DIR/mio
CONF=$DIR/config.toml
INFO=$DIR/node-info.txt
NAME=mio
IMAGE=alpine:latest
REPO=orgmio/mio

log() { echo "[mio] $*"; }
die() { echo "[mio] 错误: $*" >&2; exit 1; }

[ "$(id -u)" = "0" ] || die "请用 root 运行 (sudo bash mio-docker.sh)"
command -v docker >/dev/null 2>&1 || die "未检测到 Docker, 请先安装 Docker 再运行本脚本"

# ---------- 卸载 ----------
if [ "${1:-}" = "uninstall" ]; then
  log "正在删除 mio 容器与配置 ..."
  if [ -f "$INFO" ] && command -v ufw >/dev/null 2>&1; then
    OLD_PORT=$(awk -F'= *' '/^port/{print $2}' "$INFO" | tr -d ' \r')
    if [ -n "$OLD_PORT" ]; then
      ufw delete allow "$OLD_PORT/tcp" >/dev/null 2>&1 || true
      ufw delete allow "$OLD_PORT/udp" >/dev/null 2>&1 || true
    fi
  fi
  docker rm -f "$NAME" >/dev/null 2>&1 || true
  rm -rf "$DIR" /etc/sysctl.d/99-mio.conf
  log "删除完成 (容器/二进制/配置/密钥已删除; alpine 镜像保留)"
  exit 0
fi

# ---------- 架构 ----------
case "$(uname -m)" in
  x86_64|amd64)  ARCH=amd64 ;;
  aarch64|arm64) ARCH=arm64 ;;
  *) die "不支持的架构: $(uname -m)" ;;
esac
ASSET="mio-linux-$ARCH"

# ---------- 下载二进制 ----------
mkdir -p "$DIR"
command -v curl >/dev/null 2>&1 || { apt-get update -qq && apt-get install -y -qq curl; }
if [ -n "${MIO_VERSION:-}" ]; then
  URL="https://github.com/$REPO/releases/download/$MIO_VERSION/$ASSET"
else
  URL="https://github.com/$REPO/releases/latest/download/$ASSET"
fi
log "下载 $ASSET ${MIO_VERSION:-(最新版)} ..."
curl -fL --retry 3 -o "$BIN.new" "$URL" || die "下载失败: $URL"
chmod 755 "$BIN.new"
"$BIN.new" version >/dev/null 2>&1 || { rm -f "$BIN.new"; die "二进制无法运行, 架构可能不匹配"; }
mv -f "$BIN.new" "$BIN"
VERSION=$("$BIN" version 2>/dev/null | awk '/Binary version/{print $3}')
log "二进制就绪: mio ${VERSION:-unknown} ($ARCH)"

# ---------- 端口选择 ----------
port_busy() { ss -tuln 2>/dev/null | awk '{print $5}' | grep -qE "[:.]$1\$"; }
pick_port() {
  local p
  if [ -n "${MIO_PORT:-}" ]; then
    port_busy "$MIO_PORT" && die "指定端口 $MIO_PORT 已被占用, 换一个或不指定走随机"
    echo "$MIO_PORT"
    return
  fi
  for _ in $(seq 1 20); do
    p=$(shuf -i 20000-60000 -n 1)
    port_busy "$p" || { echo "$p"; return; }
  done
  die "随机端口连续冲突, 请用 MIO_PORT 手动指定"
}

# ---------- 配置与密钥 ----------
if [ -f "$CONF" ] && [ "${MIO_REGEN:-}" != "1" ]; then
  log "检测到已有配置, 保留原密钥与端口 (仅升级二进制; 换密钥请加 MIO_REGEN=1)"
  PORT=$(awk -F'= *' '/^listen_port/{print $2}' "$CONF" | tr -d ' \r')
  DEST=$(awk -F'"' '/^dest =/{print $2}' "$CONF")
  PUBKEY=$(awk -F'= *' '/^public_key/{print $2}' "$INFO" 2>/dev/null || true)
else
  if [ -f "$CONF" ]; then
    BAK="$CONF.bak.$(date +%Y%m%d%H%M%S)"
    cp -a "$CONF" "$BAK" && log "旧配置已备份: $BAK"
    [ -z "${MIO_PORT:-}" ] && MIO_PORT=$(awk -F'= *' '/^listen_port/{print $2}' "$CONF" | tr -d ' \r')
  fi
  docker rm -f "$NAME" >/dev/null 2>&1 || true   # 先删旧容器, 免得端口占用检测误判
  PORT=$(pick_port)
  DEST="${MIO_DEST:-one.one.one.one}"
  KEYS=$("$BIN" keygen)
  PRIVKEY=$(echo "$KEYS" | awk '/^PrivateKey:/{print $2}')
  PUBKEY=$(echo "$KEYS" | awk '/^PublicKey:/{print $2}')
  [ -n "$PRIVKEY" ] && [ -n "$PUBKEY" ] || die "keygen 输出解析失败"
  cat > "$CONF" <<EOF
[log]
level = "info"

[inbounds]
listen = "0.0.0.0"
listen_port = $PORT
transport = "auto"
dest = "$DEST"
dest_port = 443
private_key = "$PRIVKEY"
EOF
  log "已生成新密钥与配置: 端口 $PORT (TCP+UDP), dest $DEST"
fi
chmod 600 "$CONF"

# ---------- QUIC/UDP 缓冲优化 (宿主机, 可选但推荐) ----------
cat > /etc/sysctl.d/99-mio.conf <<'EOF'
net.core.rmem_max = 7500000
net.core.wmem_max = 7500000
EOF
sysctl -p /etc/sysctl.d/99-mio.conf >/dev/null 2>&1 || true

# ---------- 启动容器 ----------
docker rm -f "$NAME" >/dev/null 2>&1 || true
log "启动容器 $NAME (端口 $PORT TCP+UDP) ..."
docker run -d \
  --name "$NAME" \
  --restart unless-stopped \
  -p "$PORT:$PORT/tcp" \
  -p "$PORT:$PORT/udp" \
  -v "$BIN:/usr/bin/mio:ro" \
  -v "$CONF:/etc/mio/config.toml:ro" \
  "$IMAGE" /usr/bin/mio run -c /etc/mio/config.toml >/dev/null \
  || die "docker run 失败 (镜像拉取或端口问题, 见上方输出)"
sleep 2
if [ "$(docker inspect -f '{{.State.Running}}' "$NAME" 2>/dev/null)" != "true" ]; then
  docker logs --tail 30 "$NAME" || true
  die "mio 容器启动失败, 上面是容器日志"
fi
log "mio 容器运行中"

# ---------- 本机防火墙 (ufw 启用时) ----------
if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q "Status: active"; then
  ufw allow "$PORT/tcp" >/dev/null && ufw allow "$PORT/udp" >/dev/null
  log "ufw 已放行 $PORT/tcp 与 $PORT/udp"
fi

# ---------- 节点信息与分享链接 ----------
PUBIP=""
for u in https://api.ipify.org https://ifconfig.me/ip https://ipinfo.io/ip; do
  PUBIP=$(curl -4 -s -m 4 "$u" || true)
  [ -n "$PUBIP" ] && break
done
[ -n "$PUBIP" ] || PUBIP="<服务器IP>"
NODE_NAME="MIO-$(hostname -s)"
LINK="mio://$PUBIP:$PORT?dest=$DEST&public_key=$PUBKEY#$NODE_NAME"

cat > "$INFO" <<EOF
port = $PORT
dest = $DEST
public_key = $PUBKEY
share_link = $LINK
EOF
chmod 600 "$INFO"

cat <<EOF

================ MIO (Docker) 部署完成 ================
版本      : mio ${VERSION:-unknown}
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

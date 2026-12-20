#!/usr/bin/env bash
# 离线回归测试，只加载客户端函数，不安装或启动服务。
set -euo pipefail
cd "$(dirname "$0")"
source ./mio-client.sh

pub=hSDwCYkwp1R0i33ctD73Wg2_Og0mOBr066SpjqqbTmo
parse_link "$(grep '^mio://mio.example' ../share-uri.md)"
[[ "$node_name" == 我的节点 && "$key" == "$pub" && "$server" == mio.example.com ]]
parse_link "MiO://[::1]:0443?public_key=$pub&x=a+b&%64est=2001%3Adb8%3A%3A1#A+B%20%252B"
[[ "$server" == ::1 && "$dest" == 2001:db8::1 && "$port" == 443 && "$node_name" == 'A+B %2B' ]]
parse_link "MIO://127.0.0.1:65535?dest=example.org&public%5Fkey=$pub#%F0%9F%8C%8D"
[[ "$node_name" == 🌍 && "$dest" == example.org ]]

reject() {
  if (parse_link "$1") 2>/dev/null; then
    echo "unexpected acceptance: $1" >&2
    exit 1
  fi
}
base="mio://example.org:443?"
query="dest=example.com&public_key=$pub"
for bad in 'dest=&' '%64est=x&' 'public_key=&' 'x=%GG&' '%FF=x&' 'x=%ED%A0%80&'; do
  reject "$base$bad$query"
done
for bad in '%' '%C0%80' '%F4%90%80%80' '%E4%B8' '%00' '%FF'; do
  reject "$base$query#$bad"
done
for bad in '[1::2::3]:80' '[::g]:80' '[1:2]:80' '::1:80' 'x:0' 'x:65536' '256.0.0.1:80' 'a..b:80'; do
  reject "mio://$bad?$query"
done
reject "${base}dest=example.org"
reject "${base}public_key=$pub"
reject "$base$query="
reject "$base${query%o}p"
reject "${base}dest=%2561&public_key=$pub"
echo "share URI tests passed"

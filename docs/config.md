# 配置文件

mio使用 TOML 作为配置文件格式。

如无特殊说明，均为必填。

- 结构

```toml
[log]
# 客户端
[outbounds]
# 服务端
[inbounds]
```

## 密钥（必填）

mio 使用一对 Ed25519 密钥验证身份（TCP 后握手验签，以及 QUIC `/auth` 令牌与证书指纹绑定验签）。

需要先在服务端运行：

```bash
mio keygen
```

命令会将两个值写到标准输出。请在私密终端运行，避免将输出写入日志。

- `PrivateKey` 只填入服务端的 `private_key`，用于证明服务端身份。
- `PublicKey` 填入客户端的 `public_key`，用于验证服务端。

请像保护密码一样保护私钥，公钥需共享给您信任的使用者。

## 日志

日志配置用于控制mio的日志输出。

```toml
[log]
enable = true
level = "info"
output = "mio.log"
timestamp = true
```

- `enable`：是否启用日志，默认启用。
- `level`：日志级别，可选值为`"debug"`、`"info"`、`"warn"`、`"error"`。
- `output`：日志文件的保存路径，留空则输出到控制台。
- `timestamp`：是否带完整时间戳，默认`false`。

  为`true`时每条日志类似`+0800 2026-11-15 19:00:37`这样的时间开头；

  为`false`时，输出到终端的日志带启动以来的秒数（如`INFO[0012]`），输出到文件的日志不带时间。

## 客户端配置

客户端配置用于设置mio作为客户端时的监听地址和端口。

```toml
[outbounds]
socks_listen = "127.0.0.1"
socks_listen_port = 10808
socks5_udp = false
server = "1.1.1.1"
server_port = 443
port_range = "7891-9527"
jump_time = "30m"
transport = "auto"
dest = "one.one.one.one"
public_key = "mio keygen 输出的 PublicKey"
```

- outbounds字段

> 该项目内置的socks5不支持设置密码，因socks5只是一个连接器，这里尽可能保持简单。
>
> 注意不要将 `socks5_udp` 与下面的 `transport` 混淆：`socks5_udp` 管的是本地应用能不能往代理里塞 UDP 包；`transport` 管的是 mio 客户端与服务端之间的**外层隧道**走 TCP 还是 QUIC（UDP）。即使 `socks5_udp = false`，外层隧道在 `transport = "auto"` 下依然会自动升级使用 QUIC。有关它为什么默认为 `false`，参见 [SOCKS5 UDP 与 QUIC 隧道](socks5-udp.md)。

`socks_listen`：本地socks5监听的IP地址。

`socks_listen_port`：本地socks5监听的端口。

`socks5_udp`：选填，默认 `false`。控制本地 SOCKS5 入站是否接受应用的 `UDP ASSOCIATE` 请求（即**内层被代理流量**是否允许 UDP）。

`server`：远端服务器地址。

`server_port`：远端服务器端口。

`port_range`：选填。远程服务器端口范围，用于端口跳跃，只在UDP隧道生效。

`jump_time`：选填。远程服务器端口跳跃间隔，写法：3s（最小），30s（默认），30s-60s（范围内随机写法），最大1h。

`port_range` 包含两端，起始端口须小于结束端口，取值为 1 到 65535。仅在设置了 `port_range` 时填写 `jump_time`。填写时间范围时，客户端每次都在范围内随机选择下一次跳跃的等待时间。

启用后，QUIC 首包随机选择范围内的端口，随后按间隔随机切换到不同端口，保持原有会话。TCP 始终使用 `server_port`。未配置服务端转发时，请省略这两项，QUIC 也会使用 `server_port`。

`transport`：选填。控制 mio 客户端到服务端之间的外层隧道传输协议。默认为`auto`。
还有两个可选项：`tcp` 强制外层只走 TCP，`udp` 强制外层只走 QUIC。

`dest`：伪装目标地址，可以是域名或IP地址。

`public_key`：服务端公钥。运行`mio keygen`以生成一对。

## 服务端配置

服务端配置用于设置mio作为服务端时的监听地址和端口。

```toml
[inbounds]
listen = "0.0.0.0"
listen_port = 443
transport = "auto"
dest = "one.one.one.one"
dest_port = 443
private_key = "mio keygen 输出的 PrivateKey"
# 以下两项选填，只作用于 QUIC 路径；不填则默认内存自签标准 ECDSA 证书
# quic_cert = "/path/to/fullchain.pem"
# quic_key = "/path/to/privkey.pem"
```

- inbounds字段

> `dest` 需与客户端 `[outbounds].dest` 一致。不一致时，TCP 路径校验证书会失败，QUIC 路径会直接被回落到伪装站。

`listen`：服务端监听的IP地址。

`listen_port`：服务端监听端口。启用两种传输时，TCP 和 UDP 使用相同的端口号。

`transport`：选填。省略或设为 `auto` 时，服务端同时监听所有路径；依旧可选只监听TCP或UDP。

`dest`：伪装目标地址，可以是域名或IP地址。

`dest_port`：选填，伪装目标端口。填写时转发到这个端口；不填时转发到与`listen_port`相同的端口。

`private_key`：服务端私钥种子，运行`mio keygen`生成一对。

`quic_cert`、`quic_key`：选填，成对使用（只填一个校验会报错）。给服务端 QUIC 路径指定现成的 PEM 证书和私钥文件路径（比如你自己申请的真 CA 证书）；两个都不填时，服务端继续在内存里动态自签一张标准的 ECDSA P-256 证书。注意这两项只管 QUIC，TCP 路径始终直接透传 `dest` 伪装站的真实证书。

## 端口跳跃的服务端配置(可选)

由于本项目issue20中提到要加端口跳跃功能，我自己在测试中也遇到过UDP端口被运营商限速的情况，所以就有了这个选项。

在这个示例中，服务器监听 443 端口，但客户端可以通过 20000-50000 范围内的任何端口连接。

使用下面的规则时，请将客户端示例改为 `port_range = "20000-50000"`，把 `eth0` 替换为实际网卡名，并放行整个 UDP 端口范围。部分端口不可达可能导致跳跃时断流。

## 对于iptables

> IPv4
> `iptables -t nat -A PREROUTING -i eth0 -p udp --dport 20000:50000 -j REDIRECT --to-ports 443`
> IPv6
> `ip6tables -t nat -A PREROUTING -i eth0 -p udp --dport 20000:50000 -j REDIRECT --to-ports 443`

## 对于nftables

```bash
define INGRESS_INTERFACE="eth0"
define PORT_RANGE=20000-50000
define MIO_SERVER_PORT=443

table inet mio_port_jump {
  chain prerouting {
    type nat hook prerouting priority dstnat; policy accept;
    iifname $INGRESS_INTERFACE udp dport $PORT_RANGE counter redirect to :$MIO_SERVER_PORT
  }
}
```

mio的二进制文件的服务端不支持监听多个端口。

这是因为，用防火墙规则控制转发的效率比go语言实现高很多，所以直接甩给防火墙好了。

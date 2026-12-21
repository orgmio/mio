# 配置文件

mio使用 TOML 作为配置文件格式。

- 结构

```toml
[log]
# 客户端
[outbounds]
# 服务端
[inbounds]
```

## 密钥

mio 使用一对 X25519 静态密钥。

在服务端运行：

```bash
mio keygen
```

命令会将两个值写到标准输出。请在私密终端运行，避免将输出写入日志。

- `PrivateKey` 只填入服务端的 `private_key`，用于证明服务端身份。
- `PublicKey` 填入客户端的 `public_key`，用于验证服务端，也兼作访问凭据。请像保护密码一样保护它和包含它的分享链接。

所有使用同一公钥的客户端共享访问权限。撤销其中一个客户端的权限或处理密钥泄漏时，需要更换服务端密钥对，并向仍获授权的客户端分发新公钥。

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

`transport`：选填。控制 mio 客户端到服务端之间的**外层隧道传输协议**（与被代理的应用流量是 TCP 还是 UDP 无关）。

默认为 `"auto"`：客户端先通过 TCP 握手承载首包，同时在后台探测并认证 QUIC（UDP）会话；成功后新进来的代理请求（无论内层是 TCP 还是 UDP）自动升级走 QUIC，遇到 UDP 限速或断流时自动回退到 TCP。

`"tcp"` 强制外层只走 TCP，`"udp"` 强制外层只走 UDP 上的 QUIC。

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
```

- inbounds字段

> `dest`需与客户端`[outbounds].dest`一致，否则客户端校验证书会失败。

`listen`：服务端监听的IP地址。

`listen_port`：服务端监听端口。启用两种传输时，TCP 和 UDP 使用相同的端口号。

`transport`：选填。省略或设为 `"auto"` 时，服务端监听 TCP 和 UDP；UDP 不可用时继续提供 TCP。`"tcp"` 只监听 TCP，`"udp"` 只监听 UDP 并接受 QUIC 连接。

`dest`：伪装目标地址，可以是域名或IP地址。

`dest_port`：选填，伪装目标端口。填写时转发到这个端口；不填时转发到与`listen_port`相同的端口。

`private_key`：服务端私钥，运行`mio keygen`生成一对。

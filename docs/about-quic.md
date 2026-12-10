# 内层 UDP 代理与外层 QUIC 隧道的关系（为什么默认关闭 `socks5_udp`）

在阅读本页前，请先区分 mio 中的两层概念：

1. **外层隧道传输（`transport` 配置，默认 `"auto"`）**：mio 客户端与 mio 服务端之间的加密通道。客户端默认**先通过 TCP 握手建立连接**，随后在后台自动尝试升级到 **QUIC（基于 UDP，搭载 Cubo 流控）**；若遇到运营商 UDP 限速或阻断，新请求会自动回退到 TCP。无论上层应用发来的是 TCP 还是 UDP，都由这套外层选路机制统一接管。
2. **内层被代理流量（`socks5_udp` 配置，默认 `false`）**：本地浏览器或应用程序发给 mio 本地 SOCKS5 端口的流量类型。

---

## 为什么默认关闭本地 SOCKS5 的 UDP 转发（`socks5_udp = false`）

mio 默认禁止本地应用向 SOCKS5 入站发送内层 UDP 数据（主要是浏览器发起的 HTTP/3 / QUIC 流量），原因与 Hysteria 一致：

- 如果浏览器在内层直接发 QUIC，而 mio 外层隧道也已经升级到了 QUIC（或正在走 TCP 流），就会形成 **QUIC-over-QUIC / QUIC-over-Stream**。内外两层协议各自做丢包重传和拥塞控制，外层的 Cubo 流控无法感知内层状态，在丢包链路上反而会放大重传延迟。
- 几乎所有主流浏览器和客户端都会把 HTTP/3（QUIC）作为可选项：当本地 SOCKS5 不开启 UDP 时，浏览器会立刻无感回退到标准 TCP（HTTP/2）。此时**应用发给 mio 的是内层 TCP，而 mio 外层依然会自动通过 TCP 握手后升级成 QUIC 隧道来传输它**——既避免了双层 QUIC 打架，又能完整享受到外层 QUIC + Cubo 流控在高丢包链路上的加速效果。

如果您有游戏、语音、DNS 等非 QUIC 的原生 UDP 代理需求，可以在配置中将 `socks5_udp` 设为 `true`（详见[配置文件](config.md)）。开启后，内层 UDP 数据同样会被封装为 mio 代理流，无差别地由外层“先 TCP 握手、再自动升降级 QUIC”的传输逻辑接管。

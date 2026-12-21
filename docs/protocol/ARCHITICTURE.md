# MIO 第四版协议架构与精确帧格式规范

本文档与 [PROTOCOL.md](PROTOCOL.md) 配套，定义模块分层、精确到字节的线格式（Wire Format）、密钥派生公式、选路状态机及热/冷路径隔离规范。

---

## 1. 总体分层架构

```mermaid
flowchart TD
    App["本地代理入口 (SOCKS5 / HTTP / TUN)"] --> Router["选路器 (Chromium Happy Eyeballs)"]
    Router -->|"首连 / 兜底 / 降级"| TCPPool["TCP 通道池 (4 条并发 HTTP/2 长连接)"]
    Router -->|"后台探测就绪 / 升级"| QUICPath["QUIC 通道 (Hysteria 2 风格)"]

    subgraph TCPStack["TCP 通道栈 (Go 原生 TLS 指纹)"]
        TCPPool --> Pretend["阶段一：伪装站真 TLS 透传 (默认复用监听端口)"]
        Pretend --> Switch["阶段二：拟真填充切换包试解密 (失败无损透传伪装站)"]
        Switch --> AEAD["阶段三：单层 AEAD 记录层 (0x17 伪装头)"]
        AEAD --> PadLayer["类 AnyTLS 填充整形层 (消除 TLS-in-TLS 特征)"]
        PadLayer --> H2["HTTP/2 帧流承载代理子流"]
    end

    subgraph QUICStack["QUIC 通道栈 (Go 原生 QUIC 指纹，无二次加密)"]
        QUICPath --> QTLS["QUIC TLS 1.3 (服务端 Ed25519 自签证书 + 预共享公钥校验)"]
        QTLS --> H3Auth{"HTTP/3 认证分流"}
        H3Auth -->|"认证失败 / 普通请求"| Fallback["反向代理转发至伪装站点"]
        H3Auth -->|"认证通过 (233)"| Native["Hysteria 2 传输层"]
        Native --> QTCP["TCP 代理：QUIC 原生双向流 (0x401)"]
        Native --> QUDP["UDP 代理：QUIC Datagram + 分片"]
    end
```

---

## 2. 密码学原语与密钥派生

### 2.1 基础算法

- **长期身份密钥**：Ed25519（RFC 8032），32 字节 Seed 私钥、32 字节公钥。
  - 用于 TCP 侧后握手双向签名认证，以及 QUIC 侧内存动态签发自签 X.509 证书（注：X25519 仅用于密钥交换，不能用于 X.509 证书签名）。
- **临时密钥交换（TCP 后握手）**：X25519（RFC 7748），每次 TCP 连接独立生成临时密钥对保证前向保密（PFS）。
- **密钥派生**：HKDF-SHA256（RFC 5869）。
- **TCP 隧道 AEAD 套件（`Cid`）**：
  - `0x01`：`AES-128-GCM`（16 字节密钥，支持 AES-NI / ARMv8 Crypto 时首选）
  - `0x02`：`ChaCha20-Poly1305`（32 字节密钥，无硬件加速时首选）
- **Nonce 构造（12 字节）**：`iv (12B) XOR seq (uint64 big-endian left-padded to 12B)`，收发方向独立从 `0` 单调递增，单密钥上限 `2^32 - 1` 帧（超限前平滑轮换连接）。

### 2.2 TCP 后握手引导密钥与会话密钥派生

服务端在透明透传阶段旁路提取伪装握手的 `client_random (32B)` 与 `server_random (32B)`：

```text
transcript_salt = client_random (32B) || server_random (32B)

# 一次性引导密钥（固定使用 ChaCha20-Poly1305，天然防重放）
boot_prk = HKDF-Extract(salt = transcript_salt, ikm = server_pub)
boot_key = HKDF-Expand(boot_prk, info = "mio-v4-boot-key", len = 32)
boot_iv  = HKDF-Expand(boot_prk, info = "mio-v4-boot-iv",  len = 12)

# 数据隧道会话密钥（X25519 临时 ECDH）
shared_secret = X25519(eph_priv, peer_eph_pub)
session_prk   = HKDF-Extract(salt = transcript_salt, ikm = shared_secret)

c2s_key = HKDF-Expand(session_prk, "mio-v4-c2s-key", key_len)
c2s_iv  = HKDF-Expand(session_prk, "mio-v4-c2s-iv",  12)
s2c_key = HKDF-Expand(session_prk, "mio-v4-s2c-key", key_len)
s2c_iv  = HKDF-Expand(session_prk, "mio-v4-s2c-iv",  12)
```

---

## 3. TCP 路径精确帧格式（Wire Format）

### 3.1 外层 TLS Application Data 记录封装

后握手切换包及所有 TCP 隧道密文帧均封装在标准 TLS 1.3 Application Data 记录头中：

```text
+--------+--------+--------+--------+--------+----------------------+
|  0x17  |  0x03  |  0x03  |   Length (2B)   |  AEAD Ciphertext     |
+--------+--------+--------+--------+--------+----------------------+
```

- `Length`：大端序 `uint16`，值为 `len(AEAD Ciphertext)`（含 16 字节 Auth Tag），最大不超过 `16384 + 256`。
- 外层 5 字节记录头（`0x17 0x03 0x03 || Length`）作为 AEAD 的 `AAD`（Additional Authenticated Data）。

### 3.2 后握手切换请求（`SwitchRequest`，客户端 → 服务端）

使用 `boot_key`、`boot_iv`（`seq = 0`）以 `ChaCha20-Poly1305` 加密：

```text
+---------+---------+----------------+----------------+----------------+---------+----------+
| Ver(1B) | Cid(1B) | ClientEph(32B) | ClientPub(32B) | ClientSig(64B) | PadLen  | Padding  |
|  0x04   | Cipher  |  X25519 Pub    |  Ed25519 Pub   |  Ed25519 Sig   | (2B,BE) | (var)    |
+---------+---------+----------------+----------------+----------------+---------+----------+
```

- `Ver`：固定 `0x04`。
- `Cid`：客户端首选 AEAD 套件（`0x01` 或 `0x02`）。
- `ClientSig`：`Ed25519.Sign(client_priv, "mio-v4-client-auth" || client_random || server_random || ClientEph || server_pub || Cid)`。
- `PadLen` + `Padding`：拟真随机填充，使外层 `0x17` 记录总长落在正常 TLS 握手后首个应用数据包的典型长度分布区间内（如 256 ~ 1400 字节）。

**服务端试解密与无损回落规则**：

- 服务端在观测到伪装站 `ServerHello` 后，对客户端发来的**前 2 条** `0x17` 记录（兼容 TLS 1.3 客户端 `Finished` 消息）依次用 `boot_key` 尝试解密并校验 `Ver == 0x04`、`ClientPub ∈ ACL`、`ClientSig` 有效。
- 校验通过：立刻关闭伪装站连接，回复 `SwitchResponse`，双方切入单层 AEAD 隧道。
- 校验失败：将该原始 `0x17` 记录无损转发至伪装站点（使用配置的伪装端口，未配置则复用服务端监听端口）；前 2 条均失败后永久退出拦截，剩余生命周期纯透传。

### 3.3 后握手切换响应（`SwitchResponse`，服务端 → 客户端）

使用 `boot_key`、`boot_iv XOR 1`（`seq = 1`）加密：

```text
+---------+---------+----------------+----------------+---------+----------+
| Ver(1B) | Cid(1B) | ServerEph(32B) | ServerSig(64B) | PadLen  | Padding  |
|  0x04   | Cipher  |  X25519 Pub    |  Ed25519 Sig   | (2B,BE) | (var)    |
+---------+---------+----------------+----------------+---------+----------+
```

- `Cid`：服务端最终选定的 AEAD 套件。
- `ServerSig`：`Ed25519.Sign(server_priv, "mio-v4-server-auth" || client_random || server_random || ClientEph || ServerEph || ClientPub || Cid)`。

### 3.4 TCP 隧道内层帧（单层 AEAD 明文，承载 HTTP/2 与类 AnyTLS 填充）

切换完成后，客户端维持 **4 条并发底层 TCP 隧道连接**，每条隧道内跑一条标准 **HTTP/2 长连接**。单层 AEAD 解密后的明文帧格式如下：

```text
Type = 0x01 (PADDED_DATA，类 AnyTLS 填充帧)：
+----------+------------------+------------------+------------------+
| Type(1B) | DataLen (2B, BE) | H2 Bytes (N B)   | Padding (M B)    |
+----------+------------------+------------------+------------------+

Type = 0x02 (RAW_DATA，稳态零填充直通帧，1 字节开销)：
+----------+--------------------------------------------------------+
| Type(1B) |                 H2 Bytes (整块载荷)                     |
+----------+--------------------------------------------------------+

Type = 0x03 (PAD_ONLY，纯填充干扰帧)：
+----------+--------------------------------------------------------+
| Type(1B) |                   Random Padding                       |
+----------+--------------------------------------------------------+

Type = 0x04 (CLOSE，优雅关闭)：
+----------+
| Type(1B) |
+----------+
```

**类 AnyTLS 填充策略约束**：

- 采用基于写包序号 `pktCounter` 的可配置填充方案（Scheme）与硬停机阈值（默认 `stop = 8`，即仅对连接前 `0..7` 次写入执行拆包与填充）：
  - **首包合并与精准打散**：将初期控制帧与首流请求头合并发送，使被代理的内层 TLS `ClientHello` 精准落在早期窗口内，按配置规则切分为多段随机长度的 `PADDED_DATA` 记录，打散长度分布与发包节奏，使外层观测无法扫出 TLS-in-TLS 特征。
  - **检查符 `c`（CheckMark）防浪费**：填充规则中遇到检查符 `c` 时，若当前待写缓冲区已为空，立即终止本轮后续填充子包，避免为短小请求发送无意义冗余包。
  - **硬停机切直通 + 下行零填充**：一旦写包序号达到 `stop`，立即置停机标志，后续全部采用 `RAW_DATA`（`Type = 0x02`，1 字节头开销）大块直通写出（单帧上限 16 KiB）；且服务端下行方向不做冗余填充，保证稳态大流量吞吐不受拖累。
- **4 条 HTTP/2 连接池管理**：空闲连接按最新优先复用、最老优先淘汰，并配置建流超时检测（如 3 秒），防止单条假死连接卡住新请求。

### 3.5 HTTP/2 代理流映射

在 4 条并发 HTTP/2 长连接中按负载均衡（如最少活跃流优先）分配新代理流：

- **TCP 代理请求**：发送标准 HTTP/2 `CONNECT` 请求（`:authority` 为 `host:port`），服务端拨号成功后返回 `200 OK`，流内直接透传双向 TCP 字节流。
- **UDP 代理请求**：发送 HTTP/2 扩展请求（`:method = POST`，`:path = /mio-udp`），服务端返回 `200 OK` 后，双向流内按如下分包格式承载 UDP 数据报：

```text
+----------+------------------+-----------+---------------+------------------+
| Atyp(1B) |    Addr (var)    | Port (2B) | PayloadLen(2B)|   Payload (N B)  |
+----------+------------------+-----------+---------------+------------------+
```

- `Atyp`：`0x01`（IPv4, 4B）、`0x03`（域名：`Len(1B) + UTF-8`）、`0x04`（IPv6, 16B）；`Port` 与 `PayloadLen` 均为大端序 `uint16`。

---

## 4. QUIC 路径精确帧格式（追随 Hysteria 2 标准）

QUIC 路径直接使用 Go 原生 QUIC（RFC 9000）与内置 TLS 1.3，**严禁在 QUIC 流或 Datagram 内叠加二次加密**。

### 4.1 TLS 1.3 证书与预共享公钥校验

- 服务端启动时使用 Ed25519 私钥在内存中签发自签 X.509 证书，ALPN 为 `h3`。
- 客户端握手时跳过系统 CA 与域名校验，提取服务端叶证书中的 Ed25519 公钥并与本地预配置 `server_pub` 逐字节比对，不相等则立即断开。

### 4.2 HTTP/3 客户端认证与伪装回落

QUIC 建连完成后，客户端通过 HTTP/3 发送认证请求（对齐 Hysteria 2 `/auth` 语义）：

- **请求行与头部**：
  - `:method`: `POST`
  - `:authority`: 伪装站点域名
  - `:path`: `/auth`
  - `MIO-Auth`: `<base64(ClientPub(32B) || ClientSig(64B))>`
    - 其中 `ClientSig` 为客户端 Ed25519 私钥对本次 TLS 1.3 连接导出材料 `ExportKeyingMaterial("mio-v4-quic-auth", nil, 32)` 的签名，绑定单次连接防重放。
  - `MIO-CC-RX`: 客户端期望最大接收速率（十进制字节/秒，`0` 表示由拥塞控制自动探测）。
  - `MIO-Padding`: 随机长度 ASCII 填充字符串，打散认证包特征。
- **认证成功响应**：
  - HTTP/3 状态码：`233`
  - 响应头：`MIO-UDP: true`、`MIO-CC-RX: <服务端接收速率>`、`MIO-Padding: <随机填充>`
- **认证失败或普通 HTTP/3 请求**：
  - 服务端不返回 `233`，直接将该 HTTP/3 请求反向代理转发至伪装站点（使用配置的伪装端口，未配置则复用监听端口）。

### 4.3 QUIC 原生双向流（TCP 代理，对齐 Hysteria 2）

认证通过后，每个 TCP 代理请求直接打开一条独立 QUIC 双向流，使用 QUIC Varint（RFC 9000 §16）标识帧类型，与 HTTP/3 控制流不冲突：

**客户端请求（TCPRequest）**：

```text
+--------------------+--------------------+-----------------+-------------------+-----------+
| FrameType (Varint) | AddrLen (Varint)   | Addr (UTF-8)    | PadLen (Varint)   | Padding   |
|       0x401        |  len("host:port")  |  "host:port"    |   0..255          |  (var)    |
+--------------------+--------------------+-----------------+-------------------+-----------+
```

**服务端响应（TCPResponse）**：

```text
+-------------+------------------+-----------------+-------------------+-----------+
| Status (1B) | MsgLen (Varint)  | Msg (UTF-8)     | PadLen (Varint)   | Padding   |
| 0x00=OK     |  (OK 时为 0)      |  (错误信息)      |   0..255          |  (var)    |
+-------------+------------------+-----------------+-------------------+-----------+
```

- `Status == 0x00` 后，该 QUIC 双向流直接进入裸字节双向拷贝（零帧头、零二次加密）。

### 4.4 QUIC Datagram（UDP 代理，对齐 Hysteria 2）

认证通过后，UDP 数据报通过 QUIC Datagram（RFC 9221）承载，避免可靠流重传导致的队头阻塞：

```text
+---------------+---------------+------------+--------------+------------------+--------------+-----------+
| SessionID(4B) | PacketID (2B) | FragID(1B) | FragCount(1B)| AddrLen (Varint) | Addr (UTF-8) | Payload   |
|  uint32 BE    |  uint16 BE    |  0..N-1    |    1..N      |  len("h:p")      | "host:port"  |  (var)    |
+---------------+---------------+------------+--------------+------------------+--------------+-----------+
```

- 未超 QUIC Datagram MTU：`FragID = 0`，`FragCount = 1`。
- 超过 MTU 时按 Hysteria 2 规则切分为多个分片，接收端按 `(SessionID, PacketID)` 重组，超期未齐则丢弃。

### 4.5 QUIC 流控窗口与缓冲区调优边界（对齐 Hysteria 2 实战）

- **流窗口与连接窗口比例**：保持约 **`2 : 5`**（如默认 `8 MiB : 20 MiB`，高带宽场景可等比调优至 `25.6 MiB : 64 MiB`），防止单条慢速或阻塞流耗尽整条 QUIC 连接的接收窗口而饿死其他并发流。
- **操作系统 UDP Socket 缓冲区**：部署与压测环境应确保内核 UDP 读写缓冲区充足（Linux 推荐 `net.core.rmem_max` / `wmem_max >= 16 MiB`，macOS 推荐 `kern.ipc.maxsockbuf >= 20 MiB`），避免高速转发时因内核收包缓冲区溢出导致假丢包。

---

## 5. Happy Eyeballs 状态机与参数（对齐 Chromium）

```mermaid
stateDiagram-v2
    [*] --> INIT
    INIT --> TCP_ACTIVE: 首连 TCP 就绪 (同步后台探测 QUIC)
    TCP_ACTIVE --> QUIC_ACTIVE: 后台 QUIC 握手就绪 (只切新流，不杀旧 TCP 流)
    QUIC_ACTIVE --> QUIC_BROKEN: 硬阻断 (超时/黑洞) 或 软干扰 (滑动窗口持续劣化)
    QUIC_BROKEN --> TCP_ACTIVE: 立即回退至 4 条 H2 TCP，启动指数退避计时
    QUIC_BROKEN --> QUIC_ACTIVE: 退避冷却到期后后台探针恢复 (或网络切换清零)
```

关键行为参数（建议默认值，可在基准测试中微调）：

1. **延迟竞速窗口（已知 QUIC 可用重连时）**：`delay = min(300ms, 1.5 * last_quic_handshake_rtt)`。先发 QUIC，窗口内成功则取消 TCP；超时则并发拉起 TCP，先通者胜出。
2. **`Broken` 指数退避**：基础冷却 `60s`，连续失败按 `60s → 120s → 240s → ...` 翻倍，上限 `30min`。
3. **软干扰滞回防抖**：
   - 降级条件：连续滑动窗口内 QUIC 丢包率持续超限或建流/RTT 明显恶化于基线。
   - 恢复条件：冷却后后台探针确认丢包率与握手延迟均显著优于降级阈值，才允许重新升级。
4. **网络事件清零**：检测到本地网卡/出口 IP 变化或系统休眠唤醒时，立即清空 `Broken` 计数并重新进入探测流程。

---

## 6. 热路径与冷路径隔离规范（防性能劣化红线）

实现代码必须严格将冷热路径拆分，避免后续维护“越修越慢”：

1. **加密层数红线**：
   - TCP 稳态严格为 **1 次 AEAD**（单层外框内嵌 H2，严禁叠加内层 TLS）。
   - QUIC 稳态严格为 **0 次应用层加密**（完全复用 QUIC 内置 TLS 1.3）。
2. **热路径零分配与原地加解密**：
   - TCP AEAD 读写与 QUIC 流拷贝必须复用 `sync.Pool` 固定缓冲池（16 KiB / 32 KiB），AEAD `Seal`/`Open` 尽量原地操作，禁止每包 `make([]byte, ...)`。
3. **无跨连接全局锁**：
   - 4 条 HTTP/2 连接的调度与数据转发路径中，禁止持有全局 ACL 锁或全局统计互斥锁（统计指标使用原子计数 `atomic`）。
4. **冷路径彻底旁路**：
   - 伪装站透明转发与 `client_random/server_random` 提取、前 2 条 `0x17` 试解密、Ed25519 验签、HTTP/3 认证与回落代理均属于冷路径，认证完成后热路径循环不得再触碰任何冷路径状态。

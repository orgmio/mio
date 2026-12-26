# MIO 第四版协议架构与精确帧格式规范

本文档与 [PROTOCOL.md](PROTOCOL.md) 配套，定义模块分层、精确到字节的线格式（Wire Format）、密钥派生公式、选路状态机及热/冷路径隔离规范。

---

## 1. 总体分层架构

```mermaid
flowchart TD
    App["本地代理入口 (SOCKS5 / HTTP / TUN)"] --> Router["选路器 (Chromium Happy Eyeballs)"]
    Router -->|"首连 / 兜底 / 降级"| TCPPool["TCP 通道池 (4 条并发 HTTP/2 长连接)"]
    Router -->|"后台探测就绪 / 升级"| QUICPath["QUIC 通道 (Hysteria 2 风格)"]

    subgraph TCPStack["TCP 通道栈 (Chrome/Brave 指纹，utls)"]
        TCPPool --> Pretend["阶段一：伪装站真 TLS 透传 (默认复用监听端口)"]
        Pretend --> Switch["阶段二：拟真填充切换包试解密 (失败无损透传伪装站)"]
        Switch --> AEAD["阶段三：单层 AEAD 记录层 (0x17 伪装头)"]
        AEAD --> PadLayer["类 AnyTLS 填充整形层 (消除 TLS-in-TLS 特征)"]
        PadLayer --> H2["HTTP/2 帧流承载代理子流"]
    end

    subgraph QUICStack["QUIC 通道栈 (Chrome/Brave 指纹，ChromeParrot，无二次加密)"]
        QUICPath --> QTLS["QUIC TLS 1.3 (自定义证书或标准 ECDSA P-256 自签)"]
        QTLS --> H3Mode{"HTTP/3 /auth 协商 + 证书指纹绑定验签"}
        H3Mode -->|"协商失败 / 普通请求"| Fallback["反向代理转发至伪装站点"]
        H3Mode -->|"协商成功 (233 + 验签通过)"| Native["Hysteria 2 传输层 + Cubo 拥塞控制"]
        Native --> QTCP["TCP 代理：QUIC 原生双向流 (0x401)"]
        Native --> QUDP["UDP 代理：QUIC Datagram + 分片"]
    end
```

---

## 2. 密码学原语与密钥派生

### 2.1 基础算法

- **服务端身份**：[Ed25519](https://www.rfc-editor.org/rfc/rfc8032#section-5.1.5)。`private_key` 解码为随机生成的 32 字节种子，按标准生成签名密钥对。`public_key` 解码为客户端预先固定的 32 字节原始公钥 `server_pub`。两项配置均使用无填充 base64url。种子仅由服务端保管，用于恢复签名密钥，禁止用作会话密钥或静态交换密钥。
- **身份用途**：服务端用 Ed25519 签署 TCP 后握手响应，以及 QUIC `/auth` 的证书指纹信道绑定消息，并由同一对密钥派生 QUIC `/auth` 的 `MIO-Auth` 校验令牌。客户端只需配置对应的服务端公钥。
- **TCP 临时交换**：双方为每条连接（包括池内每条连接和每次重试）各自用安全随机源生成独立的 [X25519](https://www.rfc-editor.org/rfc/rfc7748#section-6.1) 密钥对。交换公钥为原始 32 字节编码。计算失败或共享秘密全零时终止握手。

- **TCP 切换与会话记录**：统一使用 AES-256-GCM，`Cid = 0x03`，密钥 32 字节、Nonce 12 字节、标签 16 字节。禁止降级到其他套件。此约束不改变伪装站 TLS 或 QUIC 的原生协商。
- **Nonce 构造（12 字节）**：`iv (12B) XOR seq (uint64 big-endian left-padded to 12B)`，收发方向独立从 `0` 单调递增，单密钥上限 `2^32 - 1` 帧（超限前平滑轮换连接）。

### 2.2 TCP 切换记录的公开引导材料

以下公式使用 [HKDF-SHA256](https://www.rfc-editor.org/rfc/rfc5869#section-2)。`Extract(salt, ikm)` 和 `Expand(prk, info, len)` 按 RFC 参数顺序书写，长度单位为字节。`||` 表示原始字节串拼接，标签使用 ASCII，不含引号、终止符或隐含分隔符。所有公钥、随机数和摘要均使用原始字节。

双方取同一次真实 TLS 握手的 ClientHello.random 与最终 ServerHello.random（各 32 字节）。遇到 HelloRetryRequest 时等待最终 ServerHello。服务端从双向透传数据中读取这两个值，缺失时只做透传。

```text
salt     = client_random || server_random
boot_prk = Extract(salt, server_pub)
boot_key = Expand(boot_prk, "mio-v4-boot-key", 32)
boot_iv  = Expand(boot_prk, "mio-v4-boot-iv", 12)
```

引导材料可由公开信息计算，仅用于第 3 节的切换记录封装。引导记录校验成功不能证明身份、保密性或新鲜性。切换记录禁止携带目标地址、代理载荷和任何秘密。每次握手最多发送一次请求和一次响应，失败重试必须新建连接。

### 2.3 TCP 服务端签名与会话派生

按 §3.2、§3.3 取切换记录解封后的完整明文。令 `req` 为请求明文，`resp0` 为将响应明文中 64 字节签名区全部置零后的结果。两者均包含实际填充长度和填充字节。服务端先确定填充再签名。以下 `u16` 为两字节大端无符号长度，`len` 取字节数。

```text
th = SHA256("mio-v4-tcp" || salt || server_pub ||
            u16(len(req)) || req || u16(len(resp0)) || resp0)
ServerSig = Ed25519.Sign(server_priv, "mio-v4-server-auth" || th)
```

客户端使用自己发送的原始请求明文、收到的响应和本地固定的公钥重算摘要，以该公钥验证普通 Ed25519 签名。任何格式、版本、套件或签名错误均关闭连接，不发送业务数据。禁止信任对端临时提供的身份公钥。

```text
shared      = X25519(local_eph_priv, peer_eph_pub)
session_prk = Extract(th, shared)
c2s_key     = Expand(session_prk, "mio-v4-c2s-key", 32)
c2s_iv      = Expand(session_prk, "mio-v4-c2s-iv", 12)
s2c_key     = Expand(session_prk, "mio-v4-s2c-key", 32)
s2c_iv      = Expand(session_prk, "mio-v4-s2c-iv", 12)
```

客户端使用 ServerEph，服务端使用 ClientEph 作为对端临时公钥。`c2s` 为客户端写、服务端读，`s2c` 反向。两个方向各自从序号零开始，不沿用引导序号。派生完成即释放临时私钥、共享秘密和中间密钥的引用，禁止记录密钥材料。

服务端须验证首条客户端会话记录的 AEAD 标签后才处理其明文，禁止仅凭切换请求拨号或转发。会话记录按序验证，标签失败立即关闭连接，禁止回落或重置序号。重放旧切换请求仍可能引发握手开销，新的服务端临时密钥使旧会话记录无法用于新连接。

### 2.4 QUIC 密钥边界

由 [QUIC TLS](https://www.rfc-editor.org/rfc/rfc9001#section-5) 和 [TLS 1.3](https://www.rfc-editor.org/rfc/rfc8446#section-7.1) 管理握手密钥、流量密钥和更新。不得复用 TCP 引导材料、临时密钥或会话密钥。客户端须完成握手并通过 §4.1 身份校验后才发起模式协商。禁止使用 0-RTT 发送协商请求和代理数据。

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

使用 `boot_key`、`boot_iv`（`seq = 0`）以 `AES-256-GCM` 加密：

```text
Ver(1B) || Cid(1B) || ClientEph(32B) || PadLen(2B,BE) || Padding(PadLen B)
```

- `Ver` 固定为 `0x04`。`Cid` 固定为 `0x03`，服务端不得替换。
- `ClientEph` 为客户端本次临时公钥。请求和响应均须严格检查剩余长度等于 PadLen，拒绝截断和尾随数据。
- `PadLen` + `Padding`：拟真随机填充，使外层 `0x17` 记录总长落在正常 TLS 握手后首个应用数据包的典型长度分布区间内（如 256 ~ 1400 字节）。

**服务端试解密与无损回落规则**：

- 服务端在观测到伪装站最终 `ServerHello` 后，对客户端发来的**前 2 条** `0x17` 记录（兼容 TLS 1.3 客户端 `Finished` 消息）依次用 `boot_key` 尝试解密并按 §2 和本节校验请求格式、版本、套件和临时交换结果。
- 校验通过：停止下行观察，关闭伪装站连接，等待转发结束并保留预读数据，回复 `SwitchResponse`，客户端完成 §2.3 验签和派生后切入单层 AEAD 隧道。
- 校验失败：将该原始 `0x17` 记录无损转发至伪装站点（使用配置的伪装端口，未配置则复用服务端监听端口）；前 2 条均失败后永久退出拦截，剩余生命周期纯透传。

**异常处理边界**

- 接通 dest 后，上行握手检测窗口为 10 秒，分段到达不刷新计时。等待客户端数据超时则结束检测，清除检测期限，将全部预读和后续原始字节透传至当前 dest。主动取消仍优先关闭连接。

- 接管前，大版本不一致、套件不支持或客户端格式错误不得建立 MIO 会话。完整记录按前述规则回落。已确定无法继续判定时，停止双向观察，将缓冲区中尚未转发的原始字节及后续数据按序送往当前 dest。禁止重复发送或重新拨号重放前缀。
- 客户端提前半关闭时尽可能送完已收字节并向目标半关闭写端，仍可返回目标响应。连接重置、目标不可用、转发失败、主动取消或本地内部错误时关闭连接，释放资源。
- 接管后不再回落。签名、版本、套件或会话记录验证失败时终止连接。禁止向 dest 发送代理目标、解密后的数据或为错误恢复而重放请求。释放临时密钥引用、缓冲区与后台任务。日志不得包含私钥、会话密钥、原始握手或未经筛选的对端数据。

### 3.3 后握手切换响应（`SwitchResponse`，服务端 → 客户端）

使用 `boot_key`、`boot_iv XOR 1`（`seq = 1`）以 `AES-256-GCM` 加密：

```text
+---------+---------+----------------+----------------+---------+----------+
| Ver(1B) | Cid(1B) | ServerEph(32B) | ServerSig(64B) | PadLen  | Padding  |
|  0x04   |  0x03   |  X25519 Pub    |  Ed25519 Sig   | (2B,BE) | (var)    |
+---------+---------+----------------+----------------+---------+----------+
```

- `Cid`：必须与请求完全相同。
- `Ver` 必须为 `0x04`，`ServerEph` 为服务端本次临时公钥，`ServerSig` 按 §2.3 生成和验证。客户端按 §2.3 完成认证与派生后才进入 HTTP/2。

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

QUIC 路径使用 `HyNetworks/quic-go` 开启 `ChromeParrot`（对齐 Chrome / Brave 的 QUIC ClientHello、传输参数及 0 字节 Source CID）与内置 TLS 1.3，**严禁在 QUIC 流或 Datagram 内叠加二次加密**。

### 4.1 TLS 1.3 证书与指纹对齐

- **可选外部证书**：服务端若同时配置 `quic_cert` 与 `quic_key`，直接通过 `tls.LoadX509KeyPair` 加载并返回该证书链（支持 Let's Encrypt 等真实 CA 证书）。只填其一时启动直接报错。
- **默认标准自签**：两者均留空时，服务端在内存中动态签发**纯标准的 ECDSA P-256 自签 X.509 证书**（ALPN 为 `h3`，不添加任何自定义扩展）。选用 ECDSA P-256 是因为 Chrome / Brave 的 TLS `signature_algorithms` 不包含 Ed25519，只有用 ECDSA/RSA 才能与 `ChromeParrot` 正常握手。
- 客户端在 TLS 握手阶段跳过 CA 校验（由 §4.2 的证书指纹信道绑定完成最终身份认证），同时保留 TLS 1.3 握手签名、Finished 校验并禁用 0-RTT。

### 4.2 HTTP/3 模式协商、证书指纹绑定验签与伪装回落

QUIC 建连完成后，客户端通过 HTTP/3 发送模式协商请求（对齐 Hysteria 2 `/auth` 语义，并叠加信道绑定验签防中间人）：

- **请求行与头部**：
  - `:method`: `POST`
  - `:authority`: 伪装站点域名
  - `:path`: `/auth`
  - `MIO-Auth`: 由服务端 Ed25519 公钥派生的认证令牌（`base64url(SHA256("mio-v4-quic-auth" || server_pub))`），服务端常量时间比对通过后才允许进入代理模式。
  - `MIO-Auth-Nonce`: 客户端为本次连接生成的 16 字节随机数，无填充 base64url 编码。
  - `MIO-CC-RX`: 客户端期望最大接收速率（十进制字节/秒，`0` 表示由 Cubo 自动探测）。
  - `MIO-Padding`: 随机长度 ASCII 填充字符串，打散协商包特征。

- **证书指纹信道绑定签名公式**：
  - 服务端取当前提供给客户端的叶证书 DER 字节计算 `cert_hash = SHA256(leaf_cert_der)`；客户端取握手收到的 `PeerCertificates[0].Raw` 计算相同的 `cert_hash`。
  - 服务端签名：`sig = Ed25519.Sign(server_priv, "mio-v4-quic-cert-bind" || cert_hash || nonce)`，以无填充 base64url 写入响应头 `MIO-Auth-Sig`。
  - 客户端收到 `233` 后，必须使用本地预共享 `server_pub` 校验 `MIO-Auth-Sig`；校验失败立即关闭 QUIC 连接，严禁打开任何代理流或发送数据报。

- **协商成功响应**：
  - HTTP/3 状态码：`233`
  - 响应头：`MIO-Auth-Sig: <Ed25519 签名>`、`MIO-UDP: true`、`MIO-CC-RX: <服务端接收速率>`、`MIO-Padding: <随机填充>`
- **协商失败或普通 HTTP/3 请求**：
  - 服务端不返回 `233`（缺失或非法的 `MIO-Auth-Nonce` 也视为失败），直接将该 HTTP/3 请求反向代理转发至伪装站点（使用配置的伪装端口，未配置则复用监听端口）。

### 4.3 QUIC 原生双向流（TCP 代理，对齐 Hysteria 2）

协商成功后，每个 TCP 代理请求直接打开一条独立 QUIC 双向流，使用 QUIC Varint（RFC 9000 §16）标识帧类型，与 HTTP/3 控制流不冲突：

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

协商成功后，UDP 数据报通过 QUIC Datagram（RFC 9221）承载，避免可靠流重传导致的队头阻塞：

```text
+---------------+---------------+------------+--------------+------------------+--------------+-----------+
| SessionID(4B) | PacketID (2B) | FragID(1B) | FragCount(1B)| AddrLen (Varint) | Addr (UTF-8) | Payload   |
|  uint32 BE    |  uint16 BE    |  0..N-1    |    1..N      |  len("h:p")      | "host:port"  |  (var)    |
+---------------+---------------+------------+--------------+------------------+--------------+-----------+
```

- 未超 QUIC Datagram MTU：`FragID = 0`，`FragCount = 1`。
- 超过 MTU 时按 Hysteria 2 规则切分为多个分片，接收端按 `(SessionID, PacketID)` 重组，超期未齐则丢弃。

### 4.5 QUIC 流控窗口与缓冲区调优边界

- **流窗口与连接窗口默认值**：默认配置单流初始窗口 `8 MiB`（上限 `16 MiB`）、连接初始窗口 `24 MiB`（上限 `32 MiB`），保持单流不饿死整条连接（比例 `1 : 3`）。注意开启 `ChromeParrot` 后，客户端初始流控参数会以 `HyNetworks/quic-go` 的模拟配置为准。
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

关键行为参数（当前代码默认值）：

1. **延迟竞速窗口（已知 QUIC 可用重连时）**：`delay = min(500ms, 1.5 * last_quic_handshake_rtt)`。先发 QUIC，窗口内成功则取消 TCP；超时则并发拉起 TCP，先通者胜出。
2. **`Broken` 指数退避**：基础冷却 `3s`，连续失败按 `3s → 6s → 12s → ...` 翻倍，上限 `30min`。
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
   - 4 条 HTTP/2 连接的调度与数据转发路径中，禁止持有全局统计互斥锁（统计指标使用原子计数 `atomic`）。
4. **冷路径彻底旁路**：
   - 伪装站透明转发与 `client_random/server_random` 提取、前 2 条 `0x17` 试解密、Ed25519 验签、HTTP/3 模式协商与回落代理均属于冷路径，握手与协商完成后热路径循环不得再触碰任何冷路径状态。

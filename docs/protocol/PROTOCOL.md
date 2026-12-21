# MIO 代理协议规范（第五版 / v5）

## 0. 设计目标与性能红线（不可违背的不变量）

本规范旨在提供**强隐蔽性、低冷启动延迟、高稳态吞吐**的代理协议，并通过消除模糊状态机与冗余开销，防止后续实现与缺陷修复导致性能劣化。

所有实现必须严格遵守以下 **6 条性能红线**：

1. **单层加密红线**：任意数据流在稳态转发时**最多经过一层 AEAD 加密**。
   - TCP 通道：切换完成后仅使用单层 AEAD，**禁止**嵌套内层 TLS 1.3。
   - QUIC 通道：直接使用 QUIC 内置的 TLS 1.3 加密，**禁止**在 QUIC 流内做二次加密。
2. **无 TCP-over-TCP 多路复用红线**：TCP 传输通道**禁止**实现应用层多路复用（如自定义 mux/窗口流控）。TCP 采用“单连接单流（或空闲连接串行复用）”，多路复用与高并发吞吐由 QUIC 原生流承担，彻底消除 TCP 队头阻塞（HOL Blocking）与手写流控锁竞争。
3. **两阶段简洁状态机红线**：TCP 后握手只有“透明转发”与“单层 AEAD 通道”两个稳态，中间仅隔一次 1-RTT 切换，**禁止**引入三段式或多层记录剥离状态机。
4. **热路径单向隔离红线**：抗 TLS-in-TLS 流量整形（探测、填充、分片）仅允许在流建立初期的 `SHAPING` 状态执行，并在严格预算耗尽后**单向不可逆**切换至 `FAST_PATH`。进入 `FAST_PATH` 后，转发循环**禁止**执行内容探测、填充计算或小包切分。
5. **大块零分配转发红线**：稳态数据帧上限为 16 KiB（匹配 TLS Record 上限），读写必须复用固定缓冲池（如 `sync.Pool`），避免每包堆分配与逐字节读取。
6. **静默伪装红线**：任何认证失败、解密失败或格式异常均不得向外部返回可识别的协议错误码；TCP 侧未接管前必须静默透传至伪装站点。

---

## 1. 密码学原语与身份信任

### 1.1 长期身份密钥（Ed25519）

客户端与服务端分别通过 `mio keygen` 生成独立的 Ed25519 密钥对（RFC 8032）：
- 私钥：32 字节 CSPRNG Seed，严禁泄露，双方不得共用。
- 公钥：32 字节，通过可信渠道预先交换：
  - 客户端配置服务端的 `server_pub`（32 字节）作为信任锚。
  - 服务端将授权客户端的 `client_pub`（32 字节）写入 ACL。

### 1.2 临时密钥交换与对称加密

- **密钥交换**：X25519（RFC 7748），每次握手重新生成 32 字节临时密钥对，保证前向保密（PFS）。
- **密钥派生**：HKDF-SHA256（RFC 5869）。
- **AEAD 套件**：
  - `0x01`：`AES-128-GCM`（支持 AES-NI/ARMv8 Crypto 时首选）
  - `0x02`：`ChaCha20-Poly1305`（无硬件加速时首选）
- **Nonce 构造**：96-bit（12 字节），采用 `iv (12B) XOR seq (uint64 big-endian padded to 12B)`，严格单调递增，每方向独立计数。单密钥下发送帧数不得超过 `2^32 - 1`（超限前主动重建连接）。

---

## 2. 双传输层架构与选路策略

MIO 采用 **TCP + QUIC 双传输层**，共享同一套代理请求语义与身份体系：

| 传输层 | 核心职责 | 加密层 | 多路复用 | 适用场景 |
| :--- | :--- | :--- | :--- | :--- |
| **TCP** | 首连快速可用、UDP 受限环境兜底 | 后握手单层 AEAD | 无（1 连接 = 1 活跃流） | 默认 `auto` 模式首连、运营商阻断/限速 UDP |
| **QUIC** | 高并发、高吞吐、抗丢包主力通道 | QUIC 原生 TLS 1.3 | QUIC 原生流（无 HOL 阻塞） | 后台探测通过后的主力传输 |

- **默认选路（`auto`）**：保留首连优先 TCP（保证冷启动立即可用）、后台异步探测 QUIC 可达性与质量；QUIC 就绪后新请求切换至 QUIC 复用，QUIC 异常时自动平滑回退 TCP。
- **强制模式**：支持配置 `transport = "tcp"` 或 `transport = "udp"`（仅 QUIC）以隔离测试或适应特定网络。

---

## 3. TCP 传输规范（伪装站真 TLS + 1-RTT 后握手切换）

TCP 通道复用真实伪装站点的 TLS 1.3 握手以通过主动/被动探测，随后在 **1 RTT** 内完成双向身份认证与单层 AEAD 切换，**不再运行内层 TLS 1.3**。

### 3.1 阶段一：伪装握手（透明转发）

1. 客户端向代理服务器发起 TCP 连接，并向预设伪装站点（如 `example.com`）发起标准 TLS 1.3 握手（ClientHello 使用真实浏览器指纹）。
2. 服务端在未接管连接前，作为纯 TCP 透明转发器，将流量双向原样转发至伪装站点。
3. 服务端在旁路解析握手明文头，仅提取并缓存两个 32 字节随机值：
   - `client_random`（来自 `ClientHello`）
   - `server_random`（来自 `ServerHello`）
4. 若解析失败或非 TLS 1.3 握手，服务端直接保持纯透明转发直至连接关闭。

### 3.2 阶段二：1-RTT 后握手切换

伪装站点的 TLS 1.3 握手完成后，客户端不再理会伪装站后续下发的数据（如 `NewSessionTicket`），而是立即发送一条封装在标准 TLS Application Data 帧（`0x17 0x03 0x03`）中的 `SwitchRequest`。

#### 3.2.1 引导密钥派生（防重放与特征隐藏）

为隐藏切换包特征并绑定当前伪装握手，双方使用伪装握手参数派生一次性引导密钥 `boot_key`（32B）与 `boot_iv`（12B）：

```text
transcript_salt = client_random (32B) || server_random (32B)
boot_prk        = HKDF-Extract(salt = transcript_salt, ikm = server_pub)
boot_key        = HKDF-Expand(boot_prk, info = "mio-v5-boot-key", len = 32)
boot_iv         = HKDF-Expand(boot_prk, info = "mio-v5-boot-iv",  len = 12)
```

- 每次连接的 `server_random` 由伪装站随机生成，因此重放旧连接的 `SwitchRequest` 必然解密失败，**无需时钟同步或重放缓存**。
- 引导加密固定使用 `ChaCha20-Poly1305`（单包开销可忽略，避免协商）。

#### 3.2.2 外层伪装记录格式

切换包及后续所有 TCP 数据帧均封装在标准 TLS 1.3 Application Data 记录头中：

```text
+--------+--------+--------+--------+--------+----------------------+
|  0x17  |  0x03  |  0x03  |   Length (2B)   |  AEAD Ciphertext     |
+--------+--------+--------+--------+--------+----------------------+
```

- `Length`：大端序 `uint16`，值为 `len(AEAD Ciphertext)`（含 16 字节 Auth Tag），最大不超过 `16384 + 256`。
- 外层 5 字节记录头作为 AEAD 的 `AAD`（Additional Authenticated Data），防止长度篡改。

#### 3.2.3 `SwitchRequest` 明文布局（客户端 → 服务端）

```text
+---------+---------+----------------+----------------+----------------+---------+----------+
| Ver(1B) | Cid(1B) | ClientEph(32B) | ClientPub(32B) | ClientSig(64B) | PadLen  | Padding  |
|  0x05   | Cipher  |  X25519 Pub    |  Ed25519 Pub   |  Ed25519 Sig   |  (2B)   | (0..255B)|
+---------+---------+----------------+----------------+----------------+---------+----------+
```

- `Ver`：协议版本，固定 `0x05`。
- `Cid`：客户端首选数据通道 AEAD 套件（`0x01` AES-128-GCM / `0x02` ChaCha20-Poly1305）。
- `ClientEph`：客户端临时 X25519 公钥（32B）。
- `ClientPub`：客户端长期 Ed25519 公钥（32B）。
- `ClientSig`：客户端用长期 Ed25519 私钥对以下内容签名：
  `Sign("mio-v5-client-auth" || client_random || server_random || ClientEph || server_pub || Cid)`。
- `PadLen` + `Padding`：可选随机填充（0~255 字节），用于打散切换包固定长度特征。

#### 3.2.4 服务端接管判定（防 `Finished` 抢跑）

由于 TLS 1.3 客户端发给伪装站的 `Finished` 本身也是一条 `0x17` 记录，服务端在看到伪装站 `ServerHello` 后，对客户端发来的**前 2 条** `0x17` 记录依次执行尝试解密（使用 `boot_key`、`boot_iv`）：

1. **尝试解密与校验**：
   - AEAD 解密成功，且 `Ver == 0x05`；
   - `ClientPub` 存在于服务端 ACL；
   - `ClientSig` 验签通过。
2. **校验成功（接管）**：
   - 服务端立即关闭与伪装站的后端 TCP 连接，丢弃伪装站未读数据；
   - 生成服务端临时 X25519 密钥对 `ServerEph`，回复 `SwitchResponse`（同样使用 `boot_key` + `boot_iv XOR 1` 加密并封装为 `0x17 0x03 0x03` 记录）；
   - 双方派生数据通道会话密钥，正式切入阶段三。
3. **校验失败（透传）**：
   - 将该原始 `0x17` 记录原样转发给伪装站点；
   - 若前 2 条均校验失败，**永久退出拦截逻辑**，连接剩余生命周期保持零解析纯转发。

#### 3.2.5 `SwitchResponse` 明文布局（服务端 → 客户端）

```text
+---------+---------+----------------+----------------+---------+----------+
| Ver(1B) | Cid(1B) | ServerEph(32B) | ServerSig(64B) | PadLen  | Padding  |
|  0x05   | Cipher  |  X25519 Pub    |  Ed25519 Sig   |  (2B)   | (0..255B)|
+---------+---------+----------------+----------------+---------+----------+
```

- `Cid`：服务端最终选定的 AEAD 套件。
- `ServerSig`：服务端用长期 Ed25519 私钥对以下内容签名：
  `Sign("mio-v5-server-auth" || client_random || server_random || ClientEph || ServerEph || ClientPub || Cid)`。

#### 3.2.6 数据通道密钥派生

```text
shared_secret = X25519(eph_priv, peer_eph_pub)
session_prk   = HKDF-Extract(salt = transcript_salt, ikm = shared_secret)

c2s_key = HKDF-Expand(session_prk, "mio-v5-c2s-key", key_len)
c2s_iv  = HKDF-Expand(session_prk, "mio-v5-c2s-iv",  12)
s2c_key = HKDF-Expand(session_prk, "mio-v5-s2c-key", key_len)
s2c_iv  = HKDF-Expand(session_prk, "mio-v5-s2c-iv",  12)
```

> **冷启动优化（Pipeline）**：客户端发出 `SwitchRequest` 后，无需等待 `SwitchResponse` 返回即可在收到响应后立即发送首包，但**严禁**在未验证 `ServerSig` 前用会话密钥发送明文代理请求（防止中间人篡改 `ServerEph`）。整个切换严格控制在 **1 RTT**。

### 3.3 阶段三：TCP 单层 AEAD 数据通道

切换完成后，双方直接通过外层 `0x17 0x03 0x03 <Length>` 承载单层 AEAD 密文，**无内层 TLS，无多路复用头**。

每条解密后的帧格式如下（仅 3 字节开销）：

```text
+----------+------------------+------------------+------------------+
| Type(1B) | DataLen (2B, BE) |    Data (N B)    | Padding (M B)    |
+----------+------------------+------------------+------------------+
```

- `Type`：
  - `0x01`：`PROXY_REQ`（代理请求头，每条 TCP 通道首帧发送）
  - `0x02`：`DATA`（代理载荷，TCP 字节流或 UDP 封装包）
  - `0x03`：`FAST_DATA`（进入 `FAST_PATH` 后的纯数据帧，**无 `DataLen` 与 `Padding`**，整块密文明文即载荷，仅 1 字节头开销！）
  - `0x04`：`CLOSE`（优雅关闭）
- `Padding`：仅在 `Type == 0x02` 且处于 `SHAPING` 状态时允许非零；`M = len(Plaintext) - 3 - DataLen`。
- 一旦进入 `FAST_PATH`，双方固定使用 `0x03`（`FAST_DATA`）帧，实现**1 字节帧头 + 0 填充 + 最大 16 KiB 单次加密**的极限热路径效率。

---

## 4. QUIC 传输规范（高吞吐主力通道）

QUIC 通道直接复用标准 QUIC（RFC 9000）与内置 TLS 1.3，**严禁在 QUIC 流内重复加密**。

### 4.1 身份认证（0 额外 RTT）

- 客户端与服务端在启动时于内存中用各自 Ed25519 长期私钥生成自签 X.509 证书（仅用于承载 Ed25519 公钥，不依赖 CA 与域名校验）。
- QUIC 握手强制 TLS 1.3 双向认证（mTLS）：
  - 客户端校验服务端证书中的 Ed25519 公钥是否等于预配置的 `server_pub`。
  - 服务端校验客户端证书中的 Ed25519 公钥是否存在于 ACL。
- ALPN 协议标识固定为 `h3`（或可配置伪装 ALPN），握手失败静默关闭连接。

### 4.2 流映射与传输

- **TCP 代理请求**：客户端每发起一个新代理连接，直接打开一条新的 QUIC 双向流（Bidirectional Stream），在流首部写入统一 `PROXY_REQ`，随后直接双向裸流拷贝（`io.CopyBuffer`），**无应用层帧头、无二次加密、无队头阻塞**。
- **UDP 代理请求**：
  - 优先支持 QUIC Datagram（RFC 9221）实现不可靠低延迟转发（避免 UDP-over-Reliable-Stream 队头阻塞）。
  - 若链路不支持 Datagram 或单包超过 QUIC Datagram MTU，自动回退到独立 QUIC 双向流，使用统一 UDP 封装格式传输。

---

## 5. 统一代理请求与 UDP 封装格式

TCP 通道（`PROXY_REQ` 帧内）与 QUIC 通道（流首部）使用完全一致的代理请求格式：

```text
+--------+--------+----------+------------------+-----------+
| Ver(1B)| Cmd(1B)| Atyp(1B) |    Addr (var)    | Port (2B) |
+--------+--------+----------+------------------+-----------+
```

- `Ver`：`0x05`
- `Cmd`：
  - `0x01`：TCP Connect
  - `0x02`：UDP Associate（基于流）
- `Atyp`：
  - `0x01`：IPv4（4 字节）
  - `0x03`：域名（1 字节长度 `L` + `L` 字节 UTF-8 域名）
  - `0x04`：IPv6（16 字节）
- `Port`：大端序 `uint16`。

### UDP 流封装格式（用于 TCP 通道或 QUIC 流回退）

```text
+----------+------------------+-----------+---------------+------------------+
| Atyp(1B) |    Addr (var)    | Port (2B) | PayloadLen(2B)|   Payload (N B)  |
+----------+------------------+-----------+---------------+------------------+
```

---

## 6. 抗 TLS-in-TLS 流量整形（严格预算与热路径隔离）

为防止代理内层 TLS 流量在 TCP 通道上暴露握手特征，同时避免整形逻辑拖慢稳态吞吐，本规范定义**显式双态机**：

```text
[新流建立] ---> SHAPING (受限预算) --(单向不可逆)--> FAST_PATH (零开销直通)
```

### 6.1 `SHAPING` 状态规则（仅 TCP 通道，可配置开关）

1. **首包探测**：仅检查代理流首个应用数据包前 3 字节是否为 TLS 握手记录（`0x16 0x03 0x01..0x03`）。若不是，**立即切换至 `FAST_PATH`**。
2. **硬预算上限**（默认值，可在配置中微调，但必须存在硬上限）：
   - `max_shaping_packets = 8`（最多对前 8 个发送帧整形）
   - `max_shaping_bytes = 16384`（最多对前 16 KiB 载荷整形）
   - `max_pad_per_frame = 256`（单帧填充上限 256 字节）
3. **动作**：在预算内使用 `0x02`（`DATA`）帧发送，允许按配置施加随机填充或首包分片（最多拆分为 2 片），打乱外层 TLS 记录长度分布。

### 6.2 `FAST_PATH` 状态规则（热路径红线）

只要满足以下任一条件，立即且**不可逆**地切换至 `FAST_PATH`：
- 首包非 TLS 握手；
- 已发送帧数达到 `max_shaping_packets`；
- 已发送字节数达到 `max_shaping_bytes`；
- 配置中关闭了流量整形。

进入 `FAST_PATH` 后：
- 固定使用 `0x03`（`FAST_DATA`）帧，**零探测、零填充、零分片**；
- 每次尽量读满缓冲区块（最大 16 KiB）一次性加密写出，彻底消除小包风暴与 CPU 损耗。

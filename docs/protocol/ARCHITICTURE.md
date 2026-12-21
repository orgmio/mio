# MIO 协议架构与高性能实现指南

本文档与 [PROTOCOL.md](file:///Users/mo/bogota/mio/docs/protocol/PROTOCOL.md) 配套，定义模块分层、数据流热路径，以及面向后续开发（含 AI 辅助修改）的**防性能劣化约束**。

---

## 1. 总体分层架构

```mermaid
flowchart TD
    App["本地代理入口 (SOCKS5 / HTTP / TUN)"] --> Router["选路器 (Auto: 首连 TCP, 后台探测 QUIC)"]
    Router -->|"首连 / 兜底"| TCPDial["TCP 传输层 (1 连接 = 1 活跃流)"]
    Router -->|"主力高吞吐"| QUICDial["QUIC 传输层 (原生多路复用 / Datagram)"]

    subgraph TCPStack["TCP 通道栈（无应用层 Mux）"]
        TCPDial --> Pretend["伪装站真 TLS 1.3 透明转发"]
        Pretend --> Switch["1-RTT 后握手切换 (X25519 + Ed25519)"]
        Switch --> AEAD["单层 AEAD 帧层 (0x17 伪装头)"]
        AEAD --> Shaper{"流量整形状态机"}
        Shaper -->|"SHAPING (前 8 包 / 16KB)"| Pad["轻量填充/分片 (Type 0x02)"]
        Shaper -->|"FAST_PATH (单向不可逆)"| Fast["零拷贝大块直通 (Type 0x03)"]
    end

    subgraph QUICStack["QUIC 通道栈（无二次加密）"]
        QUICDial --> QTLS["QUIC 内置 TLS 1.3 mTLS (Ed25519 证书)"]
        QTLS --> QStream["QUIC 原生双向流 / Datagram 直通"]
    end
```

---

## 2. 为什么旧方案容易“越修越慢”及 v5 的根治方式

| 历史退化根因 | 典型症状 | v5 架构根治措施 |
| :--- | :--- | :--- |
| **内层嵌套 TLS 1.3** | 冷启动 3~4 RTT；三段式状态机粘包 bug 频发，修补时不断加锁和逐条同步读 | 移除内层 TLS 1.3，改用 1-RTT X25519+Ed25519 切换，直接进入单层 AEAD |
| **TCP 上自研/集成 Mux** | 公网丢包引发全局 HOL 阻塞；流控窗口与锁竞争导致吞吐骤降 | TCP 彻底不做多路复用（1 连接 1 流），并发复用全部交给 QUIC 原生流 |
| **QUIC 上叠加应用层加密** | 双重 AEAD 加密导致 CPU 翻倍、吞吐腰斩 | 强制 QUIC 直接使用内置 TLS 1.3，流内零加密、零额外帧头 |
| **全局热路径做探测/填充** | 每个包都走正则/切片/随机数生成，小包风暴 + 高 GC 压力 | 显式 `SHAPING -> FAST_PATH` 单向状态机，进入 `FAST_PATH` 后彻底旁路整形器 |
| **无统一缓冲池与块大小** | 每次 `Read/Write` 分配新切片，GC 抖动严重 | 统一 16 KiB 固定缓冲池，单次读满即单帧加密写出 |

---

## 3. 热路径（Hot Path）与冷路径（Cold Path）边界

实现代码必须将以下两部分严格拆分为独立文件/函数，**禁止混写**：

- **冷路径（握手与控制面）**：
  - 伪装站透明转发、`client_random/server_random` 旁路提取；
  - 前 2 条 `0x17` 试探解密、Ed25519 验签、ACL 查询、X25519 密钥派生；
  - `PROXY_REQ` 解析、DNS 解析、目标站拨号、后台 QUIC 探测。
- **热路径（数据转发面）**：
  - TCP `FAST_PATH`：从 `sync.Pool` 取 16 KiB 缓冲 → `Read` → 单次 AEAD `Seal/Open`（原地加密，避免二次拷贝）→ `Write`。
  - QUIC 流：直接 `io.CopyBuffer` 复用 32 KiB 缓冲池。

---

## 4. 后续修改的防劣化检查清单

任何涉及协议、缓冲区、拥塞控制或转发路径的改动，合并前必须核对：

1. **加密次数检查**：确认 TCP 稳态为 1 次 AEAD，QUIC 稳态为 0 次应用层加密。
2. **分配与拷贝检查**：热路径 `Read -> Encrypt -> Write` 是否做到原地加解密（in-place `Seal`/`Open`），是否存在每包 `make([]byte, ...)`。
3. **锁粒度检查**：热路径读写循环内是否引入了跨连接的全局锁（如全局统计锁、全局 ACL 锁）。
4. **首包与稳态分测**：按 [AGENTS.md](file:///Users/mo/bogota/mio/AGENTS.md) 要求，同时验证冷启动前 1/3/5 秒吞吐与稳态吞吐，不能只看稳态平均值。
5. **降级与回退验证**：确认 `auto` 模式下 TCP 首连不被后台 QUIC 探测阻塞，且非 MIO 流量在前 2 条 `0x17` 失败后零开销透传。

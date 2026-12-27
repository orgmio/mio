## 2026-12-27 15:25:00 UTC+0800

> 高抖动跨境线路下 Cubo `brake()` 误判排队导致起速与探测锁死

跨境实网存在 15–40 ms 正常 RTT 抖动，但 0 抖动单元测试无法暴露该问题。旧版 `brake()` 以 `rtt >= base + max(2ms, base/40)` 判排队，且 `ActiveProbe` 触发 `brake()` 后将 `step` 重置为 `1`，导致 `FastStart` 在 2–5 Mbps 即被提前掐断、后续每轮探测反复退回 `lightDrain`，6 秒下载均速跌至 ~40–50 Mbps（Speedtest 仅 30 Mbps）。已同步 `libcubo` v2.0.9：仅用 `rtt < srtt` 下行偏差估计 `jitter` 并加入 `brake()` 裕度与交付率停滞判定，`ActiveProbe` 触发制动时仅将 `step` 降 1，并新增 `TestStartupJitterAndProbe` 回归测试。后续调参必须同时验证 0 抖动与 30–40 ms 抖动场景。

## 2026-12-26 17:32:00 UTC+0800

> 端口跳跃导致服务端 Cubo 被替换为 NewReno

`HyNetworks/quic-go` 在服务端 `DisablePathManager == false` 时，客户端端口跳跃（换源端口）会触发连接迁移并调用 `sentPacketHandler.MigratedPath`。该函数不仅会标丢全部在途包、清空 RTT 和重置 MTU，还会直接把 `h.congestion` 覆盖为 `congestion.NewRenoSender`，永久卸载服务端安装的 Cubo，导致跨境丢包线路吞吐跌至 ~100 Mbps。服务端配置必须保持 `DisablePathManager: true`，升级 `quic-go` 时需复查 `MigratedPath` 并运行 `TestPortJumpKeepsCongestionControl`。

## 2026-12-24 17:52:03 UTC+0800

> 端口跳跃与四流代理模拟

`TestProxyDownload` 的中继要求客户端 UDP 端点固定。验证端口跳跃时要保留该断言。本次用临时双端口转发层向模拟中继提供固定出口，观察到 4 个映射，单条 QUIC 会话完成 40 MiB 校验。模拟时使用了 1 秒间隔，之后配置下限已改为 3 秒。这个模拟不能衡量服务端路径迁移的开销。另用 `TestPortJumpStream` 验证服务端看到端口变化时的连续收发。

## 2026-12-23 13:17:28 UTC+0800

> 用户实测 MIO + Cubo v2.0.6 达到 310 Mbps，Hysteria 2 + BBR 为 270 Mbps

本次 MIO 快 40 Mbps（约 14.8%）。保留这组参数作为后续实测基线。两套代理的单次对比无法单独量化拥塞算法的贡献。

关键做法是保留 3.5 倍启动增益，每 ¼ RTT 采样实际交付速率。启动和主动探测期间，若 pacing 连续两窗高出交付速率 15% 以上，在途量达到 2048 包后随在途量增大逐步缩小加速步幅。短窗口内 RTT 持续抬升时提前轻排空，初始连接窗口保持 24 MiB。

380 Mbps 四流模拟中，峰值排队从 148 ms 降至 28 ms，首次达到 342 Mbps 慢了约 334 ms。后续调参应同时对照起速、排队和真实线路吞吐，避免只为追回起速时间而放宽制动。

## 2026-12-23 13:07:27 UTC+0800

> 380 Mbps 四流代理模拟的窗口等待和重传统计

TestProxyDownload 在下行串行化后独立注入 2% 随机丢包，排队减少仍可能连续丢失首发和重传。DATA_BLOCKED 到更大 MAX_DATA 之间仍可重传。按 1 ms 统计无 STREAM 的桶只能估计静默，无法排除 pacing、拥塞窗口和应用供给的影响。DATA_BLOCKED 的 MaximumData 是累计额度，不能当成当前接收窗口大小。

## 2026-12-23 12:43:13 UTC+0800

> MIO 内置 Cubo v2.0.5 的 QUIC 超时保护

HyNetworks/quic-go 2895f039137a 的 PTO 探测不直接调用 OnRetransmissionTimeout。QueueProbePacket 会先从在途字节移除旧包，且不向 Cubo 报告该包丢失。升级依赖时需复查这一行为并运行 TestQUICProbeTimeout，仅手工调用回调无法验证真实路径。

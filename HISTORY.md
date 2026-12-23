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

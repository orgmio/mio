## 2026-12-23 13:07:27 UTC+0800
> 380 Mbps 四流代理模拟的窗口等待和重传统计
TestProxyDownload 在下行串行化后独立注入 2% 随机丢包，排队减少仍可能连续丢失首发和重传。DATA_BLOCKED 到更大 MAX_DATA 之间仍可重传。按 1 ms 统计无 STREAM 的桶只能估计静默，无法排除 pacing、拥塞窗口和应用供给的影响。DATA_BLOCKED 的 MaximumData 是累计额度，不能当成当前接收窗口大小。
## 2026-12-23 12:43:13 UTC+0800

> MIO 内置 Cubo v2.0.5 的 QUIC 超时保护

HyNetworks/quic-go 2895f039137a 的 PTO 探测不直接调用 OnRetransmissionTimeout。QueueProbePacket 会先从在途字节移除旧包，且不向 Cubo 报告该包丢失。升级依赖时需复查这一行为并运行 TestQUICProbeTimeout，仅手工调用回调无法验证真实路径。

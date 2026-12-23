package cubo

import (
	"math/rand/v2"
	"testing"
	"time"

	"github.com/apernet/quic-go/congestion"
	"github.com/apernet/quic-go/monotime"
)

type simRTTStats struct {
	latest   time.Duration
	smoothed time.Duration
	minRTT   time.Duration
}

func (r *simRTTStats) MinRTT() time.Duration        { return r.minRTT }
func (r *simRTTStats) LatestRTT() time.Duration     { return r.latest }
func (r *simRTTStats) SmoothedRTT() time.Duration   { return r.smoothed }
func (r *simRTTStats) MeanDeviation() time.Duration { return 0 }
func (r *simRTTStats) MaxAckDelay() time.Duration   { return 25 * time.Millisecond }
func (r *simRTTStats) PTO(bool) time.Duration       { return max(3*r.smoothed, 100*time.Millisecond) }
func (r *simRTTStats) SetMaxAckDelay(time.Duration) {}
func (r *simRTTStats) SetInitialRTT(time.Duration)  {}
func (r *simRTTStats) UpdateRTT(sendDelta, _ time.Duration) {
	if sendDelta <= 0 {
		return
	}
	r.latest = sendDelta
	if r.minRTT == 0 || sendDelta < r.minRTT {
		r.minRTT = sendDelta
	}
	if r.smoothed == 0 {
		r.smoothed = sendDelta
	} else {
		r.smoothed = (7*r.smoothed + sendDelta) / 8
	}
}

type simConfig struct {
	pktSize        congestion.ByteCount
	warmupBps      uint64 // 测量前应用供给速率（字节/秒），0 表示不限
	lossAfterQueue bool
	onDeparture    func(time.Duration)

	bwBps       func(elapsed time.Duration) uint64
	baseRTT     time.Duration
	lossRate    float64
	lossFrom    time.Duration
	queueBytes  int64 // 0 表示不限队列
	duration    time.Duration
	measureFrom time.Duration
	seed        uint64
}

type simResult struct {
	goodputMbps float64
	peakQueueMs float64
	ackedPkts   uint64
	lostPkts    uint64
}

type simPacket struct {
	pn       congestion.PacketNumber
	size     congestion.ByteCount
	sentTime monotime.Time
	ackTime  monotime.Time
	dropped  bool
}

func runBottleSim(cfg simConfig) simResult {
	pktSize := cfg.pktSize
	if pktSize == 0 {
		pktSize = 1280
	}
	s := NewSender(pktSize)
	rttStats := &simRTTStats{}
	s.SetRTTStatsProvider(rttStats)

	rng := rand.New(rand.NewPCG(cfg.seed, cfg.seed^0x9e3779b97f4a7c15))
	start := monotime.Now()
	now := start
	end := start.Add(cfg.duration)
	measureStart := start.Add(cfg.measureFrom)

	var (
		pn              congestion.PacketNumber
		inFlight        congestion.ByteCount
		queueFreeAt     = start
		inFlightList    []simPacket
		deliveredBytes  uint64
		peakQueue       time.Duration
		totalAcked      uint64
		totalLost       uint64
		nextSendCheckAt = start
	)

	// 以 500us 为模拟时间步进，足够精细且运行极快。
	const tick = 500 * time.Microsecond

	for now.Before(end) {
		elapsed := now.Sub(start)
		bw := cfg.bwBps(elapsed)

		// 1. 先处理所有在当前时刻之前到达的 ACK / 丢包检测。
		var acked []congestion.AckedPacketInfo
		var lost []congestion.LostPacketInfo
		var maxAckedPN congestion.PacketNumber = -1
		priorInFlight := inFlight

		// 先收集已到 ACK 时间的未丢包。
		for i := range inFlightList {
			p := &inFlightList[i]
			if !p.dropped && !p.ackTime.After(now) {
				if p.pn > maxAckedPN {
					maxAckedPN = p.pn
				}
			}
		}

		if maxAckedPN >= 0 {
			keep := inFlightList[:0]
			for _, p := range inFlightList {
				if !p.dropped && !p.ackTime.After(now) {
					acked = append(acked, congestion.AckedPacketInfo{
						PacketNumber: p.pn,
						BytesAcked:   p.size,
						ReceivedTime: now,
					})
					inFlight -= p.size
					rttStats.UpdateRTT(now.Sub(p.sentTime), 0)
					totalAcked++
					if !now.Before(measureStart) {
						deliveredBytes += uint64(p.size)
					}
					continue
				}
				// 乱序阈值 3 个包判定丢包（模拟 RFC 9002 packet threshold）。
				if p.dropped && p.pn+3 <= maxAckedPN {
					lost = append(lost, congestion.LostPacketInfo{
						PacketNumber: p.pn,
						BytesLost:    p.size,
					})
					inFlight -= p.size
					totalLost++
					continue
				}
				keep = append(keep, p)
			}
			inFlightList = keep
			if inFlight < 0 {
				inFlight = 0
			}
			if len(acked) > 0 || len(lost) > 0 {
				s.OnCongestionEventEx(priorInFlight, now, acked, lost)
			}
		}

		// 2. 在当前时刻尽量发送（受 cwnd 与 pacer 双重限制）。
		if !now.Before(nextSendCheckAt) {
			for s.CanSend(inFlight) && s.HasPacingBudget(now) {
				if now.Before(measureStart) && cfg.warmupBps > 0 &&
					uint64(pn+1)*uint64(pktSize) > uint64(elapsed)*cfg.warmupBps/uint64(time.Second) {
					break
				}
				pn++
				inFlight += pktSize
				s.OnPacketSent(now, inFlight, pn, pktSize, true)

				// 瓶颈链路串行化 + 排队延迟计算。
				txTime := time.Duration(uint64(pktSize) * uint64(time.Second) / max(bw, 1))
				if queueFreeAt.Before(now) {
					queueFreeAt = now
				}
				qDelay := queueFreeAt.Sub(now)
				dropped := false
				if cfg.queueBytes > 0 {
					qBytes := int64(qDelay) * int64(bw) / int64(time.Second)
					if qBytes+int64(pktSize) > cfg.queueBytes {
						dropped = true
					}
				}
				randomLoss := !dropped && elapsed >= cfg.lossFrom && cfg.lossRate > 0 && rng.Float64() < cfg.lossRate
				var ackTime monotime.Time
				if !dropped && (!randomLoss || cfg.lossAfterQueue) {
					queueFreeAt = queueFreeAt.Add(txTime)
					if newQ := queueFreeAt.Sub(now); newQ > peakQueue {
						peakQueue = newQ
					}
				}
				if !dropped && !randomLoss {
					ackTime = queueFreeAt.Add(cfg.baseRTT)
					// 按离开瓶颈的时间统计，排除预热包和模拟结束后才出队的包。
					if cfg.onDeparture != nil && !now.Before(measureStart) && queueFreeAt.Before(end) {
						cfg.onDeparture(queueFreeAt.Sub(measureStart))
					}
				}
				inFlightList = append(inFlightList, simPacket{
					pn:       pn,
					size:     pktSize,
					sentTime: now,
					ackTime:  ackTime,
					dropped:  dropped || randomLoss,
				})
			}
			if t := s.TimeUntilSend(inFlight); t.After(now) {
				nextSendCheckAt = t
			} else {
				nextSendCheckAt = now
			}
		}

		now = now.Add(tick)
	}

	measureSec := (cfg.duration - cfg.measureFrom).Seconds()
	return simResult{
		goodputMbps: float64(deliveredBytes*8) / measureSec / 1e6,
		peakQueueMs: float64(peakQueue.Microseconds()) / 1000.0,
		ackedPkts:   totalAcked,
		lostPkts:    totalLost,
	}
}

func TestMultiplexedSpeedtestRamp(t *testing.T) {
	const rtt = 160 * time.Millisecond
	const warmup = 10 * rtt
	const size = 1250
	var delivered [12]int
	res := runBottleSim(simConfig{
		pktSize: size, baseRTT: rtt, seed: 42,
		bwBps:     func(time.Duration) uint64 { return 380_000_000 / 8 },
		warmupBps: 5_000_000 / 8, measureFrom: warmup, duration: warmup + time.Duration(len(delivered))*rtt,
		lossFrom: warmup, lossRate: 0.02, lossAfterQueue: true,
		onDeparture: func(elapsed time.Duration) { delivered[elapsed/rtt]++ },
	})
	first90 := 0
	for i, packets := range delivered {
		t.Logf("第 %d RTT 成功出队 %.2f Mbps", i+1, float64(packets*size*8)/rtt.Seconds()/1e6)
		if first90 == 0 && packets >= 5360 {
			first90 = i + 1
		}
	}
	t.Logf("峰值排队 %.1f ms，检测到丢包 %d 个", res.peakQueueMs, res.lostPkts)
	if first90 == 0 {
		t.Fatal("复用长连接在 12 RTT 内未达到每轮 5360 包")
	}
	if first90 > 9 {
		t.Fatalf("复用长连接起速过慢 first90=%d RTT", first90)
	}
}

func TestCuboSimReport(t *testing.T) {
	const rtt = 100 * time.Millisecond
	const bw400 = uint64(400_000_000 / 8) // 50 MB/s

	res0 := runBottleSim(simConfig{
		bwBps:       func(time.Duration) uint64 { return bw400 },
		baseRTT:     rtt,
		lossRate:    0,
		queueBytes:  10 << 20, // 2 BDP
		duration:    10 * time.Second,
		measureFrom: 3 * time.Second,
		seed:        42,
	})
	res5 := runBottleSim(simConfig{
		bwBps:       func(time.Duration) uint64 { return bw400 },
		baseRTT:     rtt,
		lossRate:    0.05,
		queueBytes:  10 << 20,
		duration:    10 * time.Second,
		measureFrom: 3 * time.Second,
		seed:        42,
	})
	res5HighRTT := runBottleSim(simConfig{
		bwBps:       func(time.Duration) uint64 { return bw400 },
		baseRTT:     180 * time.Millisecond,
		lossRate:    0.05,
		queueBytes:  18 << 20, // 2 BDP @ 180ms
		duration:    12 * time.Second,
		measureFrom: 4 * time.Second,
		seed:        42,
	})
	res8 := runBottleSim(simConfig{
		bwBps:       func(time.Duration) uint64 { return bw400 },
		baseRTT:     rtt,
		lossRate:    0.08,
		queueBytes:  10 << 20,
		duration:    10 * time.Second,
		measureFrom: 3 * time.Second,
		seed:        42,
	})
	resDrop := runBottleSim(simConfig{
		bwBps: func(e time.Duration) uint64 {
			if e >= 4*time.Second && e < 8*time.Second {
				return 50_000_000 / 8 // 骤降至 50 Mbps
			}
			return 300_000_000 / 8 // 300 Mbps
		},
		baseRTT:     rtt,
		lossRate:    0,
		queueBytes:  4 << 20,
		duration:    14 * time.Second,
		measureFrom: 9 * time.Second, // 恢复后吞吐
		seed:        42,
	})

	t.Logf("0%% loss (400Mbps,100ms):  goodput=%.1f Mbps, peakQueue=%.1f ms, acked=%d, lost=%d", res0.goodputMbps, res0.peakQueueMs, res0.ackedPkts, res0.lostPkts)
	t.Logf("5%% loss (400Mbps,100ms):  goodput=%.1f Mbps, peakQueue=%.1f ms, acked=%d, lost=%d", res5.goodputMbps, res5.peakQueueMs, res5.ackedPkts, res5.lostPkts)
	t.Logf("5%% loss (400Mbps,180ms):  goodput=%.1f Mbps, peakQueue=%.1f ms, acked=%d, lost=%d", res5HighRTT.goodputMbps, res5HighRTT.peakQueueMs, res5HighRTT.ackedPkts, res5HighRTT.lostPkts)
	t.Logf("8%% loss (400Mbps,100ms):  goodput=%.1f Mbps, peakQueue=%.1f ms, acked=%d, lost=%d", res8.goodputMbps, res8.peakQueueMs, res8.ackedPkts, res8.lostPkts)
	t.Logf("300->50->300 recov:       goodput=%.1f Mbps, peakQueue=%.1f ms, acked=%d, lost=%d", resDrop.goodputMbps, resDrop.peakQueueMs, resDrop.ackedPkts, resDrop.lostPkts)

	if res0.goodputMbps < 360 {
		t.Fatalf("0%% loss goodput %.1f Mbps < 360 Mbps", res0.goodputMbps)
	}
	if res5.goodputMbps < 340 {
		t.Fatalf("5%% loss (100ms) goodput %.1f Mbps < 340 Mbps", res5.goodputMbps)
	}
	if res5HighRTT.goodputMbps < 320 {
		t.Fatalf("5%% loss (180ms) goodput %.1f Mbps < 320 Mbps", res5HighRTT.goodputMbps)
	}
	if res8.goodputMbps < 320 {
		t.Fatalf("8%% loss (100ms) goodput %.1f Mbps < 320 Mbps", res8.goodputMbps)
	}
	if resDrop.goodputMbps < 150 {
		t.Fatalf("300->50->300 recovery goodput %.1f Mbps < 150 Mbps", resDrop.goodputMbps)
	}
}

func TestCuboLossAfterDrop(t *testing.T) {
	res := runBottleSim(simConfig{
		bwBps: func(e time.Duration) uint64 {
			if e >= 3*time.Second && e < 6*time.Second {
				return 240_000_000 / 8
			}
			return 400_000_000 / 8
		},
		baseRTT: 100 * time.Millisecond, lossFrom: 3 * time.Second, lossRate: 0.02,
		queueBytes: 4 << 20, duration: 12 * time.Second, measureFrom: 7 * time.Second, seed: 42,
	})
	t.Logf("恢复后 %.1f Mbps，峰值排队 %.1f ms", res.goodputMbps, res.peakQueueMs)
	if res.goodputMbps < 360 {
		t.Fatal("持续随机丢包下未恢复到链路容量的 90%")
	}
}

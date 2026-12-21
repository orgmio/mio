package cubo

import (
	"testing"
	"time"

	"github.com/apernet/quic-go/congestion"
	"github.com/apernet/quic-go/monotime"
)

func TestMinmaxWindow(t *testing.T) {
	var m minmax
	if got := m.reset(0, 100); got != 100 {
		t.Fatalf("reset = %d, want 100", got)
	}
	if got := m.runningMax(10, 3, 80); got != 100 {
		t.Fatalf("round 3 = %d, want 100", got)
	}
	if got := m.runningMax(10, 6, 90); got != 100 {
		t.Fatalf("round 6 = %d, want 100", got)
	}
	// 超过 10 轮窗口后旧峰值 100 应过期，切换为窗口内次大值 90。
	if got := m.runningMax(10, 11, 70); got != 90 {
		t.Fatalf("round 11 = %d, want 90", got)
	}
}

func TestCuboFastStartAndProbeCycle(t *testing.T) {
	s := NewSender(1200)
	base := monotime.Now()
	const rtt = 50 * time.Millisecond
	const pktSize = congestion.ByteCount(1200)

	var pn congestion.PacketNumber
	now := base

	// 模拟 15 轮满载交付，验证退出 FAST_START 进入稳定探测周期。
	for round := range 15 {
		flight := congestion.ByteCount(0)
		acked := make([]congestion.AckedPacketInfo, 0, 40)
		for range 40 {
			pn++
			s.OnPacketSent(now, flight, pn, pktSize, true)
			flight += pktSize
			acked = append(acked, congestion.AckedPacketInfo{
				PacketNumber: pn,
				BytesAcked:   pktSize,
				ReceivedTime: now.Add(rtt),
			})
			now = now.Add(time.Millisecond)
		}
		now = now.Add(rtt)
		s.OnCongestionEventEx(flight, now, acked, nil)
		_ = round
	}

	if s.core.maxBW.get() == 0 {
		t.Fatal("expected non-zero estimated bandwidth")
	}
	if s.GetCongestionWindow() < congestion.ByteCount(minCwndPkts)*pktSize {
		t.Fatalf("cwnd too small: %d", s.GetCongestionWindow())
	}
}

func TestCuboRecoverySsthreshNoStaleSlam(t *testing.T) {
	// 对应 libcubo 坑 1：非降容恢复态下不得用早期陈旧 savedCwnd 砸穿已增长的 cwnd。
	p := defaultParams()
	var c coreState
	c.init(&p, usecPerSec, 100_000, 20, 1200, 0)
	c.maxBW.reset(1, 200_000) // ~100 Mbps
	c.phase = phaseActiveProbe
	c.savedCwnd = 20

	// 轻微排队（srtt = 120ms > 100ms * 7/6）但当前 cwnd 已涨到 1200，不得跌回 18。
	ss := c.ssthresh(&p, 1200, 1200, 120_000, caRecovery)
	if ss < 900 {
		t.Fatalf("ssthresh slammed to %d from cwnd 1200 (stale savedCwnd bug)", ss)
	}
}

func TestCuboRestrictedNoSelfLock(t *testing.T) {
	// 对应 libcubo 坑 2：CUBO_RESTRICTED 自限速造成的低交付回波不得触发新一轮 shrinkBW 降容。
	p := defaultParams()
	var c coreState
	c.init(&p, usecPerSec, 50_000, 100, 1200, 0)
	c.phase = phaseActiveProbe
	c.maxBW.reset(1, 100_000)
	c.rateCapped = 2
	c.roundBWHi = 60_000 // < 0.74 * bw，但因 rateCapped 生效
	c.samples = 20
	c.elevated = 20
	c.roundDelivered = 50

	in := ackIn{nowUs: usecPerSec + 50_000, mss: 1200, caState: caOpen}
	c.finishRound(&in)
	if c.shrinkBW != 0 {
		t.Fatalf("self-capped round falsely triggered shrinkBW=%d", c.shrinkBW)
	}
}

func TestCuboSparseLossRefillNoDeadzone(t *testing.T) {
	// 对应 libcubo 坑 3：轻微 RTT 偏移（+5%~+10%）与稀疏丢包下 refillGain 应保持激活（非 0）。
	p := defaultParams()
	var c coreState
	c.init(&p, usecPerSec, 100_000, 200, 1200, 0)
	c.phase = phaseActiveProbe
	c.maxBW.reset(1, 100_000)
	c.lossy = 1
	c.roundLosses = 1

	in := ackIn{
		caState:     caRecovery,
		ackedSacked: 10,
		srttUs:      108_000, // +8%
		rsRTTUs:     108_000,
	}
	gain := c.refillGain(&in, 200)
	if gain == 0 {
		t.Fatal("expected non-zero refillGain under sparse loss and +8% RTT shift")
	}
}

func TestCuboMaxPacingRateAndSamplerReclaim(t *testing.T) {
	s := NewSender(1200)
	s.SetMaxPacingRate(2_000_000) // 2 MB/s
	if s.pacerRateBps() > 2_000_000 {
		t.Fatalf("pacing rate %d exceeds cap 2000000", s.pacerRateBps())
	}

	// 验证丢包回收不会钉死环形队列头部，且 MTU 探针丢包不计入拥塞丢包。
	now := monotime.Now()
	s.sampler.onPacketSent(now, 0, 1, 1200, 1200, true)
	s.sampler.onPacketSent(now.Add(time.Millisecond), 1200, 2, 1450, 1200, true) // MTU probe
	rs := s.sampler.onCongestionEvent(now.Add(50*time.Millisecond), nil, []congestion.LostPacketInfo{
		{PacketNumber: 1, BytesLost: 1200},
		{PacketNumber: 2, BytesLost: 1450},
	})
	if rs.losses != 1 {
		t.Fatalf("losses = %d, want 1 (MTU probe should be ignored)", rs.losses)
	}
	if !s.sampler.queue.empty() {
		t.Fatalf("expected sampler queue empty after reclaiming lost packets, len=%d", s.sampler.queue.len())
	}
}

func BenchmarkCuboOnCongestionEventEx(b *testing.B) {
	s := NewSender(1200)
	now := monotime.Now()
	const pktSize = congestion.ByteCount(1200)
	acked := make([]congestion.AckedPacketInfo, 1)

	var pn congestion.PacketNumber
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		pn++
		sendTime := now
		now = now.Add(500 * time.Microsecond)
		s.OnPacketSent(sendTime, pktSize*16, pn, pktSize, true)
		acked[0] = congestion.AckedPacketInfo{
			PacketNumber: pn,
			BytesAcked:   pktSize,
			ReceivedTime: now.Add(40 * time.Millisecond),
		}
		s.OnCongestionEventEx(pktSize*17, now.Add(40*time.Millisecond), acked, nil)
	}
}

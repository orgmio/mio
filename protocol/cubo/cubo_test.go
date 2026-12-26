package cubo

import (
	"testing"
	"time"

	"github.com/apernet/quic-go/congestion"
	"github.com/apernet/quic-go/monotime"
)

func TestMinmaxWindow(t *testing.T) {
	var c coreState
	c.remember(100)
	c.remember(90)
	for range 14 {
		c.remember(80)
	}
	if c.bw != 100 {
		t.Fatal(c.bw)
	}
	c.remember(70)
	if c.bw != 90 {
		t.Fatal(c.bw)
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

	if s.core.bw == 0 {
		t.Fatal("expected non-zero estimated bandwidth")
	}
	if s.GetCongestionWindow() < congestion.ByteCount(minCwndPkts)*pktSize {
		t.Fatalf("cwnd too small: %d", s.GetCongestionWindow())
	}
}

func TestCuboRecoverySsthreshNoStaleSlam(t *testing.T) {
	c := coreState{phase: phaseActiveProbe, step: 1, rtt: 100000, savedCwnd: 20}
	out := c.output(&ackIn{state: caRecovery, cwnd: 1200, srtt: 120000, mss: 1200}, 1067, 200000, false)
	if out.cwnd < 1200 || out.ssthresh != 0 {
		t.Fatalf("恢复时窗口异常 %+v", out)
	}
}

func TestCuboRestrictedNoSelfLock(t *testing.T) {
	c := coreState{bw: 100000, refresh: true, round: round{peak: 60000, echo: true, delivered: 50, high: 50, measured: 50}}
	c.finish(&ackIn{})
	if c.suspect != 0 || c.bw != 100000 {
		t.Fatalf("自限速触发降容 %+v", c)
	}
}

func TestCuboSparseLossRefillNoDeadzone(t *testing.T) {
	c := coreState{phase: phaseActiveProbe, step: 1, rtt: 100000, bw: 100000}
	a := ackIn{state: caRecovery, acked: 10, rtt: 108000, interval: 108000, mss: 1200, bytes: 12000, sample: 10, sampleLost: 1, lost: 1, pace: 6400000}
	if got := c.sampleRate(&a, nil); got != deliveryRate(13200, 108000) {
		t.Fatal(got)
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
	s.sampler.onPacketSent(now, 0, 1, 1200, 1200)
	s.sampler.onPacketSent(now.Add(time.Millisecond), 1200, 2, 1450, 1200) // MTU probe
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

func TestSampleLossWindow(t *testing.T) {
	r := newRateSampler()
	r.lost = u32Max
	now := monotime.Now()
	for pn := congestion.PacketNumber(1); pn <= 3; pn++ {
		r.onPacketSent(now, 1200, pn, 1200, 1200)
	}
	r.onCongestionEvent(now.Add(time.Millisecond), nil, []congestion.LostPacketInfo{{PacketNumber: 1}})
	rs := r.onCongestionEvent(now.Add(2*time.Millisecond), []congestion.AckedPacketInfo{{PacketNumber: 3}}, []congestion.LostPacketInfo{{PacketNumber: 2}})
	if rs.losses != 1 || rs.sampleLost != 2 {
		t.Fatalf("本次丢包 %d，区间丢包 %d", rs.losses, rs.sampleLost)
	}
}

func TestCuboRoundBoundary(t *testing.T) {
	c := coreState{step: 1, next: u32Max, rtt: 100000, round: round{peak: 1000, delivered: 5}}
	a := ackIn{now: 100000, prior: 0, delivered: 2, acked: 2, lost: 1, mss: 1200, cwnd: 32}
	c.onAck(&a)
	if c.bw != 1000 || c.delivered != 2 || c.lost != 1 || c.next != 2 {
		t.Fatalf("交付序号回绕后轮次错误 %+v", c)
	}
}

func TestCuboQuicGoCallbacksNoDoubleCount(t *testing.T) {
	s := NewSender(1200)
	base := monotime.Now()
	const rtt = 50 * time.Millisecond
	const pkt = congestion.ByteCount(1200)

	// 先建立基准 RTT 与非零 refreshed 时间戳，复现真实 quic-go 回调顺序（含本包后的 bytesInFlight）。
	s.OnPacketSent(base, pkt, 1, pkt, true)
	t1 := base.Add(rtt)
	s.OnPacketAcked(1, pkt, pkt, t1)
	s.OnCongestionEventEx(pkt, t1, []congestion.AckedPacketInfo{{PacketNumber: 1, BytesAcked: pkt}}, nil)

	// 发送 4 个包：2 号丢包，3..5 号确认；按 quic-go 顺序先触发旧回调再触发 OnCongestionEventEx。
	tSend := base.Add(2 * time.Second)
	for pn := congestion.PacketNumber(2); pn <= 5; pn++ {
		s.OnPacketSent(tSend, congestion.ByteCount(pn-1)*pkt, pn, pkt, true)
	}
	t2 := tSend.Add(rtt)
	s.OnCongestionEvent(2, pkt, 4*pkt)
	acked := make([]congestion.AckedPacketInfo, 0, 3)
	for pn := congestion.PacketNumber(3); pn <= 5; pn++ {
		s.OnPacketAcked(pn, pkt, 4*pkt, t2)
		acked = append(acked, congestion.AckedPacketInfo{PacketNumber: pn, BytesAcked: pkt})
	}
	s.OnCongestionEventEx(4*pkt, t2, acked, []congestion.LostPacketInfo{{PacketNumber: 2, BytesLost: pkt}})

	st := s.Stats()
	if st.Acked != 4 || st.Lost != 1 {
		t.Fatalf("统计异常 acked=%d lost=%d，期望 4/1", st.Acked, st.Lost)
	}
	if s.core.measured != s.core.delivered {
		t.Fatalf("测得包数与交付包数不一致 measured=%d delivered=%d", s.core.measured, s.core.delivered)
	}
	if s.core.phase == phaseRefRTT {
		t.Fatal("旧丢包回调误触发 phaseRefRTT")
	}
}

func TestCuboIdleRestartWithPostAddInFlight(t *testing.T) {
	s := NewSender(1200)
	base := monotime.Now()
	const rtt = 50 * time.Millisecond
	const pkt = congestion.ByteCount(1200)

	// 首次发送（模拟 quic-go 先加 bytes 再回调 OnPacketSent）。
	s.OnPacketSent(base, pkt, 1, pkt, true)
	t1 := base.Add(rtt)
	s.OnCongestionEventEx(pkt, t1, []congestion.AckedPacketInfo{{PacketNumber: 1, BytesAcked: pkt}}, nil)

	// 空闲 5 秒后再起发首包，bytesInFlight == pkt 应被识别为空闲起发。
	tIdle := t1.Add(5 * time.Second)
	s.OnPacketSent(tIdle, pkt, 2, pkt, true)
	if !s.sampler.isAppLimited {
		t.Fatal("空闲后首包未标记 appLimited")
	}
	if s.sampler.deliveredTime != tIdle || s.sampler.firstSentTime != tIdle {
		t.Fatal("空闲后首包未重置采样器基准时间")
	}
	t2 := tIdle.Add(rtt)
	rs := s.sampler.onCongestionEvent(t2, []congestion.AckedPacketInfo{{PacketNumber: 2, BytesAcked: pkt}}, nil)
	if !rs.idle {
		t.Fatal("空闲后首包确认未标记 idle")
	}
	if rs.intervalUs > int32((2 * rtt).Microseconds()) {
		t.Fatalf("空闲时间混入采样间隔 intervalUs=%d", rs.intervalUs)
	}
}

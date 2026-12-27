package cubo

import (
	"testing"
	"time"

	"github.com/apernet/quic-go/congestion"
	"github.com/apernet/quic-go/monotime"
)

func TestStartupDemand(t *testing.T) {
	c := coreState{phase: phaseCruise, step: 1, rtt: 100000, bw: 10000, stall: 3}
	a := ackIn{state: caOpen, srtt: c.rtt, acked: 1, mss: 1250, cwnd: 64}
	c.round = round{delivered: 10, lost: 1}
	c.finish(&a)
	if c.restart {
		t.Fatal("丢包降速不能重启")
	}
	c.round = round{delivered: 10, pressure: 2}
	c.finish(&a)
	if c.restart {
		t.Fatal("连续满载不能重启")
	}
	c.round = round{delivered: 10}
	c.finish(&a)
	a.pressure, a.delivered = 1, 1
	c.onAck(&a)
	if !c.restart || c.phase == phaseFastStart {
		t.Fatal("单次突发不应触发快速启动")
	}
	a.delivered++
	c.onAck(&a)
	if c.phase != phaseFastStart || c.restart || c.stall != 0 {
		t.Fatalf("低负载后未重新起速 %+v", c)
	}
}

func TestStartupExit(t *testing.T) {
	c := coreState{rtt: 100000, step: 1}
	a := ackIn{srtt: c.rtt, flight: 400, state: caRecovery}
	tick := func(raw uint32) {
		c.round = round{delivered: 100, lost: 15, raw: raw, peak: raw, measured: 100, aboveLow: true, pressure: 2}
		c.finish(&a)
		c.decide(&a, 100, true, false, raw, c.bw, false, false)
	}
	for _, raw := range []uint32{100, 104, 109, 110, 114, 119} {
		tick(raw)
		if c.phase != phaseFastStart {
			t.Fatal("丢包或累计增长达到 10% 时提前退出")
		}
	}
	tick(120)
	if c.phase != phaseDrain {
		t.Fatal("连续三轮增长不足未排空")
	}
	c = coreState{rtt: 100000, step: 1}
	c.prev = feedback{severe: true}
	c.decide(&a, 100, true, false, 100, 100, false, false)
	if c.phase != phaseDrain || !c.slow {
		t.Fatal("严重拥塞未在轮末进入慢排空")
	}
}

func TestStartupLimits(t *testing.T) {
	c := coreState{rtt: 100000, step: 1}
	a := ackIn{state: caOpen, srtt: c.rtt, cwnd: 100, pace: 1000000, mss: 1200}
	a.limit, a.clamp = 500000, 80
	if out := c.output(&a, 200, 100000, false); out.cwnd != a.clamp || out.pace != a.limit {
		t.Fatalf("未遵守显式上限 %+v", out)
	}
}

func TestStartupIdleAndTimeout(t *testing.T) {
	s := NewSender(1250)
	s.core.phase, s.core.rtt, s.core.bw = phaseCruise, 100000, 10000
	now := monotime.Now()
	s.pacer.lastSent = now
	s.OnPacketSent(now.Add(time.Millisecond), 1250, 1, 1250, true)
	if s.core.restart {
		t.Fatal("短暂停顿误判为空闲")
	}
	s.OnPacketSent(now.Add(time.Second), 1250, 2, 1250, true)
	if !s.core.restart {
		t.Fatal("空闲后未获得重启资格")
	}
	s.core.phase = phaseFastStart
	s.OnRetransmissionTimeout(true)
	if s.cwnd != minCwndPkts || s.core.restart {
		t.Fatal("超时未收缩窗口或清除重启资格")
	}
	s.OnPacketSent(now.Add(2*time.Second), 1250, 3, 1250, true)
	s.OnCongestionEventEx(1250, now.Add(2100*time.Millisecond), []congestion.AckedPacketInfo{{PacketNumber: 3, BytesAcked: 1250}}, nil)
	if s.InSlowStart() || s.core.restart {
		t.Fatal("超时恢复后误重启")
	}
}

func TestStartupCannotRestartItself(t *testing.T) {
	c := coreState{rtt: 160000, step: 1, stall: 2, baseline: 100, next: 10}
	c.round = round{delivered: 1}
	c.finish(&ackIn{srtt: c.rtt})
	if c.restart {
		t.Fatal("启动期间获得重启资格")
	}
	c.restart = true
	c.onAck(&ackIn{acked: 1, pressure: 2, srtt: c.rtt, rtt: c.rtt, mss: 1250, cwnd: 64})
	if c.stall != 2 || c.baseline != 100 {
		t.Fatal("快速启动重置了自身的退出计数")
	}
}

func TestStartupPressureSpacing(t *testing.T) {
	s := NewSender(1250)
	s.core.rtt = 160000
	start := monotime.Now()
	for i, delta := range []time.Duration{0, time.Millisecond, 19 * time.Millisecond, 20 * time.Millisecond} {
		s.OnPacketSent(start.Add(delta), s.GetCongestionWindow(), congestion.PacketNumber(i+1), 1250, true)
		if s.pressure != 1 && i < 3 || i == 3 && s.pressure != 2 {
			t.Fatalf("发送压力计数错误 %v %d", delta, s.pressure)
		}
	}
}

func TestStartupQueueBudget(t *testing.T) {
	for _, tc := range []struct{ base, want uint32 }{
		{80000, 800},
		{160000, 1600},
		{300000, 2720},
	} {
		c := coreState{
			phase: phaseFastStart,
			rtt:   tc.base,
			start: startup{delivery: 156250, ceiling: 10000000},
		}
		a := ackIn{mss: 1250, srtt: tc.base, cwnd: 10000}
		out := c.output(&a, 2500, 156250, false)
		if out.cwnd != tc.want || out.pace != c.start.ceiling {
			t.Fatalf("基准 RTT %d，窗口或速率错误 %+v", tc.base, out)
		}
	}
}

func TestStartupSmallRequest(t *testing.T) {
	c := coreState{phase: phaseFastStart, rtt: 160000, step: 1}
	a := ackIn{state: caOpen, srtt: c.rtt, mss: 1250, cwnd: 32, pace: 5000000, limited: true}
	if out := c.output(&a, 1, 100, false); out.pace != 875000 {
		t.Fatalf("小请求后启动速率错误 %+v", out)
	}
	a.limit = 400000
	if out := c.output(&a, 1, 100, false); out.pace != a.limit {
		t.Fatalf("启动超过限速 %+v", out)
	}
	a.srtt = 200000
	if out := c.output(&a, 1, 100, false); out.pace >= a.limit {
		t.Fatalf("排队期间仍保留启动速率 %+v", out)
	}
}

func TestStartupDrainExit(t *testing.T) {
	c := coreState{phase: phaseDrain, rtt: 160000, prev: feedback{shallow: true}}
	a := ackIn{state: caRecovery, acked: 1, flight: 95, rtt: 160000, srtt: 205000, cwnd: 400}
	tick := func() { c.decide(&a, 100, true, false, 0, 1000, false, false) }
	tick()
	if c.phase != phaseDrain || c.output(&a, 100, 1000, false).cwnd != 150 {
		t.Fatal("延迟仍高时提前退出排空或恢复旧窗口")
	}
	a.srtt = c.rtt
	tick()
	if c.phase != phaseCruise {
		t.Fatal("延迟和在途量恢复后未结束排空")
	}
	c.enter(0, phaseDrain, true)
	a.now, a.srtt, a.flight = 240000, 205000, 120
	tick()
	if c.phase != phaseCruise {
		t.Fatal("超过排空时限未退出")
	}
	// 确认降容（DOWN）可提前结束排空。
	c.enter(0, phaseDrain, true)
	c.prev.down = true
	a.now = 10000
	tick()
	if c.phase != phaseCruise {
		t.Fatal("降容未提前退出排空")
	}
}

func TestStartupBrakeExcessAndProbeGuard(t *testing.T) {
	const base = 160000
	// 1. FAST_START 下无排队（即便存在纯随机丢包）不启用 ceiling；
	// 出现连续两拍真实 RTT 抬升且持续超发后按档位限速，持续排队满 1/16 RTT 后轻排空。
	c := coreState{phase: phaseFastStart, rtt: base, step: 1}
	a := ackIn{acked: 1, rtt: base, srtt: base, pace: 60000000, flight: rampFlight, mss: 1250}
	for i := 0; i <= 8; i++ {
		a.now = uint64(i) * 10000
		a.totalBytes = uint64(i) * 400000
		if i > 0 && i%4 == 0 {
			a.lost = 5
		} else {
			a.lost = 0
		}
		c.decide(&a, 1000, false, false, 0, 800000, true, false)
	}
	if c.phase != phaseFastStart || c.start.ceiling != 0 {
		t.Fatalf("无排队或纯随机丢包时误启用限速 %+v", c.start)
	}
	// 在下一个 40ms 短窗末尾前 5ms (< R/16=10ms) 插入首拍 RTT 抬升，
	// 使满窗时满足连续两拍排队（signal=true）但未满 1/16 RTT，先激活限速再触发轻排空。
	a.lost = 0
	a.rtt = base + 5000
	a.now = 115000
	a.totalBytes = 4600000
	c.decide(&a, 1000, false, false, 0, 800000, true, false)
	if c.phase != phaseFastStart || c.start.ceiling != 0 {
		t.Fatalf("单次抖动提前限速或排空 %+v", c.start)
	}
	a.now = 120000
	a.totalBytes = 4800000
	c.decide(&a, 1000, false, false, 0, 800000, true, false)
	if c.phase != phaseFastStart || c.start.ceiling != 62500000 {
		t.Fatalf("连续两拍排队叠加持续超发未按预期限速 phase=%d start=%+v", c.phase, c.start)
	}
	a.now += 10000
	c.decide(&a, 1000, false, false, 0, 800000, true, false)
	if c.phase != phaseDrain || c.slow || c.output(&a, 1000, 800000, true).pace != 37500000 {
		t.Fatalf("未按近期交付速率轻排空 %+v", c)
	}

	// 2. ACTIVE_PROBE 前 3/4 RTT 内不触发 brake()。
	p := coreState{phase: phaseActiveProbe, rtt: base, step: 1, since: 0, baseline: 800000}
	pa := ackIn{now: 110000, acked: 1, rtt: base + 5000, srtt: base, pace: 60000000, flight: rampFlight, mss: 1250}
	p.decide(&pa, 1000, false, false, 800000, 800000, true, false)
	if p.start.sampling {
		t.Fatalf("探测前 3/4 RTT 提前激活制动 %+v", p.start)
	}
	pa.now = 120000
	p.decide(&pa, 1000, false, false, 800000, 800000, true, false)
	if !p.start.sampling {
		t.Fatalf("探测满 3/4 RTT 未激活制动 %+v", p.start)
	}
}

func TestStartupFlightSteps(t *testing.T) {
	for _, tc := range []struct {
		flight  uint32
		ceiling uint64
	}{
		{rampFlight - 1, 0}, {rampFlight, 62500000}, {2 * rampFlight, 61250000}, {3 * rampFlight, 60937500},
	} {
		var s startup
		a := ackIn{acked: 1, rtt: 160000, pace: 60000000, flight: tc.flight}
		s.brake(&a, 160000, phaseFastStart, 0)
		a.now, a.totalBytes = 40000, 1600000
		s.brake(&a, 160000, phaseFastStart, 0)
		// 在第二短窗内连续两拍 RTT 抬升激活 signal（间隔 5ms < R/16）。
		a.rtt = 165000
		a.now, a.totalBytes = 75000, 3000000
		s.brake(&a, 160000, phaseFastStart, 0)
		a.now, a.totalBytes = 80000, 3200000
		s.brake(&a, 160000, phaseFastStart, 0)
		if s.ceiling != tc.ceiling {
			t.Fatalf("在途 %d，速率上限 %d，期望 %d", tc.flight, s.ceiling, tc.ceiling)
		}
	}
}

func TestStartupJitterAndProbe(t *testing.T) {
	// 对齐 libcubo jitter_startup_and_probe：
	// 1) 30-40ms 抖动叠加 1-2% 随机丢包时，FastStart 不应过早退出且均速接近满载；
	// 2) 0ms 抖动对照需保持峰值排队受控。
	type simPkt struct {
		ackUs     uint64
		rttUs     uint32
		sentDeliv uint32
		sentUs    uint64
		lost      bool
	}
	const ringMask = (1 << 16) - 1
	ring := make([]simPkt, 1<<16)

	for _, tc := range []struct {
		name                         string
		mbps, baseMs, jitterMs, loss uint32
		minFSMbps, minAvg, maxPeakMs float64
	}{
		{"0ms-jitter", 300, 115, 0, 0, 200, 250, 120},
		{"30ms-jitter-1pct", 300, 115, 30, 1, 200, 220, 210},
		{"40ms-jitter-2pct", 300, 115, 40, 2, 200, 200, 210},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := coreState{step: 1}
			a := ackIn{mss: 1250, cwnd: initialCwndPackets}
			var head, tail uint32
			seed := uint32(123456789)
			var paceCredit uint64
			pacingRate := initialRate(a.mss, tc.baseMs*1000)
			qPkts := 0.0
			capPerMs := float64(tc.mbps) / 10.0
			var inflight, delivered, srttUs, totalAcked, peakQUs uint32
			var fsExitMbps float64
			inFS := true

			for ms := uint64(0); ms < 6000; ms++ {
				nowUs := ms * 1000
				var ackedNow, lostNow, rttNow, samplePkts, span uint32
				priorDeliv := delivered
				for head != tail && ring[head&ringMask].ackUs <= nowUs {
					idx := head & ringMask
					head++
					if inflight > 0 {
						inflight--
					}
					if ring[idx].lost {
						lostNow++
					} else {
						ackedNow++
						totalAcked++
						delivered++
						rttNow = ring[idx].rttUs
						priorDeliv = ring[idx].sentDeliv
						samplePkts = delivered - priorDeliv
						span = uint32(nowUs - ring[idx].sentUs)
					}
				}
				if ackedNow > 0 || lostNow > 0 {
					if rttNow > 0 {
						if srttUs == 0 {
							srttUs = rttNow
						} else {
							srttUs = (7*srttUs + rttNow) / 8
						}
					}
					a.now = nowUs
					a.rtt = rttNow
					a.srtt = srttUs
					a.delivered = delivered
					a.prior = priorDeliv
					a.acked = ackedNow
					a.lost = lostNow
					a.sample = samplePkts
					a.bytes = uint64(samplePkts) * uint64(a.mss)
					a.totalBytes = uint64(delivered) * uint64(a.mss)
					a.ackSpan, a.sendSpan, a.interval = span, span, span
					a.sampleLost = 0
					a.flight = inflight
					a.pace = pacingRate
					if lostNow > 0 {
						a.state = caRecovery
					} else {
						a.state = caOpen
					}
					out := c.onAck(&a)
					a.cwnd = out.cwnd
					if out.pace > 0 {
						pacingRate = out.pace
					}
					if inFS && c.phase != phaseFastStart {
						inFS = false
						fsExitMbps = float64(max(c.bw, c.peak)) * 0.000512
					}
				}
				if qPkts > capPerMs {
					qPkts -= capPerMs
				} else {
					qPkts = 0
				}
				paceCredit += pacingRate / 1000
				if maxCredit := uint64(a.mss) * 64; paceCredit > maxCredit {
					paceCredit = maxCredit
				}
				toSend := uint32(paceCredit / uint64(a.mss))
				if inflight >= a.cwnd {
					toSend = 0
				} else if toSend > a.cwnd-inflight {
					toSend = a.cwnd - inflight
				}
				paceCredit -= uint64(toSend) * uint64(a.mss)
				for range toSend {
					inflight++
					drop := qPkts+1.0 > 6000.0
					if !drop {
						qPkts += 1.0
					}
					qUs := uint32(qPkts / capPerMs * 1000.0)
					if qUs > peakQUs {
						peakQUs = qUs
					}
					seed = 1664525*seed + 1013904223
					var jUs uint32
					if tc.jitterMs > 0 {
						jUs = (seed >> 16) % (tc.jitterMs*1000 + 1)
					}
					seed = 1664525*seed + 1013904223
					if tc.loss > 0 && (seed>>16)%100 < tc.loss {
						drop = true
					}
					rttUs := tc.baseMs*1000 + qUs + jUs
					ring[tail&ringMask] = simPkt{
						ackUs:     nowUs + uint64(rttUs),
						rttUs:     rttUs,
						sentDeliv: delivered,
						sentUs:    nowUs,
						lost:      drop,
					}
					tail++
				}
			}
			avgMbps := float64(totalAcked) * 10.0 / 6000.0
			if inFS || fsExitMbps < tc.minFSMbps {
				t.Fatalf("FastStart 退出带宽不足: inFS=%v fsExit=%.1f Mbps (期望 >= %.1f)", inFS, fsExitMbps, tc.minFSMbps)
			}
			if avgMbps < tc.minAvg {
				t.Fatalf("6s 均速不足: %.1f Mbps (期望 >= %.1f)", avgMbps, tc.minAvg)
			}
			if peakMs := float64(peakQUs) / 1000.0; peakMs > tc.maxPeakMs {
				t.Fatalf("峰值排队超限: %.1f ms (期望 <= %.1f)", peakMs, tc.maxPeakMs)
			}
		})
	}

	// ActiveProbe 触发 brake() 时 step 仅降 1（1-indexed: 3 -> 2），不归 1。
	c := coreState{step: 1}
	a := ackIn{
		now: 200000, acked: 320, sample: 5120, bytes: 5120 * 1250, mss: 1250,
		rtt: 160000, srtt: 160000, ackSpan: 160000, interval: 160000,
		cwnd: 8000, flight: 2048, pace: 60000000,
	}
	a.delivered += a.acked
	a.totalBytes = uint64(a.delivered) * uint64(a.mss)
	c.onAck(&a)
	a.now += 10000
	a.prior = a.delivered
	a.delivered += a.acked
	a.totalBytes = uint64(a.delivered) * uint64(a.mss)
	c.onAck(&a)

	c.phase = phaseActiveProbe
	c.step = 3
	c.since = a.now - uint64(a.rtt)*3/4
	c.start = startup{}
	c.baseline = c.bw
	for i := range 11 {
		a.now += 10000
		if i >= 9 {
			a.rtt = 165000
		} else {
			a.rtt = 160000
		}
		a.delivered += a.acked
		a.totalBytes = uint64(a.delivered) * uint64(a.mss)
		c.onAck(&a)
	}
	if c.phase != phaseDrain || c.step != 2 {
		t.Fatalf("ActiveProbe 触发 brake 后状态错误: phase=%d step=%d (期望 Drain, step=2)", c.phase, c.step)
	}
}

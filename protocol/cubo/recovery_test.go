package cubo

import "testing"

func TestPolicerRefill(t *testing.T) {
	c := coreState{phase: phaseActiveProbe, step: 1, soft: true, baseline: 100000, rtt: 100000}
	if c.probeGain() != 307 {
		t.Fatal(c.probeGain())
	}
	a := ackIn{now: 200000, flight: 600}
	below := c
	below.decide(&a, 500, false, false, 109999, 109999, false, false)
	if !below.soft || below.phase != phaseDrain {
		t.Fatal("未达目标且有排队时应保留限速并排空")
	}
	c.decide(&a, 500, false, false, 110000, 110000, false, false)
	if c.soft || c.phase != phaseActiveProbe || c.probeGain() != 320 {
		t.Fatal("未恢复探测")
	}
}

func TestRecoveryBurst(t *testing.T) {
	c := coreState{bw: 100000, rtt: 100000}
	a := ackIn{state: caRecovery, rtt: 105000, interval: 105000, acked: 64, sample: 640, bytes: 640 * 1200, mss: 1200, sampleLost: 170, pace: 20000000}
	if got := c.sampleRate(&a, nil); got != deliveryRate(a.bytes, a.interval) {
		t.Fatal(got)
	}
}

func TestRetransmitBudget(t *testing.T) {
	c := coreState{phase: phaseActiveProbe, step: 1, rtt: 100000}
	a := ackIn{state: caRecovery, rtt: 100000, interval: 100000, acked: 100, sample: 100, bytes: 120000, mss: 1200, sampleLost: 1, pace: 1206000}
	if got := c.sampleRate(&a, nil); got != uint32(a.pace/64) {
		t.Fatal(got)
	}
}

func TestRecoveryProbeLimits(t *testing.T) {
	c := coreState{phase: phaseActiveProbe, step: 4, rtt: 100000, bw: 100000, prev: feedback{random: true}}
	a := ackIn{state: caRecovery, srtt: c.rtt, rtt: c.rtt, acked: 1}
	check := func(want uint64) {
		t.Helper()
		probe := a.state == caRecovery && !c.recoveryCongested(&a) && !c.limited && !c.refresh
		if got := c.output(&a, 500, c.bw, probe).pace; got != want {
			t.Fatalf("发送速率 %d，期望 %d", got, want)
		}
	}
	check(100000 * 614 / 4)
	a.limit = 110000 * 64
	check(110000 * 64)
	a.limit = 0
	a.srtt = 126000
	check(100000 * 64)
	a.srtt = c.rtt
	c.prev.persist = true
	check(100000 * 64)
	c.prev.persist = false
	c.prev.severe = true
	check(100000 * 64)
	c.prev.severe = false
	c.phase = phaseDrain
	check(100000 * 210 / 4)
}

// 对齐 libcubo 的逐轮回放，持续处于恢复期，每个 RTT 汇总一次交付。
func TestRecoveryProbe(t *testing.T) {
	for _, phase := range []phase{phaseFastStart, phaseCruise} {
		c := coreState{step: 1, rtt: 100000}
		a := ackIn{rtt: c.rtt, srtt: c.rtt, interval: c.rtt, mss: 1250, cwnd: 1000}
		tick := func(acked, lost uint32) {
			a.now += uint64(a.interval)
			a.prior = a.delivered
			a.delivered += acked
			a.acked, a.sample, a.lost, a.sampleLost = acked, acked, lost, lost
			a.bytes = uint64(acked) * uint64(a.mss)
			a.pace = c.onAck(&a).pace
		}
		tick(800, 0)
		c.phase, a.state = phase, caRecovery
		if phase == phaseFastStart {
			for range 3 {
				tick(760, 40)
			}
			if c.phase != phaseFastStart || a.pace != 156250*startupGain/4 {
				t.Fatalf("非拥塞恢复期未维持快启动，速率 %d", a.pace)
			}
			a.srtt = 126000
			tick(760, 40)
			if c.bw != 156250 || a.pace != 10000000 {
				t.Fatal("拥塞恢复期未停止加速或重传补偿抬高了峰值")
			}
			a.srtt, a.limited = c.rtt, true
			tick(760, 40)
			if a.pace != 10000000 {
				t.Fatal("受限时仍在加速")
			}
			continue
		}
		a.pace = 10000000
		var queue, peak uint32
		first := 0
		for i := 1; i <= 32; i++ {
			queue += uint32(a.pace / 12500)
			served := min(queue, 4000)
			queue -= served
			peak = max(peak, queue)
			a.rtt = 100000 + queue*25
			a.srtt = (7*a.srtt + a.rtt) / 8
			a.flight = queue + served
			tick(served-served/20, served/20)
			if first == 0 && a.acked >= 3600 {
				first = i
			}
		}
		t.Logf("首次达到 90%% 用时 %d RTT，末轮 %.1f Mbps，峰值排队 %d us", first, float64(a.acked)/10, peak*25)
		if first == 0 || first > 10 || a.acked < 3600 || peak > 4000 {
			t.Fatal("持续恢复期扩容不达标")
		}
	}
}

func TestWANRecoveryAndHighRTTProbe(t *testing.T) {
	// 1. 持续恢复期上行（4->40 Mbps，150ms RTT，10% 丢包，40% 无 RTT SACK，5% +20ms 抖动）。
	c := coreState{step: 1, rtt: 150000}
	a := ackIn{rtt: 150000, srtt: 150000, interval: 150000, mss: 1250, cwnd: 120, flight: 60, acked: 60, sample: 60, bytes: 60 * 1250}
	a.now += 150000
	a.delivered = 60
	out := c.onAck(&a)
	c.phase, a.state, out.pace = phaseCruise, caRecovery, 500000
	var queue, steadyAcked uint32
	first := 0
	for r := 1; r <= 20; r++ {
		sent := max(uint32(out.pace*150/1250000), 10)
		served := min(queue+sent, 600)
		queue = queue + sent - served
		totalLost := served / 10
		totalAcked := served - totalLost
		baseRTT := 150000 + queue*250
		a.srtt = (7*a.srtt + baseRTT) / 8
		roundStart := a.delivered
		for k := uint32(0); k < 20; k++ {
			ackK := totalAcked / 20
			if k < totalAcked%20 {
				ackK++
			}
			lostK := totalLost / 20
			if k < totalLost%20 {
				lostK++
			}
			a.now += 7500
			if k < 8 {
				a.rtt = 0
			} else if k == 8 {
				a.rtt = baseRTT + 20000
			} else {
				a.rtt = baseRTT
			}
			a.acked, a.lost = ackK, lostK
			a.sample, a.sampleLost = totalAcked, 0
			a.bytes = uint64(totalAcked) * uint64(a.mss)
			a.interval = 150000
			a.flight = queue + served
			a.pace = out.pace
			a.prior = roundStart
			a.delivered += ackK
			out = c.onAck(&a)
			a.cwnd = out.cwnd
		}
		if first == 0 && totalAcked >= 486 {
			first = r
		}
		if r >= 10 {
			steadyAcked += totalAcked
		}
	}
	t.Logf("弱网恢复期上行(4->40 Mbps, 10%%丢包+SACK+抖动): first90=%d RTT, steadyAvg=%.1f Mbps", first, float64(steadyAcked)/11*10/150)
	if first == 0 || first > 15 || steadyAcked < 11*450 {
		t.Fatalf("弱网恢复期上行爬坡失败 first=%d steadyAvg=%d", first, steadyAcked/11)
	}

	// 2. 高 RTT（200ms，200Mbps）探测期 cwnd 不应被掐窄至 1.16 BDP。
	hc := coreState{phase: phaseActiveProbe, step: 4, rtt: 200000, bw: 390625, baseline: 390625}
	ha := ackIn{mss: 1250, cwnd: 4000, rtt: 200000, srtt: 200000}
	bdp := packets(hc.bw, hc.rtt, ha.mss)
	hout := hc.output(&ha, bdp, hc.bw, false)
	if hout.cwnd < 4*bdp {
		t.Fatalf("高 RTT 探测期 cwnd=%d < 4*bdp(%d)", hout.cwnd, 4*bdp)
	}
}

func TestRoundCompensation(t *testing.T) {
	for _, tc := range []struct {
		raw, sampleLost, want uint32
	}{
		{102000, 0, 110000},
		{102001, 0, 113334},
		{102001, 1, 110000},
	} {
		c := coreState{phase: phaseActiveProbe, rawBase: 100000, prev: feedback{random: true}}
		c.remember(110000)
		c.round = round{delivered: 90, measured: 90, lost: 10, raw: tc.raw, peak: tc.raw}
		c.finish(&ackIn{pace: 120000 * 64, sampleLost: tc.sampleLost})
		if c.bw != tc.want {
			t.Fatalf("原始速率 %d，区间丢包 %d，带宽 %d，期望 %d", tc.raw, tc.sampleLost, c.bw, tc.want)
		}
	}
}

func TestProbeBackoff(t *testing.T) {
	c := coreState{step: 1, rtt: 100000, bw: 100000}
	c.enter(0, phaseCruise, false)
	a := ackIn{flight: 120}
	advance := func(delta uint32, bw uint32, want phase) {
		t.Helper()
		a.now += uint64(delta)
		c.decide(&a, 100, false, false, bw, bw, false, false)
		if c.phase != want {
			t.Fatalf("时间 %d，阶段 %d，期望 %d", a.now, c.phase, want)
		}
	}
	for _, wait := range []uint32{1, 2, 3, 4, 4} {
		advance(wait*c.rtt-1, c.bw, phaseCruise)
		advance(1, c.bw, phaseActiveProbe)
		advance(149999, c.bw, phaseActiveProbe)
		advance(1, c.bw, phaseDrain)
		advance(c.rtt, c.bw, phaseCruise)
	}
	advance(4*c.rtt, c.bw, phaseActiveProbe)
	advance(100000, 116250, phaseActiveProbe)
	if c.step != 2 || c.backoff != 0 {
		t.Fatalf("成功探测后档位 %d，退避 %d", c.step, c.backoff)
	}
}

// 仅回放核心状态机从低速巡航开始的逐轮反馈，逐包起速由 TestMultiplexedSpeedtestRamp 检查。
func TestCoreSpeedtestRamp(t *testing.T) {
	c := coreState{step: 1, rtt: 160000, bw: 9765, phase: phaseCruise, backoff: 3}
	a := ackIn{rtt: 160000, srtt: 160000, interval: 160000, mss: 1250, cwnd: 200}
	a.pace = uint64(c.bw) * 64
	// 先模拟一次应用受限，确认清零 backoff 后从 5 Mbps 快速爬到 380 Mbps（380M@160ms = 6080 pkts/RTT）。
	a.limited = true
	a.now += 160000
	c.onAck(&a)
	a.limited = false
	var queue uint32
	first90 := 0
	for r := 1; r <= 12; r++ {
		sent := max(uint32(a.pace*160/1250000), 10)
		served := min(queue+sent, 6080)
		queue = queue + sent - served
		lost := served / 50 // 2% 随机丢包
		acked := served - lost
		a.now += 160000
		a.rtt = 160000 + queue*26
		a.srtt = (7*a.srtt + a.rtt) / 8
		a.prior = a.delivered
		a.delivered += acked
		a.acked, a.sample, a.lost, a.sampleLost = acked, acked, lost, lost
		a.bytes = uint64(acked) * uint64(a.mss)
		a.flight = queue + served
		out := c.onAck(&a)
		a.pace = out.pace
		a.cwnd = out.cwnd
		if first90 == 0 && acked >= 5360 { // >= 90% of 380*0.98
			first90 = r
		}
	}
	t.Logf("复用长连接 5->380 Mbps (160ms, 2%%丢包): first90=%d RTT (%.2fs)", first90, float64(first90)*0.16)
	if first90 == 0 || first90 > 9 {
		t.Fatalf("复用长连接起速过慢 first90=%d RTT", first90)
	}
}

func TestProbeOverflow(t *testing.T) {
	c := coreState{phase: phaseActiveProbe, step: 1, baseline: 100000,
		round: round{raw: 98000, lost: 50, measured: 50, delivered: 50}}
	if got := c.probeGain(); got != 320 {
		t.Fatalf("溢出时探测增益 %d", got)
	}
	c.raw--
	if got := c.probeGain(); got != 574 {
		t.Fatalf("随机丢包时探测增益 %d", got)
	}
}

func TestFlatRTTOverflowLightDrain(t *testing.T) {
	// 1. 交付明显增长或低随机丢包（~3%）不应误判溢出。
	grow := coreState{phase: phaseFastStart, step: 1, rtt: 100000, bw: 250000, next: 0}
	ga := ackIn{
		now: 200000, rtt: 100000, srtt: 100000, ackSpan: 100000, interval: 100000, mss: 1250,
		delivered: 2600, prior: 0, acked: 2600, sample: 2600, lost: 80, sampleLost: 80,
		bytes: 2600 * 1250, pace: 500000 * 64 * 2, flight: 3200, cwnd: 4000,
	}
	grow.onAck(&ga)
	if grow.phase != phaseFastStart {
		t.Fatalf("起速增长期间低随机丢包误触发溢出 phase=%d", grow.phase)
	}

	// 2. 平直 RTT 撞顶（raw≈bw）、探测丢包超 8% 且在途 > 1.1 BDP 时，应直接触发轻排空。
	c := coreState{phase: phaseActiveProbe, step: 2, rtt: 100000, bw: 507812, next: 0}
	a := ackIn{
		now: 200000, rtt: 100000, srtt: 100000, ackSpan: 100000, interval: 100000, mss: 1250,
		delivered: 2600, prior: 0, acked: 2600, sample: 2600, lost: 400, sampleLost: 400,
		bytes: 2600 * 1250, pace: 507812 * 64 * 2, flight: 3200, cwnd: 4000,
	}
	out := c.onAck(&a)
	if c.phase != phaseDrain || c.slow || c.start.delivery == 0 {
		t.Fatalf("平直 RTT 探测溢出未进轻排空 phase=%d slow=%v delivery=%d", c.phase, c.slow, c.start.delivery)
	}
	wantPace := uint64(c.start.delivery) * 240 / 4
	if out.pace != wantPace {
		t.Fatalf("轻排空速率=%d，期望 %d", out.pace, wantPace)
	}
}

func TestCruisePersistAndRefRTTRefresh(t *testing.T) {
	c := coreState{phase: phaseCruise, step: 1, rtt: 100000, bw: 100000, since: 0, prev: feedback{persist: true}}
	a := ackIn{now: 200000, rtt: 130000, srtt: 130000, acked: 1, mss: 1250, cwnd: 200}
	c.decide(&a, 100, true, false, 100000, 100000, false, false)
	if c.phase != phaseDrain {
		t.Fatalf("巡航持续高排队未主动排空 phase=%d", c.phase)
	}

	r := coreState{phase: phaseRefRTT, step: 1, rtt: 100000, bw: 100000, since: 50_000_000, refreshed: 0, tried: true}
	ra := ackIn{now: 50_300_000, rtt: 120000, srtt: 120000, acked: 1, mss: 1250, cwnd: 200}
	r.decide(&ra, 100, false, false, 100000, 100000, false, false)
	if r.phase != phaseCruise || r.refreshed != ra.now || r.tried {
		t.Fatalf("REF_RTT 未刷新时间戳 phase=%d refreshed=%d tried=%v", r.phase, r.refreshed, r.tried)
	}
}

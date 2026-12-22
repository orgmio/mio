package cubo

import "testing"

func TestPolicerRefill(t *testing.T) {
	c := coreState{phase: phaseActiveProbe, step: 1, soft: true, baseline: 100000, rtt: 100000}
	if c.probeGain() != 294 {
		t.Fatal(c.probeGain())
	}
	a := ackIn{now: 200000}
	below := c
	below.decide(&a, 500, false, false, 109999, 109999, false)
	if !below.soft || below.phase != phaseDrain {
		t.Fatal("未达目标时应保留限速并排空")
	}
	c.decide(&a, 500, false, false, 110000, 110000, false)
	if c.soft || c.phase != phaseActiveProbe || c.probeGain() != 320 {
		t.Fatal("未恢复探测")
	}
}

func TestRecoveryBurst(t *testing.T) {
	c := coreState{bw: 100000, rtt: 100000}
	a := ackIn{state: caRecovery, rtt: 105000, interval: 105000, acked: 64, sample: 640, bytes: 640 * 1200, mss: 1200, sampleLost: 170, pace: 20000000}
	if got := c.sampleRate(&a); got != deliveryRate(a.bytes, a.interval) {
		t.Fatal(got)
	}
}

func TestRetransmitBudget(t *testing.T) {
	c := coreState{phase: phaseActiveProbe, step: 1, rtt: 100000}
	a := ackIn{state: caRecovery, rtt: 100000, interval: 100000, acked: 100, sample: 100, bytes: 120000, mss: 1200, sampleLost: 1, pace: 1206000}
	if got := c.sampleRate(&a); got != uint32(a.pace/64) {
		t.Fatal(got)
	}
}

func TestRecoveryProbeLimits(t *testing.T) {
	c := coreState{phase: phaseActiveProbe, step: 4, rtt: 100000, bw: 100000, prev: feedback{random: true}}
	a := ackIn{state: caRecovery, srtt: c.rtt, rtt: c.rtt, acked: 1}
	check := func(want uint64) {
		t.Helper()
		if got := c.output(&a, 500, c.bw, c.recoveryProbe(&a)).pace; got != want {
			t.Fatalf("发送速率 %d，期望 %d", got, want)
		}
	}
	check(125000 * 64)
	a.limit = 110000 * 64
	check(110000 * 64)
	a.limit = 0
	c.aboveLow = true
	check(100000 * 64)
	c.aboveLow = false
	a.srtt = 120000
	check(100000 * 64)
	a.srtt = c.rtt
	c.prev.random = false
	check(100000 * 64)
	c.prev.random = true
	c.measured, c.delivered, c.lost = 85, 85, 15
	check(100000 * 64)
	c.phase = phaseDrain
	check(100000 * 205 / 4)
}

// 对齐 libcubo 的逐轮回放，持续处于恢复期，每个 RTT 汇总一次交付。
func TestRecoveryProbe(t *testing.T) {
	for _, phase := range []phase{phaseFastStart, phaseCruise} {
		c := coreState{step: 1, rtt: 100000}
		a := ackIn{rtt: c.rtt, srtt: c.rtt, interval: c.rtt, mss: 1250, cwnd: 1000}
		tick := func(acked, lost uint32) {
			a.now += a.interval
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
			if c.phase != phaseFastStart || a.pace != 12500000 {
				t.Fatalf("启动停滞后未探测，速率 %d", a.pace)
			}
			a.rtt = 105000
			tick(760, 40)
			if c.bw != 156250 || a.pace != 10000000 {
				t.Fatal("排队后未停止探测或重传补偿抬高了峰值")
			}
			a.rtt, a.limited = c.rtt, true
			tick(760, 40)
			if a.pace != 10000000 {
				t.Fatal("接收窗口受限时仍在加速")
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
			if c.step != 1 || a.pace > uint64(max(c.bw, c.peak))*80 {
				t.Fatal("恢复期探测超过首档")
			}
			if first == 0 && a.acked >= 3600 {
				first = i
			}
		}
		t.Logf("首次达到 90%% 用时 %d RTT，末轮 %.1f Mbps，峰值排队 %d us", first, float64(a.acked)/10, peak*25)
		if first == 0 || a.acked < 3600 || peak > 2000 {
			t.Fatal("持续恢复期扩容不达标")
		}
	}
}

package cubo

import "testing"

func TestPolicerRefill(t *testing.T) {
	c := coreState{phase: phaseActiveProbe, step: 1, soft: true, baseline: 100000, rtt: 100000}
	if c.probeGain() != 294 {
		t.Fatal(c.probeGain())
	}
	a := ackIn{now: 200000}
	below := c
	below.decide(&a, 500, false, false, 109999, 109999)
	if !below.soft || below.phase != phaseDrain {
		t.Fatal("未达目标时应保留限速并排空")
	}
	c.decide(&a, 500, false, false, 110000, 110000)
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

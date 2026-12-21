package cubo

import "testing"

func TestPolicerRefill(t *testing.T) {
	c := coreState{phase: phaseActiveProbe, minRTTUs: 100000, policer: true, lossy: 2, baseRate: 100000}
	in := ackIn{caState: caRecovery, ackedSacked: 1, srttUs: 100000, rsRTTUs: 100000}
	for _, step := range []struct {
		bw, gain   uint32
		restricted bool
	}{
		{98000, 0, false}, {97999, 0, true}, {97999, 320, false}, {99000, 320, false}, {100000, 0, false},
	} {
		c.maxBW.reset(1, step.bw)
		c.flags &^= flagRestricted
		if step.restricted {
			c.flags |= flagRestricted
		}
		if got := c.refillGain(&in, 500); got != step.gain {
			t.Fatalf("bw=%d restricted=%t gain=%d want %d", step.bw, step.restricted, got, step.gain)
		}
	}
}

func TestRecoveryBurst(t *testing.T) {
	c := coreState{phase: phaseActiveProbe, minRTTUs: 100000, lossy: 1, roundDelivered: 64, roundLosses: 17, roundBWHi: 100000}
	c.maxBW.reset(1, 100000)
	in := ackIn{caState: caRecovery, srttUs: 105000, cwnd: 100, mss: 1200}
	burst := c
	burst.finishRound(&in)
	if burst.policer {
		t.Fatal("恢复突发误判为限速")
	}
	in.srttUs++
	c.finishRound(&in)
	if !c.policer || c.baseRate != 100000 {
		t.Fatalf("限速状态 %t，参考速率 %d", c.policer, c.baseRate)
	}
}

func TestRetransmitBudget(t *testing.T) {
	c := coreState{phase: phaseActiveProbe, roundCnt: 3, minRTTUs: 100000, lossy: 1, roundDelivered: 100, roundLosses: 1, roundBWHi: 99000, samples: 1, caStatePrev: caRecovery, flags: flagWait}
	c.maxBW.reset(0, 100000)
	in := ackIn{caState: caRecovery, srttUs: 100000, mss: 1200}
	c.finishRound(&in)
	if got := c.maxBW.runningMax(bwWinRounds, 11, 95000); got != 99990 {
		t.Fatalf("重传补偿后的带宽 %d，预期 99990", got)
	}
}

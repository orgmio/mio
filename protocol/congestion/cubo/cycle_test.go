package cubo

import "testing"

func TestProbeFeedbackAndLoss(t *testing.T) {
	c, p, in := newTestCore(100000)
	c.phase = phaseActiveProbe
	in.cwnd = 250
	in.rsIntervalUs = 100000
	in.rsDelivered, in.delivered, in.ackedSacked = 100, 100, 10
	in.packetsInFlight = 90
	var out ackOut
	c.onAck(&p, &in, &out)
	if !c.probeActive || out.pacingRate != 1200000*333/256 {
		t.Fatalf("initial pacing %d", out.pacingRate)
	}
	in.nowUs += 50000
	in.rsRTTUs = 128000
	in.rsDelivered = 130
	in.delivered += 10
	c.onAck(&p, &in, &out)
	if !c.probeActive || c.probeOK || c.minRTTUs != 100000 {
		t.Fatal("late ACK validated or aborted the probe")
	}
	in.rsRTTUs = 100000
	for i, packets := range []uint32{130, 182, 273} {
		in.nowUs = c.phaseStartUs + 100000
		in.priorDelivered = in.delivered
		in.delivered += 10
		in.rsDelivered = packets
		c.onAck(&p, &in, &out)
		if c.probeActive || c.step != min(uint32(i+1), 2) {
			t.Fatalf("probe %d: step %d", i, c.step)
		}
		in.nowUs += 1000 // Next ACK, well before another RTT.
		in.priorDelivered = in.delivered
		in.delivered += 10
		c.onAck(&p, &in, &out)
		want := []uint64{358, 384, 384}[i]
		if !c.probeActive || c.probeOK || c.probeDelivered != in.delivered || out.pacingRate != c.bwBps()*want/256 {
			t.Fatalf("probe %d: pace %d", i, out.pacingRate)
		}
	}
	in.rsLosses = 1
	c.onAck(&p, &in, &out)
	if c.probeActive || c.step != 0 {
		t.Fatal("loss did not stop escalation")
	}
}

func TestRefRTTAppLimitedAndRecovery(t *testing.T) {
	for _, abort := range []bool{false, true} {
		c, p, in := newTestCore(100000)
		c.phase = phaseActiveProbe
		c.hasRTT, c.minRTTUs = true, 100000
		c.maxBW.reset(0, 18750)
		in.cwnd, in.packetsInFlight = 180, 160
		in.nowUs += 15000000
		var out ackOut
		c.onAck(&p, &in, &out)
		if !c.skim || out.cwnd <= 4 {
			t.Fatal("expected a light drain first")
		}
		in.nowUs += 100000
		c.onAck(&p, &in, &out)
		in.nowUs += 15000000
		c.onAck(&p, &in, &out)
		if c.phase != phaseRefRTT || out.cwnd != 4 {
			t.Fatal("missing fallback")
		}
		// Sender marks its own measurement interval as application limited.
		in.cwnd, in.packetsInFlight = 4, 3
		in.isAppLimited = true
		in.nowUs += 10000
		in.delivered, in.ackedSacked = 50, 1
		c.onAck(&p, &in, &out)
		if !c.refDrained || !c.measuring {
			t.Fatal("self-imposed limit aborted measurement")
		}
		in.nowUs += 100000
		in.delivered++
		in.priorDelivered = 50
		if abort {
			in.caState = caRecovery
			in.rsLosses = 1
		}
		c.onAck(&p, &in, &out)
		if c.phase != phaseActiveProbe || c.measuring {
			t.Fatal("failed to exit measurement")
		}
		if abort && out.cwnd > 4 {
			t.Fatal("restored stale window on loss")
		}
		if !abort && (out.cwnd < 180 || c.minRTTStampMs != nowMs(in.nowUs)) {
			t.Fatal("missing RTT refresh or window restore")
		}
	}
}

func TestIndependentRTTObservations(t *testing.T) {
	c, p, in := newTestCore(100000)
	c.hasRTT, c.minRTTUs = true, 100000
	c.phase = phaseActiveProbe
	c.maxBW.reset(0, 18750)
	in.ackedSacked = 1
	var out ackOut
	for i, rtt := range []int32{120000, 121000, 120000} {
		c.onTxStart(&p, true, 0, 0)
		in.rsRTTUs = rtt
		for range 4 {
			in.nowUs += uint64(rtt)
			in.priorDelivered = in.delivered
			in.delivered++
			c.onAck(&p, &in, &out)
		}
		if i < 2 && c.minRTTUs != 100000 {
			t.Fatal("reused the same low-flight interval")
		}
	}
	if c.minRTTUs != 120000 {
		t.Fatalf("baseline %d", c.minRTTUs)
	}
}

func TestSmallStartupFlight(t *testing.T) {
	c, p, in := newTestCore(60000)
	c.hasRTT, c.minRTTUs = true, 60000
	c.fastBaseBW = 600000 >> bwShift
	c.roundBWHi = 1200000 >> bwShift
	c.maxBW.reset(0, c.roundBWHi)
	c.roundDelivered, c.roundLosses, c.samples = 60, 2, 30
	in.cwnd, in.packetsInFlight, in.isCwndLimited = 120, 60, true
	in.rsIntervalUs, in.rsDelivered, in.delivered, in.ackedSacked = 60000, 60, 60, 60
	in.currentPacingRate = 3600000
	var out ackOut
	for _, tc := range []struct{ lost, elevated uint32 }{{3, 0}, {2, 30}} {
		other := *c
		other.roundLosses, other.elevated = tc.lost, tc.elevated
		other.onAck(&p, &in, &out)
		if other.phase == phaseFastStart {
			t.Fatalf("continued startup with %+v", tc)
		}
	}
	c.onAck(&p, &in, &out)
	if c.phase != phaseFastStart || out.pacingRate != 1800000 {
		t.Fatalf("guarded startup: phase %d, pace %d", c.phase, out.pacingRate)
	}
	in.priorDelivered, in.delivered = 60, 120
	in.nowUs += 60000
	c.onAck(&p, &in, &out)
	if c.phase == phaseFastStart {
		t.Fatal("startup continued after a plateau")
	}
}

func TestSparseLossRefill(t *testing.T) {
	base, p, in := newTestCore(60000)
	base.hasRTT, base.minRTTUs = true, 60000
	base.phase, base.nextRTTDelivered, base.lossy = phaseActiveProbe, 500, 1
	base.maxBW.reset(0, 10000000>>bwShift)
	in.cwnd, in.ssthresh, in.packetsInFlight = 450, 450, 440
	in.rsIntervalUs, in.rsDelivered, in.delivered, in.ackedSacked = 60000, 500, 510, 10
	in.caState = caRecovery
	for _, tc := range []struct {
		losses               int32
		srtt                 uint32
		policer, ecn, refill bool
	}{
		{1, 60000, false, false, true},
		{6, 60000, false, false, false},
		{1, 72000, false, false, false},
		{1, 60000, true, false, false},
		{1, 60000, false, true, false},
	} {
		c := *base
		c.policer, in.ecnInRecovery, in.rsLosses, in.srttUs = tc.policer, tc.ecn, tc.losses, tc.srtt
		var out ackOut
		c.onAck(&p, &in, &out)
		want := ackOut{pacingRate: 10000000, cwnd: 450}
		if tc.refill {
			want = ackOut{pacingRate: 12500000, cwnd: 750}
		}
		if out != want {
			t.Fatalf("%+v: got %+v, want %+v", tc, out, want)
		}
	}
}

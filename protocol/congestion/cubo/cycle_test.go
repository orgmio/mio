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
	for _, tc := range []struct {
		name      string
		abortCWR  bool
		appLim    bool
		sparseLos bool
	}{
		{name: "complete"},
		{name: "cwr abort", abortCWR: true},
		{name: "app limited exit", appLim: true},
		{name: "sparse loss continues", sparseLos: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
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
			in.cwnd, in.packetsInFlight = 4, 3
			in.isAppLimited = tc.appLim
			in.nowUs += 10000
			in.delivered, in.ackedSacked = 50, 1
			c.onAck(&p, &in, &out)
			if tc.appLim {
				if c.phase != phaseActiveProbe || out.cwnd < 180 {
					t.Fatalf("app-limited REF_RTT should exit and restore window, got phase=%d cwnd=%d", c.phase, out.cwnd)
				}
				return
			}
			if !c.refDrained || !c.measuring {
				t.Fatal("failed to arm measurement in REF_RTT")
			}
			in.nowUs += 100000
			in.delivered++
			in.priorDelivered = 50
			if tc.abortCWR {
				in.caState = caCWR
			} else if tc.sparseLos {
				in.caState = caRecovery
				in.rsLosses = 1
			}
			c.onAck(&p, &in, &out)
			if tc.sparseLos {
				if c.phase != phaseRefRTT {
					t.Fatalf("sparse recovery aborted REF_RTT early: phase=%d", c.phase)
				}
				in.nowUs += 100000
				in.delivered++
				in.priorDelivered = 51
				in.rsLosses = 0
				c.onAck(&p, &in, &out)
			}
			if c.phase != phaseActiveProbe || c.measuring {
				t.Fatal("failed to exit measurement")
			}
			if tc.abortCWR && out.cwnd > 4 {
				t.Fatal("restored stale window on CWR abort")
			}
			if !tc.abortCWR && (out.cwnd < 180 || c.minRTTStampMs != nowMs(in.nowUs)) {
				t.Fatalf("missing RTT refresh or window restore: cwnd=%d stamp=%d want=%d", out.cwnd, c.minRTTStampMs, nowMs(in.nowUs))
			}
		})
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
		losses             int32
		lossy              uint32
		srtt, rtt          uint32
		policer, ecn       bool
		wantPace, wantCwnd uint32
	}{
		{1, 1, 60000, 60000, false, false, 12500000, 750},
		{6, 1, 60000, 60000, false, false, 10000000, 450},
		{1, 1, 72000, 60000, false, false, 10000000, 450},
		{1, 1, 60000, 60000, true, false, 10000000, 450},
		{1, 1, 60000, 60000, false, true, 10000000, 450},
		{1, 1, 66000, 66000, false, false, 11015625, 750},
		{1, 2, 60000, 69001, false, false, 10000000, 450},
	} {
		c := *base
		c.lossy, c.policer = tc.lossy, tc.policer
		in.ecnInRecovery, in.rsLosses, in.srttUs, in.rsRTTUs = tc.ecn, tc.losses, tc.srtt, int32(tc.rtt)
		var out ackOut
		c.onAck(&p, &in, &out)
		want := ackOut{pacingRate: uint64(tc.wantPace), cwnd: tc.wantCwnd}
		if out != want {
			t.Fatalf("%+v: got %+v, want %+v", tc, out, want)
		}
	}
}

func TestRTTShiftUnderRandomLoss(t *testing.T) {
	const mss = 1460
	const capBps = 12500000
	for seed := uint32(0); seed < 5; seed++ {
		var c coreState
		p := defaultParams()
		propRTT := uint32(101000)
		in := ackIn{
			nowUs: usecPerSec, srttUs: propRTT, mss: mss, cwnd: 10,
			cwndClamp: 1000000, ssthresh: infiniteSsthresh,
		}
		in.currentPacingRate = c.init(&p, in.nowUs, propRTT, propRTT, in.cwnd, mss, 0)
		var avg float64
		var maxRTT uint32
		for r := uint32(1); r <= 360; r++ {
			if r == 30 {
				propRTT = 121000
			}
			bdp := uint32(capBps * uint64(propRTT) / (usecPerSec * mss))
			paced := uint32(in.currentPacingRate * uint64(propRTT) / (usecPerSec * mss))
			sent := max(2, min(in.cwnd, max(1, paced)))
			var queue, tailDrops, randDrops uint32
			if sent > bdp {
				excess := sent - bdp
				if excess > 1000 {
					tailDrops = excess - 1000
					queue = 1000
				} else {
					queue = excess
				}
			}
			nonTail := sent - tailDrops
			for i := uint32(0); i < nonTail; i++ {
				h := (r+seed*1000)*747796405 + i*2891336453 + 1
				h ^= h >> 16
				h *= 0x7feb352d
				h ^= h >> 15
				if h%1000000 < 10000 {
					randDrops++
				}
			}
			lost := tailDrops + randDrops
			deliv := uint32(1)
			if sent > lost {
				deliv = sent - lost
			}
			rtt := propRTT + uint32(uint64(queue)*mss*usecPerSec/capBps)
			interval := max(uint64(rtt), uint64(deliv)*mss*usecPerSec/capBps)
			in.srttUs = (in.srttUs*7 + rtt) / 8
			if lost > 0 {
				in.ssthresh = c.ssthresh(&p, in.cwnd, mss, in.srttUs, false)
				in.caState = caRecovery
				c.onStateChange(caRecovery, in.cwnd)
			} else if in.caState != caOpen {
				in.caState = caOpen
				c.onStateChange(caOpen, in.cwnd)
			}
			chunks := min(deliv, 10)
			in.priorDelivered = in.delivered
			for j := uint32(0); j < chunks; j++ {
				chunkDeliv := deliv / chunks
				if j < deliv%chunks {
					chunkDeliv++
				}
				in.nowUs += interval / uint64(chunks)
				in.delivered += chunkDeliv
				in.rsDelivered = deliv
				in.rsDeliveredBytes = uint64(deliv) * mss
				in.rsIntervalUs = int32(interval)
				in.rsRTTUs = int32(rtt)
				in.rsLosses = 0
				if j == 0 {
					in.rsLosses = int32(lost)
				}
				in.ackedSacked = chunkDeliv
				in.packetsInFlight = 0
				if sent > (j+1)*chunkDeliv {
					in.packetsInFlight = sent - (j+1)*chunkDeliv
				}
				in.isCwndLimited = sent >= in.cwnd || in.currentPacingRate >= capBps
				var out ackOut
				c.onAck(&p, &in, &out)
				in.cwnd, in.currentPacingRate = out.cwnd, out.pacingRate
			}
			thr := float64(deliv) * mss * float64(usecPerSec) / float64(interval)
			if r >= 260 {
				avg += thr / 101.0
				maxRTT = max(maxRTT, rtt)
			}
		}
		if c.minRTTUs < 121000 || c.minRTTUs > 124000 {
			t.Fatalf("seed=%d minRTTUs=%d want [121000,124000]", seed, c.minRTTUs)
		}
		if avg < float64(capBps)*0.65 || (seed == 0 && avg < float64(capBps)*0.85) {
			t.Fatalf("seed=%d avg=%.2f Mbps", seed, avg*8/1e6)
		}
		if maxRTT > propRTT+35000 {
			t.Fatalf("seed=%d maxRTT=%d", seed, maxRTT)
		}
	}

	// Severe congestion (>=2% loss) must block upward RTT shift and recovery probe.
	c, p, in := newTestCore(101000)
	c.init(&p, 1000000, 101000, 101000, 800, 1200, 0)
	c.phase = phaseActiveProbe
	c.queued = 2
	c.candidates = 2
	c.candidateUs = 121000
	c.nextRTTDelivered = 510
	c.wait, c.measuring = true, true
	c.measureDelivered = 400
	c.roundDelivered = 100
	c.roundLosses = 3
	c.maxBW.reset(0, 10000000>>bwShift)
	in.nowUs = 1200000
	in.srttUs, in.rsRTTUs, in.rsIntervalUs = 121000, 121000, 121000
	in.rsDelivered, in.ackedSacked, in.delivered = 500, 10, 510
	in.cwnd, in.ssthresh, in.packetsInFlight = 800, 800, 700
	in.caState = caRecovery
	var out ackOut
	c.onAck(&p, &in, &out)
	if c.minRTTUs != 101000 || c.probeActive || (c.measuring && c.candidates != 0) {
		t.Fatalf("severe congestion leaked: minRTT=%d probeActive=%v measuring=%v candidates=%d",
			c.minRTTUs, c.probeActive, c.measuring, c.candidates)
	}
}

func TestCautiousRecoveryProbeAndLowBDPFloor(t *testing.T) {
	// 1. Cautious 1.15x capacity recovery probe when queued under sparse loss.
	c, p, in := newTestCore(100000)
	c.hasRTT, c.minRTTUs = true, 100000
	c.maxBW.reset(0, 12500000>>bwShift)
	c.cruise(in.nowUs, 1)
	c.queued = 1
	in.mss = 1250
	in.nowUs += 100000
	in.rsRTTUs = 125000
	in.srttUs = 120000
	in.rsIntervalUs = 100000
	in.rsDelivered = 80
	in.delivered = 80
	in.ackedSacked = 10
	in.cwnd = 80 // < bdp (100)
	in.ssthresh = 80
	in.packetsInFlight = 70
	in.caState = caRecovery
	var out ackOut
	c.onAck(&p, &in, &out)
	if !c.probeActive {
		t.Fatal("expected cautious recovery probe to start when under-utilizing under sparse loss")
	}
	wantPace := bwToRateBps(12500000>>bwShift, 294, 0)
	if out.pacingRate != wantPace {
		t.Fatalf("cautious recovery probe pacing=%d want %d", out.pacingRate, wantPace)
	}
	if out.cwnd < 100 {
		t.Fatalf("cautious recovery probe cwnd=%d want >= 100", out.cwnd)
	}

	// Recovery spans many ACKs. An ACK without a new loss must not
	// discard the probe before any of its packets could return.
	in.nowUs += 1000
	in.cwnd = out.cwnd
	in.delivered += in.ackedSacked
	c.onAck(&p, &in, &out)
	if !c.probeActive || out.pacingRate != wantPace {
		t.Fatalf("recovery probe cancelled on ordinary ACK: active=%v pace=%d", c.probeActive, out.pacingRate)
	}
	for _, event := range []string{"loss", "ECN", "timeout", "limited", "rwnd", "open", "idle", "elapsed"} {
		next, ack := *c, in
		switch event {
		case "loss":
			ack.rsLosses = 1
		case "ECN":
			ack.ecnInRecovery = true
		case "timeout":
			ack.caState = caLoss
		case "limited":
			ack.isAppLimited = true
		case "rwnd":
			ack.isRwndLimited = true
		case "open":
			ack.caState = caOpen
		case "idle":
			next.idleRestart = true
		case "elapsed":
			ack.nowUs = next.phaseStartUs + uint64(next.minRTTUs)
		}
		next.onAck(&p, &ack, &out)
		if next.probeActive {
			t.Fatalf("recovery probe did not stop on %s", event)
		}
	}

	// 2. Low-BDP (< 8 pkts) probe pacing floor and cwnd floor.
	c2, p2, in2 := newTestCore(1000)
	c2.hasRTT, c2.minRTTUs = true, 1000
	c2.phase = phaseActiveProbe
	c2.maxBW.reset(0, 2500000>>bwShift) // 2.5 MB/s * 1ms = 2500B -> 2 pkts (< 8)
	in2.mss = 1250
	in2.cwnd = 6
	in2.rsRTTUs = 1000
	in2.srttUs = 1000
	in2.rsIntervalUs = 1000
	in2.rsDelivered = 2
	in2.delivered = 2
	in2.ackedSacked = 2
	in2.packetsInFlight = 2
	var out2 ackOut
	c2.onAck(&p2, &in2, &out2)
	if !c2.probeActive {
		t.Fatal("expected probe on low-BDP path")
	}
	minExpectedPace := cwndToRateBps(minCwndPackets+2, in2.mss, c2.minRTTUs, c2.probeGain(&p2), 0)
	if out2.pacingRate < minExpectedPace {
		t.Fatalf("low-BDP probe pacing=%d < floor %d", out2.pacingRate, minExpectedPace)
	}
	in2.nowUs += 1000
	in2.priorDelivered = 2
	in2.delivered = 4
	in2.cwnd = 10
	c2.probeActive = false
	c2.onAck(&p2, &in2, &out2)
	if out2.cwnd < minCwndPackets+4 {
		t.Fatalf("low-BDP active cwnd=%d < floor %d", out2.cwnd, minCwndPackets+4)
	}
}

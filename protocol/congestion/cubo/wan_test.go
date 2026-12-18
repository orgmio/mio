package cubo

import "testing"

// TestWANRecovery models packet-timed rounds with ten ACK batches per
// round. The bottleneck falls from 150 to 30 Mbps for rounds 31–40.
func TestWANRecovery(t *testing.T) {
	const mss = 1460
	const base = 150000
	for _, loss := range []uint32{0, 1, 3, 5} {
		for seed := uint32(0); seed < 1000; seed += 100 {
			var c coreState
			p := defaultParams()
			in := ackIn{nowUs: usecPerSec, srttUs: base, cwnd: 10, mss: mss, cwndClamp: 1000000, ssthresh: infiniteSsthresh}
			in.currentPacingRate = c.init(&p, in.nowUs, base, base, in.cwnd, mss, 0)
			var avg float64
			var recovered, peak uint32
			for n := uint32(1); n <= 100; n++ {
				capacity := uint64(150 * 125000)
				if n > 30 && n <= 40 {
					capacity /= 5
				}
				packets := func(rate uint64) uint32 { return uint32(rate * base / (mss * usecPerSec)) }
				sent := max(2, min(in.cwnd, packets(in.currentPacingRate)))
				pipe := packets(capacity)
				accepted := min(sent, pipe+250)
				queue := max(accepted, pipe) - pipe
				delivered := accepted
				for i := uint32(0); i < accepted; i++ {
					h := (n+seed)*747796405 + i*2891336453 + 1
					h ^= h >> 16
					h *= 0x7feb352d
					h ^= h >> 15
					if h%1000000 < loss*10000 {
						delivered--
					}
				}
				delivered = max(delivered, 1)
				delay := uint32(uint64(queue) * mss * usecPerSec / capacity)
				rtt := base + delay
				in.srttUs = (in.srttUs*7 + rtt) / 8
				in.rsRTTUs = int32(rtt)
				interval := max(uint64(rtt), uint64(delivered)*mss*usecPerSec/capacity)
				in.rsIntervalUs = int32(interval)
				in.rsDelivered = delivered
				in.rsDeliveredBytes = uint64(delivered) * mss
				in.rsLosses = int32(sent - delivered)
				if in.rsLosses > 0 {
					in.ssthresh = c.ssthresh(&p, in.cwnd, mss, in.srttUs, false)
					in.caState = caRecovery
					c.onStateChange(caRecovery, in.cwnd)
				} else if in.caState != caOpen {
					in.caState = caOpen
					c.onStateChange(caOpen, in.cwnd)
				}
				in.priorDelivered = in.delivered
				chunks := min(delivered, 10)
				for j := uint32(0); j < chunks; j++ {
					in.nowUs += interval / uint64(chunks)
					in.ackedSacked = delivered / chunks
					if j < delivered%chunks {
						in.ackedSacked++
					}
					in.delivered += in.ackedSacked
					in.packetsInFlight = sent - (in.delivered - in.priorDelivered)
					in.isCwndLimited = sent >= in.cwnd || in.currentPacingRate >= capacity
					var out ackOut
					c.onAck(&p, &in, &out)
					in.cwnd, in.currentPacingRate = out.cwnd, out.pacingRate
					in.rsLosses = 0
				}
				rate := float64(delivered) * mss * float64(usecPerSec) / float64(interval) / 125000
				if n > 40 && recovered == 0 && rate >= 127.5 {
					recovered = n - 40
				}
				if n > 70 {
					avg += rate / 30
					peak = max(peak, delay)
				}
				if in.cwnd == in.cwndClamp {
					t.Fatal("window clamped")
				}
			}
			if recovered == 0 || recovered > 30 || avg < 135 || peak > 20000 {
				t.Errorf("seed=%d loss=%d%% recovery=%d rounds steady=%.2f Mbps queue=%d us", seed, loss, recovered, avg, peak)
			}
		}
	}
}

func TestPlateauReprobe(t *testing.T) {
	for _, tc := range []struct {
		name            string
		rtt, rate, want uint32
		blocked         bool
	}{
		{"wan", 150000, 10000, 10800, false},
		{"short", 1000, 10000, 10300, false},
		{"lossy growth", 150000, 10300, 10300, false},
		{"receive limited", 150000, 10300, 10100, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, _, in := newTestCore(tc.rtt)
			c.phase = phaseActiveProbe
			c.hasRTT = true
			c.minRTTUs = tc.rtt
			c.plateauRate = 10000
			c.holdPlateau(0)
			c.roundLosses = 1
			c.roundBWHi = tc.rate
			in.isRwndLimited = tc.blocked
			in.nowUs = uint64(c.flatLossUntilMs) * 1000
			c.recheckPlateau(&in)
			if c.targetRate != tc.want {
				t.Fatalf("target=%d want %d", c.targetRate, tc.want)
			}
		})
	}
}

func TestWANProbeGain(t *testing.T) {
	for _, tc := range []struct {
		name        string
		rtt, losses uint32
		state       caState
		hold        bool
		want        uint32
	}{
		{"clean", 120000, 0, caOpen, false, 11600},
		{"shorter", 79999, 0, caOpen, false, 10800},
		{"loss", 120000, 1, caOpen, false, 10800},
		{"recovery", 120000, 0, caRecovery, false, 10800},
		{"hold", 120000, 0, caOpen, true, 10200},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, p, in := newTestCore(tc.rtt)
			c.phase = phaseActiveProbe
			c.minRTTUs, c.hasRTT = tc.rtt, true
			c.targetRate, c.probeStep = 10000, maxProbeStepIndex
			c.roundLosses, in.caState = tc.losses, tc.state
			c.runBandwidthProbe(&p, &in, true, tc.hold)
			if c.targetRate != tc.want {
				t.Fatalf("target %d, want %d", c.targetRate, tc.want)
			}
		})
	}
}

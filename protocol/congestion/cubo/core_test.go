package cubo

import "testing"

func newTestCore(rttUs uint32) (*coreState, params, ackIn) {
	p := defaultParams()
	var c coreState
	pacing := c.init(&p, usecPerSec, 0, rttUs, 32, 1200, 0)
	in := ackIn{
		nowUs: usecPerSec, currentPacingRate: pacing, mss: 1200,
		cwnd: 32, cwndClamp: 100_000, ssthresh: infiniteSsthresh,
		rsRTTUs: int32(rttUs), srttUs: rttUs,
	}
	return &c, p, in
}

func TestMinmaxWraparound(t *testing.T) {
	var m minmax
	const win = uint32(10)
	ts := uint32(0xfffffffc)
	m.reset(ts, 100)
	if m.get() != 100 {
		t.Fatalf("got %d, want 100", m.get())
	}
	ts += 3
	if got := m.runningMax(win, ts, 80); got != 100 {
		t.Fatalf("got %d, want 100", got)
	}
	ts += 6
	if got := m.runningMax(win, ts, 75); got != 100 {
		t.Fatalf("got %d, want 100", got)
	}
	ts += 3
	if got := m.runningMax(win, ts, 70); got != 80 {
		t.Fatalf("got %d, want 80", got)
	}
	ts += 12
	if got := m.runningMax(win, ts, 65); got != 65 {
		t.Fatalf("got %d, want 65", got)
	}
}

func TestStartupHandsOffToActiveProbe(t *testing.T) {
	c, p, in := newTestCore(20_000)
	var out ackOut
	// Delivery stays flat at 32 pkts/RTT, so FAST_START must stall out.
	for range 8 {
		in.nowUs += 20_000
		in.priorDelivered = in.delivered
		in.delivered += 32
		in.ackedSacked, in.rsDelivered = 32, 32
		in.rsIntervalUs = 20_000
		in.packetsInFlight = 32
		c.onAck(&p, &in, &out)
		in.cwnd, in.currentPacingRate = out.cwnd, out.pacingRate
	}
	if c.phase != phaseActiveProbe {
		t.Fatalf("flat delivery should end FAST_START, got phase %d", c.phase)
	}
	if c.targetRate == 0 {
		t.Fatal("ACTIVE_PROBE needs a target rate from the measured bandwidth")
	}
}

func TestLossBackoff(t *testing.T) {
	for _, tt := range []struct {
		name   string
		rtt    uint32
		queued bool
		want   uint32
	}{
		{name: "queued loss", rtt: 35_000, want: 9_000},
		{name: "ECN at flat delay", rtt: 20_000, queued: true, want: 9_000},
	} {
		t.Run(tt.name, func(t *testing.T) {
			p := defaultParams()
			c := coreState{phase: phaseActiveProbe, hasRTT: true, minRTTUs: 20_000, targetRate: 10_000}
			c.maxBW.reset(0, 10_000)
			c.ssthresh(&p, 100, 1200, tt.rtt, tt.queued)
			c.ssthresh(&p, 100, 1200, tt.rtt, tt.queued)
			if c.targetRate != tt.want {
				t.Fatalf("rate after one congestion episode = %d, want %d", c.targetRate, tt.want)
			}
		})
	}
}

func TestECNFastStartExitUndoAndUptimeWraparound(t *testing.T) {
	p := defaultParams()
	var c coreState
	var out ackOut

	// 1. Direct ECN -> CWR during FAST_START exits exponential ramp immediately.
	c.init(&p, 1_000_000, 10_000, 10_000, 100, 1460, 0)
	in := ackIn{
		nowUs: 1_010_000, delivered: 100, priorDelivered: 0, rsDelivered: 100,
		rsIntervalUs: 10_000, rsRTTUs: 10_000, ackedSacked: 20, srttUs: 10_000,
		mss: 1460, cwnd: 100, cwndClamp: 100_000, ssthresh: infiniteSsthresh,
		packetsInFlight: 100, caState: caOpen, isCwndLimited: true,
	}
	c.onAck(&p, &in, &out)
	if c.phase != phaseFastStart {
		t.Fatalf("expected phaseFastStart, got %d", c.phase)
	}

	c.onStateChange(caCWR, 120)
	in.nowUs += 10_000
	in.priorDelivered = in.delivered
	in.delivered += 100
	in.cwnd = 120
	in.srttUs = 16_000
	in.rsRTTUs = 16_000
	in.caState = caCWR
	c.onAck(&p, &in, &out)
	if c.phase != phaseActiveProbe || out.cwnd >= 120 {
		t.Fatalf("expected CWR to exit FAST_START and reduce cwnd < 120, got phase=%d cwnd=%d", c.phase, out.cwnd)
	}

	// Transition CWR -> Recovery in same episode must not double-cut cwnd.
	ss := c.ssthresh(&p, out.cwnd, 1460, 16_000, true)
	if want := uint32(108); ss != want {
		t.Fatalf("ssthresh on CWR->Recovery = %d, want %d", ss, want)
	}
	c.onStateChange(caOpen, ss)

	// 2. Bottleneck contraction caps savedCwnd so undoCwnd cannot resurrect pre-collapse window.
	c.savedCwnd = 2000
	c.stallRounds = 2
	in.caState = caOpen
	in.nowUs += 10_000
	in.priorDelivered = in.delivered
	in.delivered += 15
	in.rsDelivered = 15
	in.ackedSacked = 15
	in.cwnd = 200
	in.packetsInFlight = 150
	in.srttUs = 20_000
	in.rsRTTUs = 20_000
	c.onAck(&p, &in, &out)
	in.nowUs += 10_000
	in.priorDelivered = in.delivered
	in.delivered += 15
	c.onAck(&p, &in, &out)
	if c.savedCwnd >= 100 {
		t.Fatalf("expected contraction reset to cap savedCwnd < 100, got %d", c.savedCwnd)
	}
	if got := c.undoCwnd(20, 25); got > 50 {
		t.Fatalf("expected undoCwnd <= 50 after contraction, got %d", got)
	}

	// 3. 25-day uptime wraparound (> 0x80000000 ms): un-armed probeDoneMs allows immediate probing.
	c.init(&p, 0x90000000*1000, 10_000, 10_000, 100, 1460, 0)
	c.phase = phaseActiveProbe
	c.targetRate = 100_000
	in.nowUs = 0x90000010 * 1000
	in.srttUs = 10_000
	in.rsRTTUs = 10_000
	in.rsIntervalUs = 10_000
	in.rsDelivered = 80
	in.ackedSacked = 10
	in.priorDelivered = 0
	in.delivered = 80
	in.packetsInFlight = 80
	in.caState = caOpen
	c.onAck(&p, &in, &out)
	if !c.probeActive {
		t.Fatal("expected probeActive=true despite >25-day uptime timestamp wraparound")
	}
}

func TestStartupWindowGrowth(t *testing.T) {
	c, p, in := newTestCore(50000)
	c.hasRTT = true
	c.minRTTUs = 50000
	c.maxBW.reset(0, 12000)
	in.delivered = 64
	in.ackedSacked = 4
	in.packetsInFlight = 24
	for _, tc := range []struct {
		name   string
		change func(*ackIn)
		want   uint32
	}{
		{"busy", func(*ackIn) {}, 38},
		{"queued", func(a *ackIn) { a.rsRTTUs = 90000 }, 36},
		{"loss", func(a *ackIn) { a.rsLosses = 1 }, 36},
		{"app limited", func(a *ackIn) { a.isAppLimited = true }, 36},
		{"idle", func(a *ackIn) { a.packetsInFlight = 1 }, 36},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sample := in
			tc.change(&sample)
			if got := c.updateCwnd(&p, &sample); got != tc.want {
				t.Fatalf("cwnd=%d want %d", got, tc.want)
			}
		})
	}
}

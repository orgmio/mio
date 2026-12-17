package cubo

import (
	"testing"
	"time"

	"github.com/apernet/quic-go/congestion"
	"github.com/apernet/quic-go/monotime"
)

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

func TestFlatLossTrialAndCliffRetention(t *testing.T) {
	p := defaultParams()
	// 1. Light baseline loss (< 1.5%): rebounds to preDipRate when loss drops to 0.
	c := coreState{
		phase: phaseActiveProbe, hasRTT: true, minRTTUs: 20_000, targetRate: 10_000,
		roundDelivered: 200, roundLosses: 1, // ~0.5% = 49 bp < 150 bp
	}
	c.maxBW.reset(0, 10_000)
	c.ssthresh(&p, 100, 1200, 20_000, false)
	if c.targetRate != 9_900 || c.flatLoss != flatLossSkipPartial || c.preDipRate != 10_000 {
		t.Fatalf("flat loss should trial a 1%% dip, got %+v", c)
	}
	in := ackIn{nowUs: usecPerSec, srttUs: 20_000, rsRTTUs: 20_000, mss: 1200, cwnd: 100}
	c.finishFlatLossRound(&in) // SKIP_PARTIAL -> MEASURE
	c.roundDelivered, c.roundLosses = 200, 0
	c.finishFlatLossRound(&in) // MEASURE -> rebounds
	if c.targetRate != 10_000 {
		t.Fatalf("light flat loss should rebound to 10000, got %d", c.targetRate)
	}

	// 2. Significant cliff loss (>= 1.5%): keeps post-dip rate when dip eliminates loss completely.
	c2 := coreState{
		phase: phaseActiveProbe, hasRTT: true, minRTTUs: 20_000, targetRate: 10_000,
		roundDelivered: 200, roundLosses: 5, // ~2.4% = 243 bp >= 150 bp
	}
	c2.maxBW.reset(0, 10_000)
	c2.ssthresh(&p, 100, 1200, 20_000, false)
	c2.finishFlatLossRound(&in) // SKIP_PARTIAL -> MEASURE
	c2.roundDelivered, c2.roundLosses = 200, 0
	c2.finishFlatLossRound(&in) // MEASURE -> stays at 9900
	if c2.targetRate != 9_900 {
		t.Fatalf("cliff flat loss eliminated by dip should keep clean 9900 rate, got %d", c2.targetRate)
	}
}

func TestSamplerRetainsReorderedPackets(t *testing.T) {
	sampler := newRateSampler()
	start := monotime.Now()
	for i := range 5 {
		sampler.onPacketSent(start.Add(time.Duration(i)*time.Millisecond),
			congestion.ByteCount(i*1200), congestion.PacketNumber(i), 1200, true)
	}
	sampler.onCongestionEvent(start.Add(20*time.Millisecond), []congestion.AckedPacketInfo{
		{PacketNumber: 4, BytesAcked: 1200},
	}, nil)
	sample := sampler.onCongestionEvent(start.Add(21*time.Millisecond), []congestion.AckedPacketInfo{
		{PacketNumber: 0, BytesAcked: 1200},
	}, nil)
	if sample.rttUs != 21_000 || sample.deliveredBytes != 2400 {
		t.Fatalf("late ACK should still have its send timestamp and delivery sample, got %+v", sample)
	}
}

func TestLossOnlyEventUpdatesWindowAndPacing(t *testing.T) {
	const mss = 1200
	s := NewSender(mss)
	s.core.phase = phaseActiveProbe
	s.core.hasRTT = true
	s.core.minRTTUs = 20_000
	s.core.targetRate = 10_000
	s.core.maxBW.reset(0, 10_000)
	s.pacingRate = 10_000 << bwShift
	s.fallbackSRTTUs = 40_000

	now := monotime.Now()
	s.OnPacketSent(now, s.GetCongestionWindow(), 10, mss, true)
	s.OnCongestionEventEx(s.GetCongestionWindow(), now.Add(50*time.Millisecond), nil,
		[]congestion.LostPacketInfo{{PacketNumber: 10, BytesLost: mss}})

	if s.cwnd != 31 || s.core.targetRate != 9_800 {
		t.Fatalf("first loss should dip 2%% and start 3s observation, got window %d target %d", s.cwnd, s.core.targetRate)
	}
	if s.sampler.queue.presentCnt != 0 {
		t.Fatalf("lost packet must be cleaned from sampler queue, remaining %d", s.sampler.queue.presentCnt)
	}

	// Loss after 3s observation window switches connection to ignoreLoss + max cwnd.
	later := now.Add(3100 * time.Millisecond)
	s.OnPacketSent(later, mss, 11, mss, true)
	s.OnCongestionEventEx(mss, later.Add(50*time.Millisecond), nil,
		[]congestion.LostPacketInfo{{PacketNumber: 11, BytesLost: mss}})
	if !s.ignoreLoss || s.cwnd != s.cwndClamp {
		t.Fatalf("loss after 3s should enter ignoreLoss with cwndClamp, got ignoreLoss=%v cwnd=%d", s.ignoreLoss, s.cwnd)
	}
}

func TestSenderNeverLocksAt56MbpsAfter130MbpsLoss(t *testing.T) {
	const (
		mss        = 1250
		rtt        = 50 * time.Millisecond
		capMbps    = 310
		capBps     = capMbps * 125_000
		dip56Bps   = 56 * 125_000
		peak130Bps = 130 * 125_000
	)
	s := NewSender(mss)
	now := monotime.Now()
	var nextPN congestion.PacketNumber
	type inflightPkt struct {
		pn      congestion.PacketNumber
		deliver monotime.Time
		lost    bool
	}
	var pipe []inflightPkt
	var inFlight congestion.ByteCount
	var freeAt monotime.Time

	var finalBytes uint64
	measureStart := now.Add(5 * time.Second)
	simEnd := now.Add(7 * time.Second)

	for step := 0; now.Before(simEnd); step++ {
		now = now.Add(time.Millisecond)
		elapsed := now.Sub(measureStart.Add(-5 * time.Second))

		// Simulate upstream proxy feed dip to 56 Mbps between 0.6s and 0.9s right after 130 Mbps loss.
		linkCap := uint64(capBps)
		if elapsed >= 400*time.Millisecond && elapsed < 600*time.Millisecond {
			linkCap = peak130Bps
		} else if elapsed >= 600*time.Millisecond && elapsed < 900*time.Millisecond {
			linkCap = dip56Bps
		}

		// Deliver ACKs/losses that arrived by `now` (with 12ms QUIC ack-delay jitter every other batch).
		var acked []congestion.AckedPacketInfo
		var lost []congestion.LostPacketInfo
		remaining := pipe[:0]
		prior := inFlight
		for _, p := range pipe {
			if !p.deliver.After(now) {
				inFlight -= mss
				if p.lost {
					lost = append(lost, congestion.LostPacketInfo{PacketNumber: p.pn, BytesLost: mss})
				} else {
					acked = append(acked, congestion.AckedPacketInfo{PacketNumber: p.pn, BytesAcked: mss, ReceivedTime: now})
					if !now.Before(measureStart) {
						finalBytes += mss
					}
				}
			} else {
				remaining = append(remaining, p)
			}
		}
		pipe = remaining
		if len(acked) > 0 || len(lost) > 0 {
			s.OnCongestionEventEx(prior, now, acked, lost)
		}

		// Send as many packets as CanSend + HasPacingBudget allow.
		for s.CanSend(inFlight) && s.HasPacingBudget(now) {
			pn := nextPN
			nextPN++
			inFlight += mss
			// quic-go passes bytesInFlight AFTER adding packet size.
			s.OnPacketSent(now, inFlight, pn, mss, true)

			drop := false
			if elapsed >= 580*time.Millisecond && pn%50 == 0 {
				// Persistent 2% random WAN packet loss across the 3s observation window and beyond.
				drop = true
			}

			txDur := time.Duration(uint64(mss) * uint64(time.Second) / linkCap)
			if freeAt.Before(now) {
				freeAt = now
			}
			freeAt = freeAt.Add(txDur)
			jitter := time.Duration(0)
			if pn%8 == 0 {
				jitter = 12 * time.Millisecond
			}
			pipe = append(pipe, inflightPkt{pn: pn, deliver: freeAt.Add(rtt + jitter), lost: drop})
		}
	}

	gotMbps := float64(finalBytes) / 2.0 / 125_000.0
	t.Logf("recovered throughput after 130->56Mbps loss dip: %.1f Mbps (ignoreLoss=%v, maxBW=%.1f Mbps, pacing=%.1f Mbps)",
		gotMbps, s.ignoreLoss, float64(s.core.bwBps())/125_000.0, float64(s.pacingRate)/125_000.0)
	if !s.ignoreLoss {
		t.Fatal("persistent loss beyond 3s observation should activate ignoreLoss")
	}
	if gotMbps < 270 {
		t.Fatalf("throughput stayed depressed at %.1f Mbps instead of saturating 310 Mbps", gotMbps)
	}
}

func TestStableCapacity(t *testing.T) {
	for _, capacity := range []uint64{50, 450} {
		p := defaultParams()
		var c coreState
		const mss = 1250
		const rtt = 20_000
		capBps := capacity * 125_000
		pacing := c.init(&p, usecPerSec, 0, rtt, 32, mss, 0)
		in := ackIn{
			nowUs: usecPerSec, srttUs: rtt, rsRTTUs: rtt, rsIntervalUs: rtt,
			mss: mss, cwnd: 32, cwndClamp: 1_000_000, ssthresh: infiniteSsthresh,
		}
		var total uint64
		for round := range 200 {
			in.nowUs += rtt
			in.priorDelivered = in.delivered
			delivery := min(pacing, capBps, uint64(in.cwnd)*mss*usecPerSec/rtt)
			pkts := uint32(delivery * rtt / usecPerSec / mss)
			in.ackedSacked, in.rsDelivered = pkts, pkts
			in.rsDeliveredBytes = uint64(pkts) * mss
			in.delivered += pkts
			in.packetsInFlight = pkts
			in.isCwndLimited = true
			in.currentPacingRate = pacing
			var out ackOut
			c.onAck(&p, &in, &out)
			in.cwnd, pacing = out.cwnd, out.pacingRate
			if round >= 150 {
				total += delivery
			}
		}
		got := float64(total) / 50 / 125_000
		t.Logf("capacity %d Mbps: delivered %.1f Mbps, phase %d", capacity, got, c.phase)
		if got < float64(capacity)*0.9 {
			t.Fatalf("capacity %d Mbps: delivered only %.1f Mbps", capacity, got)
		}
	}
}

func TestTimelyRTTCalibrationAndCruiseLock(t *testing.T) {
	p := defaultParams()
	var c coreState
	var out ackOut

	// 1. Timely upward route-shift calibration without waiting 15s and without entering REF_RTT.
	c.init(&p, 1_000_000, 20_000, 20_000, 175, 1460, 0)
	in := ackIn{
		nowUs: 1_020_000, delivered: 172, priorDelivered: 0, rsDelivered: 172,
		rsIntervalUs: 20_000, rsRTTUs: 20_000, ackedSacked: 172, srttUs: 20_000,
		mss: 1460, cwnd: 180, cwndClamp: 100_000, ssthresh: infiniteSsthresh,
		packetsInFlight: 170, caState: caOpen, isCwndLimited: true,
	}
	c.onAck(&p, &in, &out)
	c.phase = phaseActiveProbe
	c.targetRate = c.maxBW.get()

	in.nowUs += 2_600_000
	for range 6 {
		in.nowUs += 36_000
		in.priorDelivered = in.delivered
		in.delivered += 172
		in.rsDelivered = 172
		in.rsIntervalUs = 20_000
		in.rsRTTUs = 36_000
		in.srttUs = 36_000
		in.packetsInFlight = 310
		in.cwnd = out.cwnd
		c.onAck(&p, &in, &out)
		if c.phase != phaseActiveProbe {
			t.Fatalf("expected to stay in ACTIVE_PROBE without REF_RTT, got %d", c.phase)
		}
	}
	if c.minRTTUs != 36_000 {
		t.Fatalf("expected timely upward minRTT calibration to 36000, got %d", c.minRTTUs)
	}

	// 2. Knee-seeking cruiseLock & immediate wake-up when queue drains flat.
	c.init(&p, 2_000_000, 20_000, 20_000, 180, 1460, 0)
	in.nowUs = 2_020_000
	in.priorDelivered = 0
	in.delivered = 172
	in.rsDelivered = 172
	in.rsIntervalUs = 20_000
	in.rsRTTUs = 20_000
	in.ackedSacked = 172
	in.srttUs = 20_000
	in.cwnd = 190
	in.packetsInFlight = 172
	c.onAck(&p, &in, &out)
	c.phase = phaseActiveProbe
	c.probeRounds = 3
	c.targetRate = c.maxBW.get()

	in.nowUs += 20_000
	in.priorDelivered = in.delivered
	in.delivered += 172
	c.onAck(&p, &in, &out)
	if !c.probeActive {
		t.Fatal("expected upward probe to activate")
	}

	// Probe hits buffer knee: RTT rises to 28ms, delivery unchanged -> locks knee!
	in.nowUs += 28_000
	in.priorDelivered = in.delivered
	in.delivered += 172
	in.rsRTTUs = 28_000
	in.srttUs = 27_000
	in.packetsInFlight = 220
	c.onAck(&p, &in, &out)
	if !c.cruiseLock || c.probeActive || c.targetRate != c.maxBW.get() {
		t.Fatalf("expected cruiseLock=true probeActive=false targetRate=maxBW, got %+v", c)
	}

	for range 5 {
		in.nowUs += 27_000
		in.priorDelivered = in.delivered
		in.delivered += 172
		in.rsRTTUs = 27_000
		in.srttUs = 27_000
		in.packetsInFlight = 185
		c.onAck(&p, &in, &out)
		if !c.cruiseLock || c.probeActive {
			t.Fatal("expected cruiseLock to remain locked while standing queue lingers")
		}
		if out.pacingRate < c.bwBps()*95/100 {
			t.Fatalf("pacingRate %d dropped below 95%% of bw %d", out.pacingRate, c.bwBps())
		}
	}

	// Queue underflows flat -> wakes up immediately on the next ACK!
	in.nowUs += 20_000
	in.priorDelivered = in.delivered
	in.delivered += 172
	in.rsRTTUs = 20_000
	in.srttUs = 20_500
	in.packetsInFlight = 170
	c.onAck(&p, &in, &out)
	if c.cruiseLock || !c.probeActive {
		t.Fatalf("expected cruiseLock to unlock and probe immediately when queue drained flat, got cruiseLock=%v probeActive=%v", c.cruiseLock, c.probeActive)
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
	if want := (120 * (100 - p.congLossPct)) / 100; ss != want {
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

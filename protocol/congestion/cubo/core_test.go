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
	in := ackIn{nowUs: usecPerSec, currentPacingRate: pacing, mss: 1200,
		cwnd: 32, cwndClamp: 100_000, ssthresh: infiniteSsthresh,
		rsRTTUs: int32(rttUs), srttUs: rttUs}
	return &c, p, in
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

func TestFlatLossTrialDipsOnePercent(t *testing.T) {
	p := defaultParams()
	c := coreState{phase: phaseActiveProbe, hasRTT: true, minRTTUs: 20_000, targetRate: 10_000}
	c.maxBW.reset(0, 10_000)
	c.ssthresh(&p, 100, 1200, 20_000, false)
	if c.targetRate != 9_900 || c.flatLoss != flatLossSkipPartial || c.fastBaseBW != 10_000 {
		t.Fatalf("flat loss should trial a 1%% dip, got %+v", c)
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
	s.OnPacketSent(now, s.GetCongestionWindow()-mss, 10, mss, true)
	s.OnCongestionEventEx(s.GetCongestionWindow(), now.Add(50*time.Millisecond), nil,
		[]congestion.LostPacketInfo{{PacketNumber: 10, BytesLost: mss}})

	if !s.InRecovery() || s.cwnd != 28 || s.core.targetRate != 9_000 {
		t.Fatalf("loss without an ACK should enter recovery and back off, got window %d target %d", s.cwnd, s.core.targetRate)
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
		in := ackIn{nowUs: usecPerSec, srttUs: rtt, rsRTTUs: rtt, rsIntervalUs: rtt,
			mss: mss, cwnd: 32, cwndClamp: 1_000_000, ssthresh: infiniteSsthresh}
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

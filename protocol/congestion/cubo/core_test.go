package cubo

import (
	"testing"
	"time"

	"github.com/apernet/quic-go/congestion"
	"github.com/apernet/quic-go/monotime"
)

func TestStartupHandsOffToValidatedProbes(t *testing.T) {
	var c coreState
	const mss = 1200
	pacing := c.init(usecPerSec, 20_000, 32, mss)
	in := ackIn{nowUs: usecPerSec, currentPacingRate: pacing, mss: mss,
		cwnd: 32, cwndClamp: 1_000, ssthresh: infiniteSsthresh,
		rsRTTUs: 20_000, srttUs: 20_000, rsIntervalUs: 20_000, ackedPackets: 32}
	var out ackOut
	for range 4 {
		in.nowUs += 20_000
		in.priorDelivered = in.delivered
		in.delivered += in.ackedPackets
		in.rsDeliveredBytes = 32 * mss
		c.onAck(&in, &out)
		in.cwnd, in.currentPacingRate = out.cwnd, out.pacingRate
	}
	if c.mode != modeProbe || !c.probeActive || c.targetRate <= c.safeRate {
		t.Fatalf("flat startup should launch an active probe, got %+v", c)
	}
	candidate, safe := c.targetRate, c.safeRate
	in.nowUs += 20_000
	in.priorDelivered = c.probeDelivered
	in.delivered += in.ackedPackets
	in.rsDeliveredBytes = 34 * mss
	c.onAck(&in, &out)
	if c.probeActive || c.targetRate <= safe || c.targetRate > candidate {
		t.Fatalf("clean delivery should validate the probe, got %+v", c)
	}
}

func TestProbeRejectsPreProbeSamplesAndRestoresSafeRate(t *testing.T) {
	c := coreState{mode: modeProbe, minRTTUs: 20_000, targetRate: 10_000}
	in := ackIn{nowUs: usecPerSec, delivered: 50, ackedPackets: 10,
		srttUs: 20_000, rsRTTUs: 20_000}
	c.advanceProbe(&in, 10_000, true)
	in.nowUs += 20_000
	in.priorDelivered = 49
	c.advanceProbe(&in, 20_000, false)
	if !c.probeActive {
		t.Fatal("a sample starting before the probe must not validate it")
	}
	in.nowUs += 21_000
	c.advanceProbe(&in, 20_000, false)
	if c.probeActive || c.targetRate != 10_000 {
		t.Fatalf("expired probe should restore the safe rate, got %+v", c)
	}
}

func TestLossBackoff(t *testing.T) {
	for _, tt := range []struct {
		name          string
		rtt, wantRate uint32
		ecn           bool
	}{
		{name: "flat delay", rtt: 20_000, wantRate: 9_500},
		{name: "queued loss", rtt: 35_000, wantRate: 8_800},
		{name: "ECN at flat delay", rtt: 20_000, ecn: true, wantRate: 8_800},
	} {
		t.Run(tt.name, func(t *testing.T) {
			c := coreState{mode: modeProbe, minRTTUs: 20_000, targetRate: 10_000}
			c.bw.reset(0, 10_000)
			c.ssthresh(100, 1200, tt.rtt, tt.ecn)
			c.ssthresh(100, 1200, tt.rtt, tt.ecn)
			if c.targetRate != tt.wantRate {
				t.Fatalf("rate after one congestion episode = %d, want %d", c.targetRate, tt.wantRate)
			}
		})
	}
}

func TestRTTRefreshRequiresDrainedSample(t *testing.T) {
	c := coreState{mode: modeProbe, minRTTUs: 20_000, minRTTStampMs: 1_000, targetRate: 10_000}
	c.bw.reset(0, 10_000)
	in := ackIn{nowUs: 11_000_000, mss: 1200, cwnd: 48,
		srttUs: 40_000, rsRTTUs: 40_000, packetsInFlight: 30, ackedPackets: 1}
	c.updateRTT(&in)
	if c.mode != modeProbeRTT {
		t.Fatal("expired baseline with a standing queue should enter RTT refresh")
	}
	c.refreshRTT(&in)
	in.nowUs += 20_000
	in.packetsInFlight, in.rsRTTUs = 4, 25_000
	c.refreshRTT(&in)
	in.nowUs += 160_000
	cwnd := c.refreshRTT(&in)
	if c.mode != modeProbe || c.minRTTUs != 25_000 || cwnd != 48 {
		t.Fatalf("refresh should install the drained sample and restore the window, got RTT %d and window %d", c.minRTTUs, cwnd)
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
	s.core.mode = modeProbe
	s.core.minRTTUs = 20_000
	s.core.targetRate = 10_000
	s.core.bw.reset(0, 10_000)
	s.pacingRate = 10_000 << bwShift
	s.fallbackSRTTUs = 40_000

	now := monotime.Now()
	s.OnPacketSent(now, s.GetCongestionWindow()-mss, 10, mss, true)
	s.OnCongestionEventEx(s.GetCongestionWindow(), now.Add(50*time.Millisecond), nil,
		[]congestion.LostPacketInfo{{PacketNumber: 10, BytesLost: mss}})

	if !s.InRecovery() || s.cwnd != 28 || s.pacingRate != 8_800<<bwShift {
		t.Fatalf("loss without an ACK should enter recovery and back off, got window %d rate %d", s.cwnd, s.pacingRate)
	}
}

func TestStableHoldCapacity(t *testing.T) {
	for _, capacity := range []uint64{450, 500} {
		in := ackIn{nowUs: 1_000_000, srttUs: 20_000, rsRTTUs: 20_000, rsIntervalUs: 20_000, mss: 1250, cwnd: 1000, cwndClamp: 100_000, ssthresh: infiniteSsthresh}
		var c coreState
		delivery := uint64(450 * 125_000)
		c.init(in.nowUs, 10_000, in.cwnd, in.mss)
		c.mode, c.targetRate = modeProbe, uint32(delivery>>bwShift)
		var total uint64
		for round := range 64 {
			in.nowUs += uint64(in.srttUs)
			in.priorDelivered = in.delivered
			in.ackedPackets = uint32(delivery / 62500)
			in.rsDeliveredBytes = uint64(in.ackedPackets) * uint64(in.mss)
			in.delivered += in.ackedPackets
			in.packetsInFlight = in.ackedPackets
			var out ackOut
			c.onAck(&in, &out)
			in.cwnd = out.cwnd
			delivery = min(out.pacingRate, capacity*125_000)
			if round >= 48 {
				total += delivery
			}
		}
		if total/16 < capacity*124_000 || uint64(c.targetRate) > capacity*125_000*104/(100<<bwShift) {
			t.Fatalf("capacity %d Mbps: delivered %.2f Mbps, target %d", capacity, float64(total)/16/125000, c.targetRate)
		}
		t.Logf("capacity %d Mbps: delivered %.2f Mbps", capacity, float64(total)/16/125000)
	}
}

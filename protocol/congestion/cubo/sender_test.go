package cubo

import (
	"testing"
	"time"

	"github.com/apernet/quic-go/congestion"
	"github.com/apernet/quic-go/monotime"
)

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

	if !s.InRecovery() || s.cwnd != 28 || s.core.targetRate != 9_000 {
		t.Fatalf("queued loss should reduce window and target, got window %d target %d", s.cwnd, s.core.targetRate)
	}
	if s.sampler.queue.presentCnt != 0 {
		t.Fatalf("lost packet must be cleaned from sampler queue, remaining %d", s.sampler.queue.presentCnt)
	}

	if s.core.roundLosses != 1 || s.pacingRate >= 10_000<<bwShift {
		t.Fatalf("losses=%d pacing=%d", s.core.roundLosses, s.pacingRate)
	}
}

func TestRecoveryBoundary(t *testing.T) {
	const mss = 1200
	for _, ecn := range []bool{false, true} {
		name := "loss"
		if ecn {
			name = "ECN"
		}
		t.Run(name, func(t *testing.T) {
			s := NewSender(mss)
			s.core.phase = phaseActiveProbe
			s.core.hasRTT = true
			s.core.minRTTUs = 20000
			s.core.maxBW.reset(0, 10000)
			s.core.targetRate = 10000
			s.fallbackSRTTUs = 40000
			now := monotime.Now()
			for pn := congestion.PacketNumber(1); pn <= 3; pn++ {
				s.OnPacketSent(now, congestion.ByteCount(pn)*mss, pn, mss, true)
			}
			event := now.Add(40 * time.Millisecond)
			if ecn {
				s.OnCongestionEvent(1, 0, 3*mss)
				s.OnCongestionEventEx(3*mss, event, []congestion.AckedPacketInfo{{PacketNumber: 1, BytesAcked: mss}}, nil)
				if s.caState != caCWR {
					t.Fatal("ECN did not trigger CWR")
				}
			} else {
				s.OnCongestionEventEx(3*mss, event, nil, []congestion.LostPacketInfo{{PacketNumber: 1, BytesLost: mss}})
			}
			threshold := s.ssthresh
			if threshold != 28 || s.endRecoveryAt != 3 {
				t.Fatalf("threshold %d, boundary %d", threshold, s.endRecoveryAt)
			}
			s.OnCongestionEventEx(2*mss, event, nil, []congestion.LostPacketInfo{{PacketNumber: 2, BytesLost: mss}})
			if s.ssthresh != threshold || !s.InRecovery() {
				t.Fatal("duplicate backoff in one window")
			}
			s.OnPacketSent(event, 2*mss, 4, mss, true)
			s.OnCongestionEventEx(2*mss, event.Add(40*time.Millisecond), []congestion.AckedPacketInfo{{PacketNumber: 4, BytesAcked: mss}}, nil)
			if s.InRecovery() {
				t.Fatal("new packet ACK did not end recovery")
			}
			s.OnPacketSent(event.Add(4*time.Second), 2*mss, 5, mss, true)
			s.OnCongestionEventEx(2*mss, event.Add(5*time.Second), nil, []congestion.LostPacketInfo{{PacketNumber: 5, BytesLost: mss}})
			if !s.InRecovery() || s.endRecoveryAt != 5 || s.cwnd == s.cwndClamp {
				t.Fatal("later loss did not start a bounded recovery")
			}
		})
	}
}

func TestLossProbeStopsOnCongestion(t *testing.T) {
	c, _, in := newTestCore(50000)
	c.phase = phaseActiveProbe
	c.lossy = 2
	c.hasRTT = true
	c.minRTTUs = 50000
	c.maxBW.reset(0, 10000)
	in.ackedSacked = 2
	in.caState = caRecovery
	if !c.canProbeLoss(&in) {
		t.Fatal("expected a flat-delay recovery probe")
	}
	in.rsRTTUs = 90000
	if c.canProbeLoss(&in) {
		t.Fatal("probing with queue buildup")
	}
	in.rsRTTUs = 50000
	for _, state := range []caState{caCWR, caOpen, caLoss} {
		in.caState = state
		if c.canProbeLoss(&in) {
			t.Fatalf("probing in state %d", state)
		}
	}
}

func TestECNStopsLossProbeWithinRecovery(t *testing.T) {
	const mss = 1250
	const rtt = 50 * time.Millisecond
	const baseline = 10000 << bwShift
	s := NewSender(mss)
	s.core.phase = phaseActiveProbe
	s.core.hasRTT = true
	s.core.minRTTUs = 50000
	s.core.maxBW.reset(0, 10000)
	s.core.targetRate = 10000
	s.fallbackSRTTUs = 50000
	now := monotime.Now()
	for pn := congestion.PacketNumber(1); pn <= 10; pn++ {
		s.OnPacketSent(now, congestion.ByteCount(pn)*mss, pn, mss, true)
	}
	s.OnCongestionEventEx(10*mss, now.Add(rtt), nil, []congestion.LostPacketInfo{{PacketNumber: 1, BytesLost: mss}})
	threshold := s.ssthresh
	for pn := congestion.PacketNumber(2); pn <= 4; pn++ {
		flight := congestion.ByteCount(11-pn) * mss
		if pn != 3 {
			s.OnCongestionEvent(pn, 0, flight)
		}
		s.OnCongestionEventEx(flight, now.Add(rtt), []congestion.AckedPacketInfo{{PacketNumber: pn, BytesAcked: mss}}, nil)
		if s.pacingRate > baseline {
			t.Errorf("ACK %d: ECN did not stop loss probe: pacing=%d, baseline=%d", pn, s.pacingRate, baseline)
		}
		if s.ssthresh != threshold || s.endRecoveryAt != 10 || !s.InRecovery() {
			t.Fatal("ECN restarted or ended the same recovery episode")
		}
	}
}

func TestStartupAfterSparseRequests(t *testing.T) {
	const mss = 1250
	const rtt = 120 * time.Millisecond
	s := NewSender(mss)
	now := monotime.Now()
	for pn := congestion.PacketNumber(1); pn <= 10; pn++ {
		s.OnPacketSent(now, 300, pn, 300, true)
		now = now.Add(rtt)
		s.OnCongestionEventEx(300, now, []congestion.AckedPacketInfo{{PacketNumber: pn, BytesAcked: 300, ReceivedTime: now}}, nil)
		now = now.Add(rtt)
	}
	t.Logf("phase=%v cwnd=%d pacing=%d B/s", s.core.phase, s.cwnd, s.pacerRateBps())
	if s.core.phase != phaseFastStart || s.core.fastBaseBW != 0 || s.pacerRateBps() < initialCwndPackets*mss*1000/120 {
		t.Fatal("small control requests exhausted startup before bulk transfer")
	}

	window := s.GetCongestionWindow()
	for flight, pn := congestion.ByteCount(mss), congestion.PacketNumber(11); flight <= window; flight, pn = flight+mss, pn+1 {
		s.OnPacketSent(now, flight, pn, mss, true)
	}
	now = now.Add(rtt)
	s.OnCongestionEventEx(window, now, []congestion.AckedPacketInfo{{PacketNumber: 11, BytesAcked: mss, ReceivedTime: now}}, nil)
	if s.core.fastBaseBW == 0 {
		t.Fatal("full window did not establish the startup bandwidth baseline")
	}
}

package cubo

import (
	"testing"
	"time"

	"github.com/apernet/quic-go/congestion"
	"github.com/apernet/quic-go/monotime"
)

func TestECNDrainRateDoesNotCompound(t *testing.T) {
	for _, tc := range []struct {
		name string
		mark congestion.PacketNumber
	}{
		{"first ACK", 2}, {"established estimate", 10},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const mss = 1250
			s := NewSender(mss)
			start := monotime.Now()
			for pn := congestion.PacketNumber(1); pn <= 32; pn++ {
				s.OnPacketSent(start.Add(time.Duration(pn)*100*time.Microsecond), congestion.ByteCount(pn)*mss, pn, mss, true)
			}
			var drainRate uint64
			for pn := congestion.PacketNumber(2); pn <= 32; pn += 2 {
				flight := congestion.ByteCount(34-pn) * mss
				if pn == tc.mark {
					s.OnCongestionEvent(pn, 0, flight)
				}
				now := start.Add(10*time.Millisecond + time.Duration(pn)*100*time.Microsecond)
				s.OnCongestionEventEx(flight, now, []congestion.AckedPacketInfo{
					{PacketNumber: pn - 1, BytesAcked: mss}, {PacketNumber: pn, BytesAcked: mss},
				}, nil)
				if pn == tc.mark {
					drainRate = s.pacingRate
					if s.core.phase != phaseDrain || drainRate <= 1 || drainRate >= s.core.bwBps() {
						t.Fatalf("ACK %d: unexpected drain phase=%d rate=%d bandwidth=%d", pn, s.core.phase, drainRate, s.core.bwBps())
					}
				}
				// 同一轮中带宽样本只增不减，单次 CE 不应在后续 ACK 上重复乘排空增益。
				if pn > tc.mark && pn <= 16 && (s.core.phase != phaseDrain || s.pacingRate != drainRate) {
					t.Fatalf("ACK %d: drain rate changed from %d to %d", pn, drainRate, s.pacingRate)
				}
			}
			if s.core.phase != phaseActiveProbe || s.pacingRate <= drainRate {
				t.Fatal("did not resume after draining")
			}
		})
	}
}

func TestMTUProbeLossAccounting(t *testing.T) {
	for _, tc := range []struct {
		name   string
		normal bool
	}{
		{"probe only", false}, {"mixed losses", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := NewSender(1200)
			now := monotime.Now()
			s.OnPacketSent(now, 1400, 1, 1400, true)
			// 即使收到反馈前 MTU 已更新，也要按发送时的上限判断。
			s.SetMaxDatagramSize(1400)
			lost := []congestion.LostPacketInfo{{PacketNumber: 1, BytesLost: 1400}}
			if tc.normal {
				s.OnPacketSent(now, 2800, 2, 1400, true)
				s.OnCongestionEvent(2, 1400, 2800)
				lost = append(lost, congestion.LostPacketInfo{PacketNumber: 2, BytesLost: 1400})
			}
			s.OnCongestionEventEx(congestion.ByteCount(len(lost))*1400, now.Add(30*time.Millisecond), nil, lost)
			if s.sampler.queue.presentCnt != 0 || s.InRecovery() != tc.normal || s.core.roundLosses != uint32(len(lost)-1) {
				t.Fatalf("pending=%d recovery=%v losses=%d", s.sampler.queue.presentCnt, s.InRecovery(), s.core.roundLosses)
			}
		})
	}
}

func TestSamplerLargeGapAndReuse(t *testing.T) {
	q := newPacketQueue(initialQueueCapacity)
	q.emplace(1, sentPacketState{})
	q.emplace(maxTrackedQueueSpan, sentPacketState{})
	q.emplace(1+maxTrackedQueueSpan, sentPacketState{})
	if len(q.ring) > maxTrackedQueueSpan {
		t.Errorf("span boundary allocated %d slots", len(q.ring))
	}
	q.emplace(2+maxTrackedQueueSpan, sentPacketState{})
	if _, ok := q.take(1); ok {
		t.Fatal("stale packet retained")
	}
	for _, pn := range []congestion.PacketNumber{maxTrackedQueueSpan, 1 + maxTrackedQueueSpan, 2 + maxTrackedQueueSpan} {
		if _, ok := q.take(pn); !ok {
			t.Fatalf("lost recent packet %d", pn)
		}
	}
	if !q.empty() || q.presentCnt != 0 || cap(q.ring) > initialQueueCapacity {
		t.Fatalf("empty queue retained %d slots", cap(q.ring))
	}
	q.emplace(3+maxTrackedQueueSpan, sentPacketState{size: 1200})
	if p, ok := q.take(3 + maxTrackedQueueSpan); !ok || p.size != 1200 {
		t.Fatal("cannot reuse queue")
	}
}

func TestPacingDeadlineAndBudget(t *testing.T) {
	const mss = 1200
	s := NewSender(mss)
	now := monotime.Now()
	if !s.TimeUntilSend(0).IsZero() || !s.HasPacingBudget(now) {
		t.Fatal("new sender should have a burst budget")
	}
	s.pacingRate = 0
	for i := range pacerMaxBurstPackets {
		s.OnPacketSent(now, congestion.ByteCount(i+1)*mss, congestion.PacketNumber(i), mss, true)
	}
	due := s.TimeUntilSend(0)
	want := time.Duration((mss*nsPerSec + minPacingBps - 1) / minPacingBps)
	if due.Sub(now) != want || s.HasPacingBudget(due.Add(-time.Nanosecond)) || !s.HasPacingBudget(due) {
		t.Fatalf("budget must recover exactly at %v, got %v", want, due.Sub(now))
	}
	s.pacingRate = 10_000_000
	if got := s.TimeUntilSend(0).Sub(now); got != congestion.MinPacingDelay {
		t.Fatalf("fast sender delay=%s", got)
	}
}

type testRTTStats struct {
	congestion.RTTStatsProvider
	srtt, latest time.Duration
}

func (r testRTTStats) SmoothedRTT() time.Duration { return r.srtt }
func (r testRTTStats) LatestRTT() time.Duration   { return r.latest }

func TestRTTProviderAndShortRTTCap(t *testing.T) {
	s := NewSender(1200)
	s.SetRTTStatsProvider(testRTTStats{srtt: time.Millisecond, latest: 800 * time.Microsecond})
	if !s.InSlowStart() || s.core.minRTTUs != 1000 || s.pacingRate != 115200000 {
		t.Fatalf("startup minRTT=%d rate=%d", s.core.minRTTUs, s.pacingRate)
	}
	if s.sampleRTTUs(900, true) != 800 || s.sampleRTTUs(700, true) != 700 || s.sampleRTTUs(-1, false) != -1 {
		t.Fatal("invalid RTT sample selection")
	}
	in := ackIn{cwnd: 32, mss: 1200, rsIntervalUs: 1, rsDelivered: 1000, maxPacingRate: 6400000}
	if got := s.core.sampleBW64(&in, in.mss, 0); got != 100001 {
		t.Fatalf("short RTT bandwidth cap=%d", got)
	}
}

func TestDatagramResizeAndTimeout(t *testing.T) {
	s := NewSender(1200)
	s.cwnd, s.ssthresh, s.core.savedCwnd = 100, 80, 60
	s.SetMaxDatagramSize(1500)
	s.SetMaxDatagramSize(1500)
	if s.GetCongestionWindow() != 120000 || s.ssthresh != 64 || s.core.savedCwnd != 48 || s.pacer.maxDatagramSize != 1500 {
		t.Fatalf("rescaled window=%d threshold=%d saved=%d mss=%d", s.GetCongestionWindow(), s.ssthresh, s.core.savedCwnd, s.pacer.maxDatagramSize)
	}
	s.OnPacketSent(monotime.Now(), 1500, 9, 1500, true)
	s.OnRetransmissionTimeout(false)
	if s.InRecovery() || s.cwnd != 80 {
		t.Fatal("timeout without retransmission changed the window")
	}
	s.OnRetransmissionTimeout(true)
	if s.caState != caLoss || s.endRecoveryAt != 9 || s.GetCongestionWindow() != 6000 || s.pacingRate != 100000 {
		t.Fatalf("timeout state=%d boundary=%d window=%d rate=%d", s.caState, s.endRecoveryAt, s.GetCongestionWindow(), s.pacingRate)
	}
}

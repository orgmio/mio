package bbr

import (
	"sync"
	"testing"
	"time"

	"github.com/apernet/quic-go/congestion"
	"github.com/apernet/quic-go/monotime"
)

type testRTTStats struct {
	minRTT time.Duration
	latest time.Duration
	srtt   time.Duration
}

func (r *testRTTStats) MinRTT() time.Duration        { return r.minRTT }
func (r *testRTTStats) LatestRTT() time.Duration     { return r.latest }
func (r *testRTTStats) SmoothedRTT() time.Duration   { return r.srtt }
func (r *testRTTStats) MeanDeviation() time.Duration { return 5 * time.Millisecond }
func (r *testRTTStats) MaxAckDelay() time.Duration   { return 25 * time.Millisecond }
func (r *testRTTStats) PTO(bool) time.Duration       { return r.srtt + 40*time.Millisecond }
func (r *testRTTStats) UpdateRTT(time.Duration, time.Duration) {
}
func (r *testRTTStats) SetMaxAckDelay(time.Duration) {}
func (r *testRTTStats) SetInitialRTT(time.Duration)  {}

func TestSenderStatsAndMaxPacingRate(t *testing.T) {
	s := NewSender(1250)
	rtt := &testRTTStats{minRTT: 50 * time.Millisecond, latest: 55 * time.Millisecond, srtt: 52 * time.Millisecond}
	s.SetRTTStatsProvider(rtt)

	now := monotime.Now()
	s.OnPacketSent(now, 1250, 1, 1250, true)
	s.OnPacketSent(now.Add(time.Millisecond), 2500, 2, 1250, true)

	s.OnCongestionEventEx(
		2500,
		now.Add(55*time.Millisecond),
		[]congestion.AckedPacketInfo{{PacketNumber: 1, BytesAcked: 1250}},
		[]congestion.LostPacketInfo{{PacketNumber: 2, BytesLost: 1250}},
	)
	st := s.Stats()
	if st.Acked != 1 || st.Lost != 1 {
		t.Fatalf("确认或丢包计数异常: %+v", st)
	}
	if st.SRTT != 52*time.Millisecond || st.MinRTT <= 0 {
		t.Fatalf("RTT 快照异常: %+v", st)
	}

	s.SetMaxPacingRate(200_000)
	if got := s.bandwidthForPacer(); got != 200_000 {
		t.Fatalf("未应用最大发送速率上限: got=%d want=200000", got)
	}
	s.SetMaxPacingRate(1000)
	if got := s.bandwidthForPacer(); got != minBps {
		t.Fatalf("低于最小速率保底: got=%d want=%d", got, minBps)
	}
}

func TestSenderSetMaxDatagramSizeShrinkAndRace(t *testing.T) {
	s := NewSender(1400)
	s.SetMaxDatagramSize(1200)
	if s.maxDatagramSize != 1200 {
		t.Fatalf("MTU 缩小未生效: %d", s.maxDatagramSize)
	}
	s.SetMaxDatagramSize(0)
	if s.maxDatagramSize != 1200 {
		t.Fatalf("非法 MTU 被接受: %d", s.maxDatagramSize)
	}

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := range 200 {
			s.SetMaxPacingRate(uint64(100_000 + i*1000))
		}
	}()
	go func() {
		defer wg.Done()
		for range 200 {
			_ = s.bandwidthForPacer()
			_ = s.Stats()
		}
	}()
	wg.Wait()
}

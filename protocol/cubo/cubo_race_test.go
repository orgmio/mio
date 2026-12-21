package cubo

import (
	"sync"
	"testing"
	"time"

	"github.com/apernet/quic-go/congestion"
	"github.com/apernet/quic-go/monotime"
)

// 回归测试：HTTP/3 /auth 线程并发调用 SetMaxPacingRate 时，不得与 quic-go 主循环产生数据竞争。
func TestCuboConcurrentSetMaxPacingRateRace(t *testing.T) {
	s := NewSender(1200)
	now := monotime.Now()
	const pkt = congestion.ByteCount(1200)

	var wg sync.WaitGroup
	stop := make(chan struct{})

	wg.Go(func() {
		for i := uint64(1); ; i++ {
			select {
			case <-stop:
				return
			default:
				s.SetMaxPacingRate((i%10 + 1) * 1_000_000)
			}
		}
	})

	var pn congestion.PacketNumber
	for range 500 {
		pn++
		now = now.Add(time.Millisecond)
		s.OnPacketSent(now, pkt*8, pn, pkt, true)
		_ = s.HasPacingBudget(now)
		_ = s.TimeUntilSend(pkt * 8)
		s.OnCongestionEventEx(pkt*9, now.Add(30*time.Millisecond), []congestion.AckedPacketInfo{{
			PacketNumber: pn,
			BytesAcked:   pkt,
			ReceivedTime: now.Add(30 * time.Millisecond),
		}}, nil)
	}
	close(stop)
	wg.Wait()
}

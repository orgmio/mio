package cubo

import (
	"testing"
	"time"

	"github.com/apernet/quic-go/congestion"
	"github.com/apernet/quic-go/monotime"
)

func TestSamplerRetainsReorderedPackets(t *testing.T) {
	sampler := newRateSampler()
	start := monotime.Now()
	for i := range 5 {
		sampler.onPacketSent(start.Add(time.Duration(i)*time.Millisecond),
			congestion.ByteCount(i*1200), congestion.PacketNumber(i), 1200, 1200, true)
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

package client

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/apernet/quic-go"
	"github.com/orgmio/mio/config"
	"github.com/orgmio/mio/protocol"
)

func TestLinkQuality(t *testing.T) {
	for _, tc := range []struct {
		name           string
		rx, lost, peak uint64
		rtt            time.Duration
		want           bool
	}{
		{"idle", 0, 50, 8 << 20, time.Second, false},
		{"steady", 350 << 10, 0, 0, 100 * time.Millisecond, false},
		{"loss", 350 << 10, 20, 0, 100 * time.Millisecond, true},
		{"collapse", 350 << 10, 0, 8 << 20, 100 * time.Millisecond, true},
		{"queue", 350 << 10, 0, 0, time.Second, true},
		{"fast", 6 << 20, 30, 0, time.Second, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			q := linkQuality{peak: tc.peak}
			cur := quic.ConnectionStats{BytesReceived: tc.rx, PacketsSent: 100, PacketsLost: tc.lost, MinRTT: 100 * time.Millisecond, SmoothedRTT: tc.rtt}
			for i := 1; i <= 5; i++ {
				if q.observe(quic.ConnectionStats{}, cur) != (i == 5 && tc.want) {
					t.Fatalf("window %d", i)
				}
			}
			if q.observe(cur, cur) || q.bad != 0 {
				t.Fatal("idle window did not reset streak")
			}
		})
	}
}

func TestDegradedSelection(t *testing.T) {
	s := &quicSession{}
	d := Dialer{transport: config.TransportAuto, quic: s}
	for _, degraded := range []bool{false, true, false} {
		s.degraded = degraded
		if (d.selectedQUIC() == nil) != degraded || d.quic != s {
			t.Fatal("unexpected session selection")
		}
	}
}

func TestProbeLink(t *testing.T) {
	if probeLink(t.Context(), time.Millisecond, func(ctx context.Context, r protocol.StreamRequest) (net.Conn, error) {
		if !r.ProbeEarlyTCP {
			t.Fatal("expected internal probe")
		}
		<-ctx.Done()
		return nil, ctx.Err()
	}) {
		t.Fatal("timeout accepted")
	}
}

func TestPreferTCP(t *testing.T) {
	for _, tc := range []struct {
		tcp, udp, baseline int64
		want               bool
	}{
		{100, 100, 100, false}, {124, 100, 100, false}, {125, 100, 100, true}, {125, 80, 110, false}, {0, 100, 100, false}, {200, 0, 100, false},
	} {
		if preferTCP(tc.tcp, tc.udp, tc.baseline) != tc.want {
			t.Errorf("unexpected decision for %+v", tc)
		}
	}
}

func TestProbeDelay(t *testing.T) {
	var delay time.Duration
	for _, seconds := range []time.Duration{15, 30, 60, 120, 120} {
		delay = probeDelay(delay)
		if delay != seconds*time.Second {
			t.Fatalf("unexpected delay %v", delay)
		}
	}
}

func TestSkipBackgroundProbe(t *testing.T) {
	d := Dialer{ctx: t.Context(), quic: &quicSession{degraded: true}}
	if d.startProbe(false) != nil {
		t.Fatal("unexpected background probe")
	}
}

func BenchmarkDegradedProbe(b *testing.B) {
	d := Dialer{ctx: b.Context(), quic: &quicSession{degraded: true}}
	for b.Loop() {
		d.startProbe(false)
	}
}

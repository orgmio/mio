package client

import (
	"context"
	"io"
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
			q := linkQuality{down: directionQuality{peak: tc.peak}}
			cur := quic.ConnectionStats{BytesReceived: tc.rx, PacketsSent: 100, PacketsLost: tc.lost, MinRTT: 100 * time.Millisecond, SmoothedRTT: tc.rtt}
			for i := 1; i <= 5; i++ {
				if q.observe(quic.ConnectionStats{}, cur) != (i == 5 && tc.want) {
					t.Fatalf("window %d", i)
				}
			}
			if q.observe(cur, cur) || q.down.bad != 0 {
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

func TestBroadbandCollapse(t *testing.T) {
	q := linkQuality{down: directionQuality{peak: 37_500_000}}
	for i := 0; i < 5; i++ {
		if q.observe(quic.ConnectionStats{}, quic.ConnectionStats{BytesReceived: 1_250_000}) != (i == 4) {
			t.Fatal("missed sustained broadband collapse")
		}
	}
}

func TestUploadAndIdle(t *testing.T) {
	var q linkQuality
	q.observe(quic.ConnectionStats{}, quic.ConnectionStats{BytesSent: 6_250_000})
	for i := 0; i < 5; i++ {
		bad := q.observe(quic.ConnectionStats{}, quic.ConnectionStats{BytesReceived: 3_000_000, BytesSent: 400_000})
		if bad != (i == 4) {
			t.Fatal("upload collapse", i)
		}
	}
	if !q.upload || q.selected().bytes != 2_000_000 {
		t.Fatal("wrong upload baseline")
	}
	for range 5 {
		if q.observe(quic.ConnectionStats{}, quic.ConnectionStats{}) {
			t.Fatal("idle triggered throughput comparison")
		}
	}
	if q.silent != 5 {
		t.Fatal("missing liveness check")
	}
}

func TestConfirmTCP(t *testing.T) {
	for _, tc := range []struct {
		timeouts int
		want     bool
	}{{0, false}, {1, false}, {2, true}} {
		calls := 0
		got := confirmTCP(t.Context(), func() (bool, bool) { calls++; return false, calls <= tc.timeouts })
		if got != tc.want || calls != min(tc.timeouts+1, 2) {
			t.Fatalf("timeouts=%d got=%v calls=%d", tc.timeouts, got, calls)
		}
	}
}

func TestUploadProbeRate(t *testing.T) {
	c, s := net.Pipe()
	defer c.Close()
	go func() {
		defer s.Close()
		var b [1]byte
		if _, err := io.ReadFull(s, b[:]); err != nil || b[0] != protocol.ProbeStartUpload {
			return
		}
		protocol.WriteReply(s, true)
		if _, err := io.CopyN(io.Discard, s, protocol.ProbeSize); err == nil {
			protocol.WriteReply(s, true)
		}
	}()
	deadline := time.Now().Add(2 * time.Second)
	if err := prepareUpload(c, deadline); err != nil {
		t.Fatal(err)
	}
	if rate, err := probeRate(c, deadline, true); err != nil || rate <= 0 {
		t.Fatal(rate, err)
	}
}

func TestUnsupportedUploadIsNotTimeout(t *testing.T) {
	c, s := net.Pipe()
	defer c.Close()
	go func() { var b [1]byte; s.Read(b[:]); s.Close() }()
	err := prepareUpload(c, time.Now().Add(time.Second))
	if err == nil || probeTimeout(err) {
		t.Fatal("legacy peer mistaken for timeout", err)
	}
}

func TestSlowDownloadIsTimeout(t *testing.T) {
	c, s := net.Pipe()
	defer c.Close()
	defer s.Close()
	go func() { var b [1]byte; s.Read(b[:]) }()
	rate, err := probeRate(c, time.Now().Add(20*time.Millisecond), false)
	if rate != 0 || !probeTimeout(err) {
		t.Fatal(rate, err)
	}
}

func TestQualityAcrossTransfers(t *testing.T) {
	for _, upload := range []bool{false, true} {
		for _, overlap := range []bool{false, true} {
			var s quicSession
			var q linkQuality
			sample := func(n uint64) bool {
				stats := quic.ConnectionStats{BytesReceived: n, BytesSent: n / 40}
				if upload {
					stats.BytesReceived, stats.BytesSent = stats.BytesSent, stats.BytesReceived
				}
				return s.observeQuality(&q, quic.ConnectionStats{}, stats)
			}
			s.streamStarted()
			sample(37_500_000)
			if overlap {
				s.streamStarted()
			}
			s.streamEnded()
			if !overlap {
				s.streamStarted()
			}
			for i := 1; i <= 6; i++ {
				if got := sample(1_250_000); got != (overlap && i >= 5) {
					t.Fatalf("upload=%v overlap=%v sample=%d probe=%v", upload, overlap, i, got)
				}
			}
			s.streamEnded()
		}
	}
}

func TestQualityAcrossBusyShortStreams(t *testing.T) {
	var s quicSession
	var q linkQuality
	for i := 1; i <= 5; i++ {
		s.streamStarted()
		s.streamEnded()
		// Even successive short transfers must detect sustained loss.
		cur := quic.ConnectionStats{BytesReceived: 350 << 10, PacketsSent: 100, PacketsLost: 20}
		if s.observeQuality(&q, quic.ConnectionStats{}, cur) != (i == 5) {
			t.Fatalf("loss sample %d", i)
		}
	}
}

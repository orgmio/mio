package client

import (
	"context"
	"io"
	"log/slog"
	"net"
	"time"

	"github.com/apernet/quic-go"
	"github.com/orgmio/mio/protocol"
)

const sampleInterval = time.Second

type linkQuality struct {
	peak  uint64
	bad   int
	bytes uint64
	good  int
}

func probeDelay(previous time.Duration) time.Duration {
	return min(max(15*time.Second, 2*previous), 2*time.Minute)
}

func (q *linkQuality) observe(prev, cur quic.ConnectionStats) bool {
	rx := cur.BytesReceived - prev.BytesReceived
	sent := cur.PacketsSent - prev.PacketsSent
	// QUIC can undo a loss declaration after a late ACK.
	lost := max(cur.PacketsLost, prev.PacketsLost) - prev.PacketsLost
	congested := sent >= 11 && lost*10 >= sent
	delayed := cur.MinRTT > 0 && cur.SmoothedRTT > max(3*cur.MinRTT, cur.MinRTT+150*time.Millisecond)
	if rx >= 32<<10 {
		q.peak = max(rx, q.peak*59/60)
	}
	if rx >= 32<<10 && rx < 512<<10 && (congested || delayed || rx*4 < q.peak) {
		q.bad++
		q.bytes += rx
	} else {
		q.bad = 0
		q.bytes = 0
	}
	return q.bad >= 5
}

func probeLink(ctx context.Context, timeout time.Duration, dial func(context.Context, protocol.StreamRequest) (net.Conn, error)) bool {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	conn, err := dial(ctx, protocol.StreamRequest{ProbeEarlyTCP: true})
	if err != nil {
		return false
	}
	conn.Close()
	return true
}

// Start both downloads after setup so a cold TCP handshake does not skew the rates.
func downloadRate(conn net.Conn, deadline time.Time) int64 {
	if conn.SetDeadline(deadline) != nil {
		return 0
	}
	start := time.Now()
	if _, err := conn.Write([]byte{1}); err != nil {
		return 0
	}
	if _, err := io.CopyN(io.Discard, conn, protocol.ProbeSize); err != nil {
		return 0
	}
	return int64(protocol.ProbeSize / time.Since(start).Seconds())
}

func preferTCP(tcp, udp, baseline int64) bool {
	return udp > 0 && tcp*4 >= max(udp, baseline)*5
}

func (d *Dialer) fasterTCP(ctx context.Context, s *quicSession, baseline int64) bool {
	ctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	req := protocol.StreamRequest{ProbeDownload: true}
	tcp, err := d.tcp.dial(ctx, req, false)
	if err != nil {
		return false
	}
	defer tcp.Close()
	udp, err := s.dialStream(ctx, req)
	if err != nil {
		return false
	}
	defer udp.Close()
	deadline := time.Now().Add(4 * time.Second)
	result := make(chan int64, 1)
	go func() { result <- downloadRate(tcp, deadline) }()
	udpRate := downloadRate(udp, deadline)
	tcpRate := <-result
	slog.Debug("outbound/mio: download probe", "tcp_Bps", tcpRate, "quic_Bps", udpRate, "baseline_Bps", baseline)
	return preferTCP(tcpRate, udpRate, baseline)
}

func (d *Dialer) monitorQUIC(s *quicSession) {
	ctx := s.conn.Context()
	ticker := time.NewTicker(sampleInterval)
	defer ticker.Stop()
	prev := s.conn.ConnectionStats()
	var quality linkQuality
	var next time.Time
	var retry time.Duration
	cooldown := 30 * time.Second
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		cur := s.conn.ConnectionStats()
		bad := quality.observe(prev, cur)
		prev = cur
		if !s.degraded && quality.bad == 0 {
			retry = 0
		}
		if time.Now().Before(next) {
			continue
		}
		if s.degraded {
			if bad || !probeLink(ctx, max(500*time.Millisecond, 3*cur.MinRTT), s.dialStream) {
				quality.good = 0
				next = time.Now().Add(15 * time.Second)
				continue
			}
			quality.good++
			if quality.good < 2 {
				next = time.Now().Add(3 * time.Second)
				continue
			}
		} else {
			if !bad {
				continue
			}
			faster := d.fasterTCP(ctx, s, int64(quality.bytes/uint64(quality.bad)))
			// Exclude probe traffic and partial windows from the next decision.
			prev = s.conn.ConnectionStats()
			ticker.Reset(sampleInterval)
			if !faster {
				quality.bad, quality.bytes = 0, 0
				retry = probeDelay(retry)
				next = time.Now().Add(retry)
				continue
			}
		}
		d.mu.Lock()
		if d.quic != s || ctx.Err() != nil || d.ctx.Err() != nil {
			d.mu.Unlock()
			return
		}
		s.degraded = !s.degraded
		d.mu.Unlock()
		quality = linkQuality{}
		retry = 0
		if s.degraded {
			next = time.Now().Add(cooldown)
			slog.Info("outbound/mio: transport selected", "transport", "TCP", "reason", "TCP faster", "cooldown", cooldown, "rtt", cur.SmoothedRTT)
			cooldown = min(2*cooldown, 5*time.Minute)
		} else {
			slog.Info("outbound/mio: transport selected", "transport", "QUIC", "reason", "probes passed")
		}
	}
}

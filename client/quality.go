package client

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"os"
	"time"

	"github.com/apernet/quic-go"
	"github.com/orgmio/mio/protocol"
)

const sampleInterval = time.Second

type directionQuality struct {
	peak, bytes uint64
	bad         int
}

func (d *directionQuality) sample(n, other uint64, impaired bool) {
	d.peak = d.peak * 59 / 60
	// Avoid triggering on the small reverse flow of ACKs and keepalives.
	if n > 0 && n >= other/16 && (n >= 1024 || impaired || d.bad > 0) {
		d.peak = max(d.peak, n)
		if n*4 < d.peak || (impaired && n < 512<<10) {
			d.bad++
			d.bytes += n
			return
		}
	}
	d.bad, d.bytes = 0, 0
}

type linkQuality struct {
	down, up       directionQuality
	good, silent   int
	active, upload bool
}

func (q *linkQuality) selected() *directionQuality {
	if q.upload {
		return &q.up
	}
	return &q.down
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
	tx := cur.BytesSent - prev.BytesSent
	q.down.sample(rx, tx, congested || delayed)
	q.up.sample(tx, rx, congested || delayed)
	if max(rx, tx) >= 1024 {
		q.active = true
		q.silent = 0
	} else if q.active {
		q.silent++
	}
	if max(rx, tx) > 0 {
		q.upload = q.up.bad > q.down.bad || (q.up.bad == q.down.bad && tx > rx)
	}
	return max(q.down.bad, q.up.bad) >= 5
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

// The upload handshake is optional. Older servers close the probe stream.
func prepareUpload(conn net.Conn, deadline time.Time) error {
	if err := conn.SetDeadline(deadline); err != nil {
		return err
	}
	_, err := conn.Write([]byte{protocol.ProbeStartUpload})
	if err != nil {
		return err
	}
	return protocol.ReadReply(conn)
}

func probeRate(conn net.Conn, deadline time.Time, upload bool) (int64, error) {
	if err := conn.SetDeadline(deadline); err != nil {
		return 0, err
	}
	start := time.Now()
	if upload {
		var block [16 << 10]byte
		for sent := 0; sent < protocol.ProbeSize; sent += len(block) {
			if _, err := conn.Write(block[:]); err != nil {
				return 0, err
			}
		}
		if err := protocol.ReadReply(conn); err != nil {
			return 0, err
		}
	} else {
		if _, err := conn.Write([]byte{protocol.ProbeStartDownload}); err != nil {
			return 0, err
		}
		if _, err := io.CopyN(io.Discard, conn, protocol.ProbeSize); err != nil {
			return 0, err
		}
	}
	return int64(protocol.ProbeSize / time.Since(start).Seconds()), nil
}

func preferTCP(tcp, udp, baseline int64) bool {
	return udp > 0 && tcp*4 >= max(udp, baseline)*5
}

// Require two consecutive QUIC timeouts with successful TCP transfers.
// An unsupported probe, local cancellation or failed TCP is inconclusive.
func confirmTCP(ctx context.Context, compare func() (bool, bool)) bool {
	for attempt := 0; attempt < 2; attempt++ {
		faster, timeout := compare()
		if ctx.Err() != nil {
			return false
		}
		if !timeout {
			return faster
		}
	}
	return true
}

func (d *Dialer) compareRates(ctx context.Context, s *quicSession, baseline int64, upload bool) (faster, timeout bool) {
	// Warm up TCP before starting the server's bounded probe window.
	warm, cancelWarm := context.WithTimeout(ctx, 4*time.Second)
	_, warmErr := d.tcp.session(warm)
	cancelWarm()
	if warmErr != nil {
		return false, false
	}
	req := protocol.StreamRequest{ProbeDownload: true}
	udpCtx, stop := context.WithTimeout(ctx, 4*time.Second)
	defer stop()
	udp, udpErr := s.dialStream(udpCtx, req)
	if udpErr == nil {
		defer udp.Close()
		if upload {
			udpErr = prepareUpload(udp, time.Now().Add(4*time.Second))
		}
	}
	if ctx.Err() != nil || (udpErr != nil && !probeTimeout(udpErr)) {
		return false, false
	}
	setup, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	tcp, err := d.tcp.dial(setup, req, false)
	if err != nil {
		return false, false
	}
	defer tcp.Close()
	if upload && prepareUpload(tcp, time.Now().Add(4*time.Second)) != nil {
		return false, false
	}
	deadline := time.Now().Add(4 * time.Second)
	result := make(chan int64, 1)
	go func() { rate, _ := probeRate(tcp, deadline, upload); result <- rate }()
	var udpRate int64
	if udpErr == nil {
		udpRate, udpErr = probeRate(udp, deadline, upload)
	}
	tcpRate := <-result
	slog.Debug("outbound/mio: throughput probe", "upload", upload, "tcp_Bps", tcpRate, "quic_Bps", udpRate, "baseline_Bps", baseline, "err", udpErr)
	return preferTCP(tcpRate, udpRate, baseline), tcpRate > 0 && probeTimeout(udpErr)
}

func probeTimeout(err error) bool {
	return errors.Is(err, os.ErrDeadlineExceeded) || errors.Is(err, context.DeadlineExceeded)
}

func (s *quicSession) observeQuality(q *linkQuality, prev, cur quic.ConnectionStats) bool {
	if !s.wentIdle.Swap(false) {
		return q.observe(prev, cur)
	}
	// 全部业务流结束后，新流的带宽需求可能不同。跨越边界的样本含有旧流的
	// 尾部数据，不用它建立新峰值，仍然检测丢包、排队和静默。
	q.down.peak, q.up.peak = 0, 0
	bad := q.observe(prev, cur)
	q.down.peak, q.up.peak = 0, 0
	return bad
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
		slog.Debug("outbound/mio: QUIC sample", "rx_bytes", cur.BytesReceived-prev.BytesReceived, "tx_bytes", cur.BytesSent-prev.BytesSent, "rtt", cur.SmoothedRTT)
		bad := s.observeQuality(&quality, prev, cur)
		prev = cur
		if !s.degraded && quality.selected().bad == 0 {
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
			if !bad && quality.silent < 5 {
				continue
			}
			// A quiet session gets one small liveness check, never a bandwidth
			// comparison merely because a transfer ended.
			if !bad {
				quality.active = false
				quality.silent = 0
				if probeLink(ctx, max(time.Second, 3*cur.MinRTT), s.dialStream) {
					prev = s.conn.ConnectionStats()
					ticker.Reset(sampleInterval)
					continue
				}
			}
			direction := quality.selected()
			baseline := int64(direction.bytes / uint64(max(1, direction.bad)))
			faster := confirmTCP(ctx, func() (bool, bool) { return d.compareRates(ctx, s, baseline, quality.upload) })
			// Exclude probe traffic and partial windows from the next decision.
			prev = s.conn.ConnectionStats()
			ticker.Reset(sampleInterval)
			if !faster {
				quality.down.bad, quality.down.bytes = 0, 0
				quality.up.bad, quality.up.bytes = 0, 0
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

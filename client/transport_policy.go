package client

import (
	"context"
	"errors"
	"log/slog"
	"math/rand/v2"
	"net"
	"time"

	"github.com/orgmio/mio/config"
	"github.com/orgmio/mio/protocol"
)

const fallbackDelay = 300 * time.Millisecond

var errSlowQUICOpen = errors.New("QUIC stream admission timed out")

func nextRetryDelay(previous time.Duration) time.Duration {
	if previous == 0 {
		return 5 * time.Second
	}
	return min(previous*3, 5*time.Minute)
}

func (d *Dialer) openQUIC(ctx context.Context, session *quicSession, request protocol.StreamRequest) (net.Conn, error) {
	if d.early.Load() {
		session.early.probe(session.conn.Context(), session.dialStream)
	}

	// Only bound stream admission. A slow target reply is not a congested QUIC stream queue.
	openCtx, cancel := context.WithTimeoutCause(ctx, fallbackDelay, errSlowQUICOpen)
	stream, err := session.conn.OpenStreamSync(openCtx)
	cause := context.Cause(openCtx)
	cancel()
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		d.quicFailed(session, errors.Is(cause, errSlowQUICOpen))
		return d.tcp.dial(ctx, request, d.early.Load())
	}
	d.mu.Lock()
	if session == d.quic {
		d.slowOpens = 0
	}
	d.mu.Unlock()
	conn, err := session.requestOnStream(ctx, stream, request, false)
	if err != nil && ctx.Err() == nil && !errors.Is(err, protocol.ErrConnectFailed) {
		d.quicFailed(session, false)
	}
	return conn, err
}

// Only race authentication to the proxy. The winning session opens the target.
func (d *Dialer) startOnTCP(ctx context.Context, request protocol.StreamRequest) (net.Conn, error) {
	waitCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	tcpReady := make(chan error, 1)
	go func() { _, err := d.tcp.session(waitCtx); tcpReady <- err }()
	timer := time.NewTimer(fallbackDelay)
	defer timer.Stop()
	var attempt *quicDialAttempt
	var ready <-chan struct{}
	var tcpErr, quicErr error
	for {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case err := <-tcpReady:
			if err == nil {
				d.startProbe()
				return d.tcp.dial(ctx, request, d.early.Load())
			}
			tcpErr = err
			if attempt == nil {
				attempt = d.startProbe()
			}
			if attempt == nil || quicErr != nil {
				return nil, errors.Join(tcpErr, quicErr)
			}
			ready = attempt.done
		case <-timer.C:
			if attempt != nil {
				continue
			}
			attempt = d.startProbe()
			if attempt != nil {
				ready = attempt.done
			}
		case <-ready:
			if attempt.err == nil {
				return d.openQUIC(ctx, attempt.session, request)
			}
			quicErr = attempt.err
			ready = nil
			if tcpErr != nil {
				return nil, errors.Join(tcpErr, quicErr)
			}
		}
	}
}

func (d *Dialer) startProbe() *quicDialAttempt {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.retryTimer != nil || d.ctx.Err() != nil {
		return nil
	}
	return d.startQUICLocked()
}

func (d *Dialer) scheduleRetryLocked() {
	if d.transport != config.TransportAuto || d.ctx.Err() != nil || d.retryTimer != nil {
		return
	}
	d.retryDelay = nextRetryDelay(d.retryDelay)
	delay := d.retryDelay - rand.N(d.retryDelay/4)
	d.retryTimer = time.AfterFunc(delay, func() {
		d.mu.Lock()
		defer d.mu.Unlock()
		d.retryTimer = nil
		if d.ctx.Err() == nil {
			if d.standby != nil && d.standby.conn.Context().Err() == nil {
				d.quic, d.standby = d.standby, nil
				slog.Info("outbound/mio: transport selected", "transport", "QUIC")
				return
			}
			d.standby = nil
			d.startQUICLocked()
		}
	})
	slog.Info("outbound/mio: QUIC retry scheduled", "delay", delay)
}

func (d *Dialer) quicFailed(session *quicSession, slow bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.transport != config.TransportAuto || d.ctx.Err() != nil || d.quic != session {
		return
	}
	if slow {
		d.slowOpens++
		if d.slowOpens < 3 {
			return
		}
	}
	d.quic = nil
	d.slowOpens = 0
	if session.conn.Context().Err() == nil {
		d.standby = session
	}
	d.scheduleRetryLocked()
	slog.Info("outbound/mio: transport selected", "transport", "TCP")
}

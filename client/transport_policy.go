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

func nextRetryDelay(previous time.Duration) time.Duration {
	if previous == 0 {
		return 5 * time.Second
	}
	return min(previous*3, 5*time.Minute)
}

func (d *Dialer) openQUIC(ctx context.Context, session *quicSession, request protocol.StreamRequest) (net.Conn, *protocol.DatagramMux, error) {
	if d.early.Load() {
		session.early.probe(session.conn.Context(), session.dialStream)
	}

	stream, err := session.conn.OpenStreamSync(ctx)
	if err != nil {
		if ctx.Err() != nil {
			return nil, nil, ctx.Err()
		}
		d.quicFailed(session)
		conn, err := d.tcp.dial(ctx, request, d.early.Load())
		return conn, nil, err
	}
	conn, err := session.requestOnStream(ctx, stream, request, false)
	if err != nil && session.conn.Context().Err() != nil {
		d.quicFailed(session)
	}
	return conn, session.mux, err
}

// startOnTCP establishes a TCP session first, triggers background QUIC upgrade
// probing once TCP is ready, and only falls back to waiting on QUIC if TCP fails.
func (d *Dialer) startOnTCP(ctx context.Context, request protocol.StreamRequest) (net.Conn, *protocol.DatagramMux, error) {
	if _, err := d.tcp.session(ctx); err != nil {
		if ctx.Err() != nil {
			return nil, nil, err
		}
		attempt := d.startProbe(true)
		if attempt == nil {
			return nil, nil, err
		}
		select {
		case <-ctx.Done():
			return nil, nil, ctx.Err()
		case <-attempt.done:
			if attempt.err != nil {
				return nil, nil, errors.Join(err, attempt.err)
			}
			return d.openQUIC(ctx, attempt.session, request)
		}
	}
	d.startProbe(false)
	conn, err := d.tcp.dial(ctx, request, d.early.Load())
	return conn, nil, err
}

func (d *Dialer) startProbe(wait bool) *quicDialAttempt {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.retryTimer != nil || d.ctx.Err() != nil || (!wait && d.quic != nil) {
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
			d.startQUICLocked()
		}
	})
	slog.Info("outbound/mio: QUIC retry scheduled", "delay", delay)
}

func (d *Dialer) quicFailed(session *quicSession) {
	d.mu.Lock()
	if d.transport != config.TransportAuto || d.ctx.Err() != nil || d.quic != session {
		d.mu.Unlock()
		return
	}
	d.quic = nil
	d.scheduleRetryLocked()
	slog.Info("outbound/mio: transport selected", "transport", "TCP")
	d.mu.Unlock()
	session.Close()
}

// selectedQUIC 返回当前选中的会话。自动模式下没有可用会话时先走 TCP。
func (d *Dialer) selectedQUIC() *quicSession {
	if d.transport == config.TransportTCP {
		return nil
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.quic != nil && d.quic.degraded {
		return nil
	}
	return d.quic
}

func (d *Dialer) dialWithMux(ctx context.Context, request protocol.StreamRequest) (net.Conn, *protocol.DatagramMux, error) {
	ctx, cancel := context.WithTimeout(ctx, dialTimeLimit)
	stop := context.AfterFunc(d.ctx, cancel)
	defer stop()
	defer cancel()
	if err := d.ctx.Err(); err != nil {
		return nil, nil, err
	}
	switch d.transport {
	case config.TransportTCP:
		conn, err := d.tcp.dial(ctx, request, d.early.Load())
		return conn, nil, err
	case config.TransportUDP:
		session, err := d.quicSession(ctx)
		if err != nil {
			return nil, nil, err
		}
		if d.early.Load() {
			session.early.probe(session.conn.Context(), session.dialStream)
		}
		conn, err := session.dialStream(ctx, request)
		if err != nil {
			return nil, nil, err
		}
		return conn, session.mux, nil
	}

	if session := d.selectedQUIC(); session != nil {
		return d.openQUIC(ctx, session, request)
	}
	return d.startOnTCP(ctx, request)
}

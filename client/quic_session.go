package client

import (
	"context"
	"log/slog"
	"net"
	"sync"
	"sync/atomic"

	"github.com/apernet/quic-go"

	"github.com/orgmio/mio/config"
	"github.com/orgmio/mio/protocol"
)

// quicSession 是到服务端的一条长连接，每个代理连接占用其上的一个 stream。
type quicSession struct {
	conn      *quic.Conn
	transport *quic.Transport
	udp       *net.UDPConn
	mux       *protocol.DatagramMux
	closeOnce sync.Once
	early     earlySupport
	degraded  bool // guarded by Dialer.mu

	appStreams atomic.Int64
	wentIdle   atomic.Bool
}

func (s *quicSession) streamStarted() { s.appStreams.Add(1) }

func (s *quicSession) streamEnded() {
	if s.appStreams.Add(-1) == 0 {
		s.wentIdle.Store(true)
	}
}

func (s *quicSession) Close() {
	s.closeOnce.Do(func() {
		s.conn.CloseWithError(0, "")
		s.transport.Close()
		s.udp.Close()
	})
}

type quicDialAttempt struct {
	done    chan struct{}
	session *quicSession
	err     error
}

func (d *Dialer) startQUICLocked() *quicDialAttempt {
	if d.quic != nil && d.quic.conn.Context().Err() == nil {
		done := make(chan struct{})
		close(done)
		return &quicDialAttempt{done: done, session: d.quic}
	}
	if d.quicDial == nil {
		d.quicDial = &quicDialAttempt{done: make(chan struct{})}
		go d.connectQUIC(d.quicDial)
	}
	return d.quicDial
}

func (d *Dialer) quicSession(ctx context.Context) (*quicSession, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	d.mu.Lock()
	if err := d.ctx.Err(); err != nil {
		d.mu.Unlock()
		return nil, err
	}
	attempt := d.startQUICLocked()
	d.mu.Unlock()
	select {
	case <-attempt.done:
		return attempt.session, attempt.err
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (d *Dialer) connectQUIC(attempt *quicDialAttempt) {
	session, err := dialQUIC(d.ctx, d.peer)
	d.mu.Lock()
	d.quicDial = nil
	if err == nil && d.ctx.Err() == nil {
		if d.early.Load() {
			session.early.probe(session.conn.Context(), session.dialStream)
		}
		d.quic = session
		attempt.session = session
		d.retryDelay = 0
		if d.transport == config.TransportAuto {
			go d.monitorQUIC(session)
			context.AfterFunc(session.conn.Context(), func() { d.quicFailed(session) })
			slog.Info("outbound/mio: transport selected", "transport", "QUIC")
		}
	} else if err == nil {
		err = d.ctx.Err()
	}
	if err != nil {
		d.scheduleRetryLocked()
	}
	attempt.err = err
	close(attempt.done)
	d.mu.Unlock()
	if err != nil && session != nil {
		session.Close()
	}
}

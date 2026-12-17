// Package client 提供 MIO 客户端拨号器和 SOCKS5 代理入口。
//
// 使用 [NewDialer] 创建可复用的拨号器，通过 [Dialer.Dial] 连接 TCP 目标，
// 或通过 [Dialer.ListenUDP] 建立 UDP 关联。使用完毕后调用 [Dialer.Close]。
// 需要本地 SOCKS5 监听端口时，使用 [NewSOCKS5]。
package client

import (
	"context"
	"log/slog"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/orgmio/mio/config"
	"github.com/orgmio/mio/protocol"
)

const dialTimeLimit = 25 * time.Second

type quicDialAttempt struct {
	done    chan struct{}
	session *quicSession
	err     error
}

// Dialer 最初使用 TCP，让首选传输先尝试打开请求所需的流。
// TCP 使用期间定期验证 QUIC 会话，成功后用于后续请求。
type Dialer struct {
	peer      protocol.Peer
	tcp       *tcpPool
	transport config.Transport
	ctx       context.Context
	cancel    context.CancelFunc
	early     atomic.Bool

	mu         sync.Mutex
	retryDelay time.Duration
	retryTimer *time.Timer
	quic       *quicSession
	quicDial   *quicDialAttempt
}

func NewDialer(peer protocol.Peer) *Dialer {
	return newDialer(peer, config.TransportAuto)
}

func newDialer(peer protocol.Peer, transport config.Transport) *Dialer {
	ctx, cancel := context.WithCancel(context.Background())
	d := &Dialer{peer: peer, transport: transport, ctx: ctx, cancel: cancel}
	d.tcp = newTCPPool(ctx, peer, &d.early)
	return d
}

func (d *Dialer) Dial(ctx context.Context, target string) (net.Conn, error) {
	return d.dial(ctx, protocol.StreamRequest{Target: target})
}

func (d *Dialer) dial(ctx context.Context, request protocol.StreamRequest) (net.Conn, error) {
	conn, _, err := d.dialWithMux(ctx, request)
	return conn, err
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

	d.mu.Lock()
	session := d.quic
	d.mu.Unlock()
	if session != nil {
		conn, err := d.openQUIC(ctx, session, request)
		if err != nil {
			return nil, nil, err
		}
		return conn, session.mux, nil
	}
	conn, err := d.startOnTCP(ctx, request)
	return conn, nil, err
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

// Close 取消尚未完成的拨号，并关闭两种传输。
func (d *Dialer) Close() {
	d.cancel()
	d.mu.Lock()
	if d.retryTimer != nil {
		d.retryTimer.Stop()
	}
	quic := d.quic
	d.mu.Unlock()
	if quic != nil {
		quic.Close()
	}
	d.tcp.close()
}

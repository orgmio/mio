package client

import (
	"context"
	"errors"
	"net"
	"sync"
)

// 自动选路只在建流和关闭时计数。正在建流的请求也持有会话。
type quicUse struct {
	PathSession
	router *Router
	refs   int
}

func (r *Router) acquireQUIC(want PathSession) *quicUse {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.state != StateQUICActive || r.quic == nil || (want != nil && want != r.quic) {
		return nil
	}
	if r.quic.Closed() {
		if r.use != nil && r.use.PathSession == r.quic {
			r.use = nil
		}
		r.quic = nil
		r.state = StateTCPActive
		return nil
	}
	if r.use == nil || r.use.PathSession != r.quic {
		r.use = &quicUse{PathSession: r.quic, router: r}
	}
	r.use.refs++
	return r.use
}

func (q *quicUse) release() error {
	r := q.router
	r.mu.Lock()
	q.refs--
	_, retired := r.draining[q]
	closeNow := retired && q.refs == 0
	if closeNow {
		delete(r.draining, q)
	}
	r.mu.Unlock()
	if closeNow {
		return q.Close()
	}
	return nil
}

func (q *quicUse) DialTCP(ctx context.Context, addr string) (net.Conn, error) {
	c, err := q.PathSession.DialTCP(ctx, addr)
	if err != nil {
		return nil, errors.Join(err, q.release())
	}
	return &trackedConn{Conn: c, use: q}, nil
}

func (q *quicUse) OpenUDP(ctx context.Context) (Association, error) {
	a, err := q.PathSession.OpenUDP(ctx)
	if err != nil {
		return nil, errors.Join(err, q.release())
	}
	return &trackedUDP{Association: a, use: q}, nil
}

type trackedConn struct {
	net.Conn
	use  *quicUse
	once sync.Once
	err  error
}

func (c *trackedConn) Close() error {
	c.once.Do(func() { c.err = errors.Join(c.Conn.Close(), c.use.release()) })
	return c.err
}

func (c *trackedConn) CloseWrite() error {
	if w, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return w.CloseWrite()
	}
	return c.Close()
}

type trackedUDP struct {
	Association
	use  *quicUse
	once sync.Once
	err  error
}

func (a *trackedUDP) Close() error {
	a.once.Do(func() { a.err = errors.Join(a.Association.Close(), a.use.release()) })
	return a.err
}

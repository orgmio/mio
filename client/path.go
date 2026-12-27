package client

import (
	"context"
	"net"

	"github.com/orgmio/mio/v2/protocol"
)

// PathSession 抽象单条底层代理传输通道（TCP 连接池或 QUIC 会话）。
type PathSession interface {
	DialTCP(ctx context.Context, addr string) (net.Conn, error)
	OpenUDP(ctx context.Context) (Association, error)
	Closed() bool
	Close() error
}

type pathResetter interface {
	Reset()
}

type h2PathAdapter struct {
	pool *protocol.H2Pool
}

func (a *h2PathAdapter) DialTCP(ctx context.Context, addr string) (net.Conn, error) {
	return a.pool.DialTCP(ctx, addr)
}

func (a *h2PathAdapter) OpenUDP(ctx context.Context) (Association, error) {
	return a.pool.OpenUDP(ctx)
}

func (a *h2PathAdapter) Closed() bool { return false }
func (a *h2PathAdapter) Reset()       { a.pool.Reset() }
func (a *h2PathAdapter) Close() error { return a.pool.Close() }

type quicPathAdapter struct {
	sess *protocol.QUICSession
}

func (a *quicPathAdapter) DialTCP(ctx context.Context, addr string) (net.Conn, error) {
	return a.sess.DialTCP(ctx, addr)
}

func (a *quicPathAdapter) OpenUDP(ctx context.Context) (Association, error) {
	return a.sess.OpenUDP(ctx)
}

func (a *quicPathAdapter) LinkStats() LinkStats {
	st := a.sess.Stats()
	return LinkStats{
		Acked:  st.Acked,
		Lost:   st.Lost,
		SRTT:   st.SRTT,
		MinRTT: st.MinRTT,
	}
}

func (a *quicPathAdapter) Closed() bool { return a.sess.Closed() }
func (a *quicPathAdapter) Close() error { return a.sess.Close() }

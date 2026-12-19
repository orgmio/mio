package server

import (
	"bufio"
	"bytes"
	"errors"
	"net"
	"sync/atomic"
	"time"

	"github.com/orgmio/mio/internal/tlsrecord"
	"github.com/orgmio/mio/protocol"
)

const (
	preAuthHandshakeTimeout = 15 * time.Second
	relayPassthroughIdle    = 2 * time.Minute
)

// activityConn 在未认证阶段读到数据时刷新双向空闲时间戳；认证接管后直接透传，零额外开销。
type activityConn struct {
	net.Conn
	lastActive *atomic.Int64
	claimed    *atomic.Bool
}

func (c *activityConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 && !c.claimed.Load() {
		c.lastActive.Store(time.Now().UnixNano())
	}
	return n, err
}

// closeWrite 只关闭 conn 的发送方向，把对端的 FIN 传递过去；conn 不支持半关闭时整个关闭。
func closeWrite(conn net.Conn) {
	if cw, ok := conn.(interface{ CloseWrite() error }); ok {
		cw.CloseWrite()
		return
	}
	conn.Close()
}

// relay 在客户端与真站之间转发 TLS 记录，直到客户端发来合法的认证记录，之后返回加密会话。
func (s *Server) relay(client, dest net.Conn) (*protocol.Session, bool) {
	var lastActive atomic.Int64
	var connectionClaimed atomic.Bool
	lastActive.Store(time.Now().UnixNano())
	trackedClient := &activityConn{Conn: client, lastActive: &lastActive, claimed: &connectionClaimed}
	trackedDest := &activityConn{Conn: dest, lastActive: &lastActive, claimed: &connectionClaimed}

	relayDone := make(chan struct{})
	defer close(relayDone)
	go func() {
		ticker := time.NewTicker(30 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-relayDone:
				return
			case now := <-ticker.C:
				if connectionClaimed.Load() {
					return
				}
				if now.Sub(time.Unix(0, lastActive.Load())) > relayPassthroughIdle {
					client.Close()
					dest.Close()
					return
				}
			}
		}
	}()

	clientReader := bufio.NewReaderSize(trackedClient, 64<<10)
	var serverRandom atomic.Pointer[[]byte]
	var clientRandom, clientKeyShare []byte // 仅在客户端方向的转发协程中读写
	var shared []byte

	partial := func(conn net.Conn) func(bool) {
		return func(waiting bool) {
			var deadline time.Time
			if waiting {
				deadline = time.Now().Add(preAuthHandshakeTimeout)
			}
			conn.SetReadDeadline(deadline)
		}
	}
	camouflageStopped := make(chan struct{})
	go func() {
		defer close(camouflageStopped)
		err := tlsrecord.CopyRecords(client, bufio.NewReaderSize(trackedDest, 32<<10), partial(dest), func(header, body []byte) tlsrecord.Action {
			// 跳过 HelloRetryRequest，拿到真实 ServerHello 后仍须保持记录边界，直到认证接管。
			if header[0] == tlsrecord.TypeHandshake && len(body) >= 38 && body[0] == tlsrecord.HandshakeServerHello && !bytes.Equal(body[6:38], tlsrecord.HelloRetryRequestRandom) {
				random := bytes.Clone(body[6:38])
				serverRandom.Store(&random)
				return tlsrecord.ForwardRecords
			}
			return tlsrecord.Forward
		})
		switch {
		case connectionClaimed.Load():
		case tlsrecord.CleanEOF(err):
			// 真站只是不再发送，客户端仍可能在发，像真站那样只半关闭。
			closeWrite(client)
		default:
			client.Close()
		}
	}()

	var verifier protocol.AuthVerifier
	err := tlsrecord.CopyRecords(dest, clientReader, partial(client), func(header, body []byte) tlsrecord.Action {
		// HRR 后继续使用第一次有效的 X25519 份额。
		if clientKeyShare == nil && header[0] == tlsrecord.TypeHandshake && len(body) >= 38 && body[0] == tlsrecord.HandshakeClientHello {
			if share, ok := tlsrecord.X25519KeyShare(body); ok {
				clientRandom = bytes.Clone(body[6:38])
				clientKeyShare = share
			}
		}
		random := serverRandom.Load()
		if header[0] == tlsrecord.TypeAppData && random != nil && clientKeyShare != nil {
			if secret, ok := verifier.Verify(s.key, clientKeyShare, clientRandom, *random, header, body); ok {
				shared = secret
				return tlsrecord.Claim
			}
		}
		return tlsrecord.Forward
	})

	authenticated := errors.Is(err, tlsrecord.ErrAuthenticated)
	switch {
	case authenticated:
		connectionClaimed.Store(true)
	case tlsrecord.CleanEOF(err):
		// 客户端只是不再发送：把 FIN 传给真站，等它把该回的内容回完，和直接访问真站时一样。
		closeWrite(dest)
		<-camouflageStopped
	}
	dest.Close()
	<-camouflageStopped
	if !authenticated || clientRandom == nil {
		return nil, false
	}
	session, err := protocol.Accept(client, clientReader, shared, clientRandom, *serverRandom.Load())
	return session, err == nil
}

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

// maxAuthAttempts 是握手后最多拿来尝试认证的客户端 Application Data 记录数。
// 认证记录紧跟在客户端的 Finished 之后，超过这个数还没认证的连接不会再认证，之后只做原样转发。
const (
	maxAuthAttempts = 8

	preAuthHandshakeTimeout = 15 * time.Second
	preAuthIdleTimeout      = 60 * time.Second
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

	client.SetReadDeadline(time.Now().Add(preAuthHandshakeTimeout))
	dest.SetReadDeadline(time.Now().Add(preAuthHandshakeTimeout))

	camouflageStopped := make(chan struct{})
	go func() {
		defer close(camouflageStopped)
		err := tlsrecord.CopyRecords(client, bufio.NewReaderSize(trackedDest, 32<<10), func(header, body []byte) tlsrecord.Action {
			switch {
			// 遇到 HelloRetryRequest 时会有两条 ServerHello，以最后一条为准；跳过 HRR 自身（random 固定为 SHA-256("HelloRetryRequest")）。
			case header[0] == tlsrecord.TypeHandshake && len(body) >= 38 && body[0] == tlsrecord.HandshakeServerHello:
				if !bytes.Equal(body[6:38], tlsrecord.HelloRetryRequestRandom) {
					random := bytes.Clone(body[6:38])
					serverRandom.Store(&random)
				}
				dest.SetReadDeadline(time.Now().Add(preAuthHandshakeTimeout))
			case header[0] == tlsrecord.TypeAppData:
				// Application Data 只会出现在 ServerHello 之后，后面的内容不必再解析；空闲回收交由双向活跃看门狗接管。
				dest.SetReadDeadline(time.Time{})
				return tlsrecord.Passthrough
			default:
				dest.SetReadDeadline(time.Now().Add(preAuthHandshakeTimeout))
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

	attempts := 0
	err := tlsrecord.CopyRecords(dest, clientReader, func(header, body []byte) tlsrecord.Action {
		// 只取第一条 ClientHello：HelloRetryRequest 之后客户端会换一个 key_share，而它的认证密钥是用第一个算的。
		if clientRandom == nil && header[0] == tlsrecord.TypeHandshake && len(body) >= 38 && body[0] == tlsrecord.HandshakeClientHello {
			clientRandom = bytes.Clone(body[6:38])
			clientKeyShare, _ = tlsrecord.X25519KeyShare(body)
		}
		if header[0] != tlsrecord.TypeAppData {
			client.SetReadDeadline(time.Now().Add(preAuthHandshakeTimeout))
			return tlsrecord.Forward
		}
		random := serverRandom.Load()
		if random == nil || clientKeyShare == nil {
			client.SetReadDeadline(time.Time{})
			return tlsrecord.Passthrough
		}
		var ok bool
		if shared, ok = protocol.VerifyAuth(s.key, clientKeyShare, clientRandom, *random, header, body); ok {
			return tlsrecord.Claim
		}
		if attempts++; attempts >= maxAuthAttempts {
			client.SetReadDeadline(time.Time{})
			return tlsrecord.Passthrough
		}
		client.SetReadDeadline(time.Now().Add(preAuthIdleTimeout))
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

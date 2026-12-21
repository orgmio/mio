package protocol

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/apernet/quic-go"
	"github.com/apernet/quic-go/http3"

	"github.com/orgmio/mio/protocol/cubo"
)

// QUICSession 表示一条已完成公钥验证与 HTTP/3 /auth 协商的 QUIC 代理会话。
type QUICSession struct {
	conn       *quic.Conn
	sender     *cubo.Sender
	h3cc       *http3.ClientConn
	udpEnabled bool
	maxDgram   int

	nextSessionID atomic.Uint32
	nextPacketID  atomic.Uint32

	udpMu       sync.RWMutex
	udpSessions map[uint32]*QUICUDP
	defragger   *Defragger

	closed atomic.Bool
}

// DialQUIC 建立 QUIC 连接、安装 cubo 拥塞控制并通过 HTTP/3 /auth 完成模式协商。
func DialQUIC(ctx context.Context, addr, dest, publicKey string, rxBps uint64) (*QUICSession, error) {
	tlsConf, err := QUICClientTLS(publicKey, dest)
	if err != nil {
		return nil, err
	}
	conn, err := quic.DialAddr(ctx, addr, tlsConf, DefaultQUICConfig())
	if err != nil {
		return nil, err
	}
	sender := cubo.NewSender(conn.InitialPacketSize())
	conn.SetCongestionControl(sender)

	// EnableDatagrams 在 HTTP/3 层置 false，由会话直接接管 RFC 9221 原生 QUIC Datagram。
	tr := &http3.Transport{EnableDatagrams: false}
	h3cc := tr.NewClientConn(conn)

	authURL := &url.URL{Scheme: "https", Host: dest, Path: AuthPath}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, authURL.String(), nil)
	if err != nil {
		_ = conn.CloseWithError(0, "auth request build failed")
		return nil, err
	}
	req.Host = dest
	req.Header.Set(HeaderCCRX, strconv.FormatUint(rxBps, 10))
	req.Header.Set(HeaderPadding, RandomAuthPadding())

	resp, err := h3cc.RoundTrip(req)
	if err != nil {
		_ = conn.CloseWithError(0, "auth request failed")
		return nil, err
	}
	_ = resp.Body.Close()
	if resp.StatusCode != AuthStatus {
		_ = conn.CloseWithError(0, "auth rejected")
		return nil, fmt.Errorf("MIO QUIC auth rejected: status %d", resp.StatusCode)
	}

	if peerRX, err := strconv.ParseUint(resp.Header.Get(HeaderCCRX), 10, 64); err == nil && peerRX > 0 {
		sender.SetMaxPacingRate(peerRX)
	}
	udpEnabled := resp.Header.Get(HeaderUDP) == "true"

	s := &QUICSession{
		conn:        conn,
		sender:      sender,
		h3cc:        h3cc,
		udpEnabled:  udpEnabled,
		maxDgram:    defaultDatagramMT,
		udpSessions: make(map[uint32]*QUICUDP),
		defragger:   NewDefragger(),
	}
	if udpEnabled {
		go s.recvDatagramLoop()
	}
	return s, nil
}

// Context 返回底层 QUIC 连接生命周期上下文。
func (s *QUICSession) Context() context.Context { return s.conn.Context() }

// Closed 返回底层 QUIC 会话是否已断开或关闭。
func (s *QUICSession) Closed() bool {
	return s.closed.Load() || s.conn.Context().Err() != nil
}

// Close 关闭 QUIC 会话及所有活跃 UDP 关联。
func (s *QUICSession) Close() error {
	if !s.closed.CompareAndSwap(false, true) {
		return nil
	}
	s.udpMu.Lock()
	for id, u := range s.udpSessions {
		delete(s.udpSessions, id)
		u.closeLocal()
	}
	s.udpMu.Unlock()
	return s.conn.CloseWithError(0, "")
}

// DialTCP 打开独立 QUIC 原生双向流并执行 Hysteria 2 TCPRequest/TCPResponse 握手。
func (s *QUICSession) DialTCP(ctx context.Context, addr string) (net.Conn, error) {
	if s.Closed() {
		return nil, net.ErrClosed
	}
	str, err := s.conn.OpenStreamSync(ctx)
	if err != nil {
		return nil, err
	}
	if dl, ok := ctx.Deadline(); ok {
		_ = str.SetDeadline(dl)
	}
	if err := WriteTCPRequest(str, addr); err != nil {
		str.CancelRead(0)
		str.CancelWrite(0)
		return nil, err
	}
	ok, msg, err := ReadTCPResponse(str)
	if err != nil {
		str.CancelRead(0)
		str.CancelWrite(0)
		return nil, err
	}
	if !ok {
		str.CancelRead(0)
		str.CancelWrite(0)
		if msg == "" {
			msg = "remote dial failed"
		}
		return nil, errors.New(msg)
	}
	_ = str.SetDeadline(time.Time{})
	return &quicStreamConn{
		Stream: str,
		local:  s.conn.LocalAddr(),
		remote: s.conn.RemoteAddr(),
	}, nil
}

// OpenUDP 在当前 QUIC 会话上建立基于 QUIC Datagram 的 UDP 关联。
func (s *QUICSession) OpenUDP(_ context.Context) (*QUICUDP, error) {
	if s.Closed() {
		return nil, net.ErrClosed
	}
	if !s.udpEnabled {
		return nil, errors.New("server disabled QUIC UDP")
	}
	id := s.nextSessionID.Add(1)
	u := &QUICUDP{
		session: s,
		id:      id,
		ch:      make(chan udpPacket, 128),
		done:    make(chan struct{}),
	}
	s.udpMu.Lock()
	if s.closed.Load() {
		s.udpMu.Unlock()
		return nil, net.ErrClosed
	}
	s.udpSessions[id] = u
	s.udpMu.Unlock()
	return u, nil
}

func (s *QUICSession) recvDatagramLoop() {
	ctx := s.conn.Context()
	for {
		raw, err := s.conn.ReceiveDatagram(ctx)
		if err != nil {
			s.Close()
			return
		}
		d, err := DecodeDatagram(raw)
		if err != nil {
			continue
		}
		addr, payload, complete := s.defragger.Feed(d)
		if !complete {
			continue
		}
		ap, err := netip.ParseAddrPort(addr)
		if err != nil {
			continue
		}
		s.udpMu.RLock()
		u := s.udpSessions[d.SessionID]
		s.udpMu.RUnlock()
		if u == nil {
			continue
		}
		cp := make([]byte, len(payload))
		copy(cp, payload)
		select {
		case u.ch <- udpPacket{src: ap, data: cp}:
		default:
			// 队列满时按 UDP 语义丢弃最旧或当前包，不阻塞其他会话接收。
		}
	}
}

type udpPacket struct {
	src  netip.AddrPort
	data []byte
}

// QUICUDP 实现基于 QUIC Datagram 的 UDP 关联，兼容 client.Association 接口。
type QUICUDP struct {
	session *QUICSession
	id      uint32
	ch      chan udpPacket
	done    chan struct{}
	once    sync.Once
}

func (u *QUICUDP) Send(addr string, payload []byte) error {
	if u.session.Closed() {
		return net.ErrClosed
	}
	select {
	case <-u.done:
		return net.ErrClosed
	default:
	}
	pktID := uint16(u.session.nextPacketID.Add(1))
	return SendFragmentedDatagram(u.session.conn.SendDatagram, u.id, pktID, addr, payload, u.session.maxDgram)
}

func (u *QUICUDP) Receive(buf []byte) (int, netip.AddrPort, error) {
	select {
	case pkt := <-u.ch:
		n := copy(buf, pkt.data)
		return n, pkt.src, nil
	case <-u.done:
		return 0, netip.AddrPort{}, net.ErrClosed
	case <-u.session.conn.Context().Done():
		return 0, netip.AddrPort{}, net.ErrClosed
	}
}

func (u *QUICUDP) closeLocal() {
	u.once.Do(func() { close(u.done) })
}

func (u *QUICUDP) Close() error {
	u.session.udpMu.Lock()
	delete(u.session.udpSessions, u.id)
	u.session.udpMu.Unlock()
	u.closeLocal()
	return nil
}

type quicStreamConn struct {
	*quic.Stream
	local  net.Addr
	remote net.Addr
}

func (c *quicStreamConn) LocalAddr() net.Addr  { return c.local }
func (c *quicStreamConn) RemoteAddr() net.Addr { return c.remote }
func (c *quicStreamConn) CloseWrite() error    { return c.Stream.Close() }

func (c *quicStreamConn) Close() error {
	c.Stream.CancelRead(0)
	return c.Stream.Close()
}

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
	"github.com/apernet/quic-go/qlogwriter"

	"github.com/orgmio/mio/v2/internal/quictrace"
	"github.com/orgmio/mio/v2/protocol/cubo"
)

const defaultQUICStreamTimeout = 5 * time.Second

// QUICSession 表示一条已完成公钥验证与 HTTP/3 /auth 协商的 QUIC 代理会话。
type QUICSession struct {
	conn       *quic.Conn
	sender     *cubo.Sender
	h3cc       *http3.ClientConn
	udpEnabled bool
	maxDgram   atomic.Int32

	nextSessionID atomic.Uint32
	nextPacketID  atomic.Uint32

	udpMu       sync.RWMutex
	udpSessions map[uint32]*QUICUDP
	defragger   *Defragger

	closed atomic.Bool
}

func formatHostForURL(host string) string {
	if ip, err := netip.ParseAddr(host); err == nil && ip.Is6() {
		return "[" + host + "]"
	}
	return host
}

// DialQUIC 建立 QUIC 连接、安装 cubo 拥塞控制并通过 HTTP/3 /auth 完成模式协商。
func DialQUIC(ctx context.Context, addr, dest, publicKey string, rxBps uint64) (*QUICSession, error) {
	return PortJump{}.DialQUIC(ctx, addr, dest, publicKey, rxBps)
}

func (j PortJump) DialQUIC(ctx context.Context, addr, dest, publicKey string, rxBps uint64) (*QUICSession, error) {
	tlsConf, err := QUICClientTLS(publicKey, dest)
	if err != nil {
		return nil, err
	}
	authToken, err := QUICAuthToken(publicKey)
	if err != nil {
		return nil, err
	}
	cfg := DefaultQUICConfig()
	cfg.ChromeParrot = true
	if trace := quictrace.From(ctx); trace != nil {
		cfg.Tracer = func(context.Context, bool, quic.ConnectionID) qlogwriter.Trace { return trace }
	}
	conn, err := j.dial(ctx, addr, tlsConf, cfg)
	if err != nil {
		return nil, err
	}
	sender := cubo.NewSender(conn.InitialPacketSize())
	conn.SetCongestionControl(sender)

	// EnableDatagrams 在 HTTP/3 层置 false，由会话直接接管 RFC 9221 原生 QUIC Datagram。
	tr := &http3.Transport{EnableDatagrams: false}
	h3cc := tr.NewClientConn(conn)

	certHash, err := QUICPeerCertHash(conn.ConnectionState().TLS)
	if err != nil {
		_ = conn.CloseWithError(QUICCloseErrProtocolError, "")
		return nil, err
	}
	nonce, nonceEncoded, err := GenerateQUICAuthNonce()
	if err != nil {
		_ = conn.CloseWithError(QUICCloseErrProtocolError, "")
		return nil, err
	}

	authHost := formatHostForURL(dest)
	authURL := &url.URL{Scheme: "https", Host: authHost, Path: AuthPath}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, authURL.String(), nil)
	if err != nil {
		_ = conn.CloseWithError(QUICCloseErrProtocolError, "")
		return nil, err
	}
	req.Host = authHost
	req.Header.Set(HeaderAuth, authToken)
	req.Header.Set(HeaderAuthNonce, nonceEncoded)
	req.Header.Set(HeaderCCRX, strconv.FormatUint(rxBps, 10))
	req.Header.Set(HeaderPadding, RandomAuthPadding())

	resp, err := h3cc.RoundTrip(req)
	if err != nil {
		_ = conn.CloseWithError(QUICCloseErrProtocolError, "")
		return nil, err
	}
	_ = resp.Body.Close()
	if resp.StatusCode != AuthStatus {
		_ = conn.CloseWithError(QUICCloseErrProtocolError, "")
		return nil, fmt.Errorf("MIO QUIC auth rejected: status %d", resp.StatusCode)
	}
	if err := VerifyQUICAuthBinding(publicKey, certHash, nonce, resp.Header.Get(HeaderAuthSig)); err != nil {
		_ = conn.CloseWithError(QUICCloseErrProtocolError, "")
		return nil, err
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
		udpSessions: make(map[uint32]*QUICUDP),
		defragger:   NewDefragger(),
	}
	s.maxDgram.Store(defaultDatagramMT)
	if udpEnabled {
		go s.recvDatagramLoop()
	}
	return s, nil
}

// Context 返回底层 QUIC 连接生命周期上下文。
func (s *QUICSession) Context() context.Context { return s.conn.Context() }

// Stats 返回 cubo 拥塞控制器实时统计的确认/丢包计数与 RTT（用于选路器链路质量监测）。
func (s *QUICSession) Stats() cubo.Stats {
	if s.sender == nil {
		return cubo.Stats{}
	}
	return s.sender.Stats()
}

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
	return s.conn.CloseWithError(QUICCloseErrOK, "")
}

// DialTCP 打开独立 QUIC 原生双向流并执行 Hysteria 2 TCPRequest/TCPResponse 握手。
func (s *QUICSession) DialTCP(ctx context.Context, addr string) (net.Conn, error) {
	if s.Closed() {
		return nil, net.ErrClosed
	}
	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, defaultQUICStreamTimeout)
		defer cancel()
	}
	str, err := s.conn.OpenStreamSync(ctx)
	if err != nil {
		return nil, err
	}
	stop := context.AfterFunc(ctx, func() { str.CancelRead(0); str.CancelWrite(0) })
	defer stop()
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
			return nil, ErrRemoteDial
		}
		return nil, fmt.Errorf("%w: %s", ErrRemoteDial, msg)
	}
	if !stop() {
		return nil, ctx.Err()
	}
	if err := str.SetDeadline(time.Time{}); err != nil {
		str.CancelRead(0)
		str.CancelWrite(0)
		return nil, err
	}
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

var quicRecvPool = sync.Pool{
	New: func() any {
		b := make([]byte, 0, 2048)
		return &b
	},
}

func (s *QUICSession) recvDatagramLoop() {
	ctx := s.conn.Context()
	for {
		raw, err := s.conn.ReceiveDatagram(ctx)
		if err != nil {
			s.Close()
			return
		}
		dr, err := DecodeDatagramRaw(raw)
		if err != nil {
			continue
		}
		var ap netip.AddrPort
		var payload []byte
		if dr.FragCount == 1 {
			ap, err = netip.ParseAddrPort(string(dr.Addr))
			if err != nil {
				continue
			}
			payload = dr.Payload
		} else {
			addr, full, complete := s.defragger.Feed(QUICDatagram{
				SessionID: dr.SessionID,
				PacketID:  dr.PacketID,
				FragID:    dr.FragID,
				FragCount: dr.FragCount,
				Addr:      string(dr.Addr),
				Payload:   dr.Payload,
			})
			if !complete {
				continue
			}
			ap, err = netip.ParseAddrPort(addr)
			if err != nil {
				continue
			}
			payload = full
		}
		s.udpMu.RLock()
		u := s.udpSessions[dr.SessionID]
		if u == nil {
			s.udpMu.RUnlock()
			continue
		}
		var pkt udpPacket
		pkt.src = ap
		if len(payload) <= 2048 {
			bp := quicRecvPool.Get().(*[]byte)
			*bp = append((*bp)[:0], payload...)
			pkt.pooled = bp
			pkt.data = *bp
		} else {
			// 大包来自重组器独立分配的完整载荷。
			pkt.data = payload
		}
		select {
		case u.ch <- pkt:
		default:
			if pkt.pooled != nil {
				quicRecvPool.Put(pkt.pooled)
			}
		}
		s.udpMu.RUnlock()
	}
}

type udpPacket struct {
	src    netip.AddrPort
	data   []byte
	pooled *[]byte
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
	return SendDatagramAdaptive(u.session.conn.SendDatagram, u.id, &u.session.nextPacketID, []byte(addr), payload, &u.session.maxDgram)
}

func (u *QUICUDP) Receive(buf []byte) (int, netip.AddrPort, error) {
	select {
	case pkt := <-u.ch:
		n := copy(buf, pkt.data)
		if pkt.pooled != nil {
			quicRecvPool.Put(pkt.pooled)
		}
		return n, pkt.src, nil
	case <-u.done:
		return 0, netip.AddrPort{}, net.ErrClosed
	case <-u.session.conn.Context().Done():
		return 0, netip.AddrPort{}, net.ErrClosed
	}
}

func (u *QUICUDP) closeLocal() {
	u.once.Do(func() {
		close(u.done)
		for {
			select {
			case pkt := <-u.ch:
				if pkt.pooled != nil {
					quicRecvPool.Put(pkt.pooled)
				}
			default:
				return
			}
		}
	})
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
	// 先用立即过期的写超时唤醒阻塞在流控窗口上的并发 Write，再发 FIN，避免泄露写协程。
	_ = c.Stream.SetWriteDeadline(time.Now())
	return c.Stream.Close()
}

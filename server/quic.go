package server

import (
	"context"
	"crypto/subtle"
	"crypto/tls"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/apernet/quic-go"
	"github.com/apernet/quic-go/http3"

	"github.com/orgmio/mio/v2/protocol"
	"github.com/orgmio/mio/v2/protocol/cubo"
)

const (
	quicUDPIdle        = 60 * time.Second
	quicMaxDatagram    = 1200
	quicMaxUDPSessions = 1024
	quicDNSTimeout     = 3 * time.Second
	quicDNSCacheTTL    = 30 * time.Second
	quicMaxDNSWorkers  = 32
)

var quicCopyPool = sync.Pool{
	New: func() any {
		b := make([]byte, 32<<10)
		return &b
	},
}

// ListenQUIC 在 addr 监听 UDP/QUIC，验证通过后走 Hysteria 2 代理，未验证请求反代回落至 destAddr。
func ListenQUIC(ctx context.Context, addr, dest, destAddr, privateKey string, dialer protocol.ProxyDialer) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if _, _, err := net.SplitHostPort(destAddr); err != nil {
		return err
	}
	tlsConf, err := protocol.QUICServerTLS(privateKey, dest)
	if err != nil {
		return err
	}
	certHash, err := protocol.QUICServerCertHash(tlsConf)
	if err != nil {
		return err
	}
	ln, err := quic.ListenAddr(addr, tlsConf, protocol.DefaultQUICConfig())
	if err != nil {
		return err
	}
	return ServeQUIC(ctx, ln, dest, destAddr, privateKey, certHash, dialer)
}

// ServeQUIC 在已有 *quic.Listener 上提供 MIO v4 QUIC 服务（便于测试绑定随机端口）。
func ServeQUIC(ctx context.Context, ln *quic.Listener, dest, destAddr, privateKey string, certHash []byte, dialer protocol.ProxyDialer) error {
	authToken, err := protocol.QUICAuthTokenFromPrivate(privateKey)
	if err != nil {
		return err
	}

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	closed := make(chan error, 1)
	context.AfterFunc(ctx, func() { closed <- ln.Close() })

	if dialer == nil {
		dialer = defaultQUICDialer{}
	}
	fallback := newFallbackProxy(dest, destAddr)

	var wg sync.WaitGroup
	for {
		conn, err := ln.Accept(ctx)
		if err != nil {
			if ctx.Err() != nil {
				err = ctx.Err()
			}
			cancel()
			wg.Wait()
			closeErr := <-closed
			if errors.Is(closeErr, net.ErrClosed) {
				return err
			}
			return errors.Join(err, closeErr)
		}
		wg.Go(func() {
			serveQUICConn(ctx, conn, dest, authToken, privateKey, certHash, fallback, dialer)
		})
	}
}

type defaultQUICDialer struct{}

func (defaultQUICDialer) DialTCP(ctx context.Context, addr string) (net.Conn, error) {
	return (&net.Dialer{Timeout: 10 * time.Second}).DialContext(ctx, "tcp", addr)
}

func (defaultQUICDialer) ListenUDP(context.Context) (*net.UDPConn, error) {
	return net.ListenUDP("udp", nil)
}

func newFallbackProxy(dest, destAddr string) http.Handler {
	target := &url.URL{Scheme: "https", Host: destAddr}
	proxy := &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(target)
			if dest != "" {
				pr.Out.Host = dest
			}
		},
		Transport: &http.Transport{
			DialContext:     (&net.Dialer{Timeout: 10 * time.Second}).DialContext,
			TLSClientConfig: &tls.Config{ServerName: dest},
		},
		ErrorHandler: func(w http.ResponseWriter, _ *http.Request, _ error) {
			w.WriteHeader(http.StatusBadGateway)
		},
	}
	return proxy
}

func serveQUICConn(ctx context.Context, conn *quic.Conn, dest, authToken, privateKey string, certHash []byte, fallback http.Handler, dialer protocol.ProxyDialer) {
	sender := cubo.NewSender(conn.InitialPacketSize())
	conn.SetCongestionControl(sender)

	var authed atomic.Bool
	var udpOnce sync.Once
	var udpWG sync.WaitGroup

	h3 := &http3.Server{
		// 关闭 HTTP/3 RFC 9297 Datagram，保留 RFC 9221 原生 QUIC Datagram 给 Hysteria 2 UDP。
		EnableDatagrams: false,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if isQUICAuthRequest(r, dest, authToken) {
				nonce, err := protocol.DecodeQUICAuthNonce(r.Header.Get(protocol.HeaderAuthNonce))
				if err != nil {
					fallback.ServeHTTP(w, r)
					return
				}
				sig, err := protocol.SignQUICAuthBinding(privateKey, certHash, nonce)
				if err != nil {
					fallback.ServeHTTP(w, r)
					return
				}
				if rxStr := r.Header.Get(protocol.HeaderCCRX); rxStr != "" {
					if rx, err := strconv.ParseUint(rxStr, 10, 64); err == nil && rx > 0 {
						sender.SetMaxPacingRate(rx)
					}
				}
				authed.Store(true)
				udpOnce.Do(func() {
					udpWG.Go(func() {
						serveQUICDatagrams(ctx, conn, dialer)
					})
				})
				w.Header().Set(protocol.HeaderAuthSig, sig)
				w.Header().Set(protocol.HeaderUDP, "true")
				w.Header().Set(protocol.HeaderCCRX, "0")
				w.Header().Set(protocol.HeaderPadding, protocol.RandomAuthPadding())
				w.WriteHeader(protocol.AuthStatus)
				return
			}
			fallback.ServeHTTP(w, r)
		}),
		StreamDispatcher: func(ft http3.FrameType, str *quic.Stream, err error) (bool, error) {
			if err != nil {
				return false, err
			}
			if uint64(ft) != protocol.QUICTCPFrameType {
				return false, nil
			}
			if !authed.Load() {
				return false, protocol.ErrInvalidRequest
			}
			handleQUICTCPStream(conn.Context(), str, dialer)
			return true, nil
		},
	}

	stop := context.AfterFunc(ctx, func() {
		_ = conn.CloseWithError(protocol.QUICCloseErrOK, "")
	})
	defer stop()

	if err := h3.ServeQUICConn(conn); err != nil && ctx.Err() == nil && conn.Context().Err() == nil {
		log.Printf("QUIC %s: %s", conn.RemoteAddr(), failure(err))
	}
	// 数据报接收阻塞在连接上下文上，先关闭连接再等待读取协程退出。
	if err := conn.CloseWithError(protocol.QUICCloseErrOK, ""); err != nil {
		log.Printf("QUIC close: %s", failure(err))
	}
	udpWG.Wait()
}

func isQUICAuthRequest(r *http.Request, dest, authToken string) bool {
	if r.Method != http.MethodPost || r.URL.Path != protocol.AuthPath {
		return false
	}
	if subtle.ConstantTimeCompare([]byte(r.Header.Get(protocol.HeaderAuth)), []byte(authToken)) != 1 {
		return false
	}
	if _, err := strconv.ParseUint(r.Header.Get(protocol.HeaderCCRX), 10, 64); err != nil || r.Header.Get(protocol.HeaderPadding) == "" {
		return false
	}
	if dest == "" {
		return true
	}
	host := r.Host
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	return strings.EqualFold(host, dest)
}

func handleQUICTCPStream(ctx context.Context, str *quic.Stream, dialer protocol.ProxyDialer) {
	defer str.Close()
	defer str.CancelRead(0)

	addr, err := protocol.ReadTCPRequest(str)
	if err != nil {
		return
	}
	target, err := dialer.DialTCP(str.Context(), addr)
	if err != nil {
		_ = protocol.WriteTCPResponse(str, false, "dial failed")
		return
	}
	closeTarget := sync.OnceFunc(func() {
		if err := target.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
			log.Printf("QUIC TCP close: %s", failure(err))
		}
	})
	defer closeTarget()
	stopConn := context.AfterFunc(ctx, closeTarget)
	defer stopConn()

	if err := protocol.WriteTCPResponse(str, true, ""); err != nil {
		return
	}

	// 本地发送 FIN 也会取消流上下文，正常半关闭前必须撤销此回调。
	stopStream := context.AfterFunc(str.Context(), closeTarget)
	defer stopStream()
	abort := sync.OnceFunc(func() {
		str.CancelRead(0)
		str.CancelWrite(0)
		closeTarget()
	})
	done := make(chan struct{})
	go func() {
		defer close(done)
		bufPtr := quicCopyPool.Get().(*[]byte)
		defer quicCopyPool.Put(bufPtr)
		if _, err := io.CopyBuffer(target, str, *bufPtr); err != nil {
			abort()
			return
		}
		if cw, ok := target.(interface{ CloseWrite() error }); ok {
			if err := cw.CloseWrite(); err != nil {
				abort()
			}
		}
	}()

	bufPtr := quicCopyPool.Get().(*[]byte)
	_, err = io.CopyBuffer(str, target, *bufPtr)
	quicCopyPool.Put(bufPtr)
	stopStream()
	if err != nil {
		abort()
	} else if err := str.Close(); err != nil {
		abort()
	}
	<-done
}

type quicUDPSession struct {
	id         uint32
	socket     *net.UDPConn
	lastActive atomic.Int64
	once       sync.Once
}

func (u *quicUDPSession) close() {
	u.once.Do(func() { _ = u.socket.Close() })
}

type quicDNSEntry struct {
	ip      netip.Addr
	expires time.Time
}

func serveQUICDatagrams(ctx context.Context, conn *quic.Conn, dialer protocol.ProxyDialer) {
	connCtx := conn.Context()
	defragger := protocol.NewDefragger()
	var packetID atomic.Uint32

	var mu sync.Mutex
	sessions := make(map[uint32]*quicUDPSession)
	var dnsMu sync.Mutex
	dnsCache := make(map[string]quicDNSEntry)
	dnsSem := make(chan struct{}, quicMaxDNSWorkers)
	var wg sync.WaitGroup

	defer func() {
		mu.Lock()
		for id, s := range sessions {
			delete(sessions, id)
			s.close()
		}
		mu.Unlock()
		wg.Wait()
	}()

	dispatch := func(sessionID uint32, ap netip.AddrPort, payload []byte) {
		mu.Lock()
		sess := sessions[sessionID]
		if sess == nil {
			if len(sessions) >= quicMaxUDPSessions {
				mu.Unlock()
				return
			}
			sock, err := dialer.ListenUDP(ctx)
			if err != nil {
				mu.Unlock()
				return
			}
			sess = &quicUDPSession{id: sessionID, socket: sock}
			sess.lastActive.Store(time.Now().UnixNano())
			sessions[sessionID] = sess
			wg.Go(func() {
				defer func() {
					mu.Lock()
					if sessions[sess.id] == sess {
						delete(sessions, sess.id)
					}
					mu.Unlock()
					sess.close()
				}()
				buf := make([]byte, 65535)
				var addrBuf [64]byte
				for {
					_ = sess.socket.SetReadDeadline(time.Now().Add(quicUDPIdle))
					n, src, err := sess.socket.ReadFromUDPAddrPort(buf)
					if err != nil {
						if ne, ok := err.(net.Error); ok && ne.Timeout() {
							if time.Since(time.Unix(0, sess.lastActive.Load())) >= quicUDPIdle {
								return
							}
							continue
						}
						return
					}
					sess.lastActive.Store(time.Now().UnixNano())
					pid := uint16(packetID.Add(1))
					addrSlice := src.AppendTo(addrBuf[:0])
					_ = protocol.SendFragmentedDatagramBytes(conn.SendDatagram, sess.id, pid, addrSlice, buf[:n], quicMaxDatagram)
				}
			})
		}
		mu.Unlock()

		sess.lastActive.Store(time.Now().UnixNano())
		_, _ = sess.socket.WriteToUDPAddrPort(payload, ap)
	}

	dispatchAddr := func(sessionID uint32, addrStr string, payload []byte) {
		if ap, err := netip.ParseAddrPort(addrStr); err == nil {
			dispatch(sessionID, ap, payload)
			return
		}
		host, portStr, err := net.SplitHostPort(addrStr)
		if err != nil {
			return
		}
		portNum, err := strconv.ParseUint(portStr, 10, 16)
		if err != nil {
			return
		}
		port := uint16(portNum)
		now := time.Now()
		dnsMu.Lock()
		entry, ok := dnsCache[host]
		if ok && now.After(entry.expires) {
			delete(dnsCache, host)
			ok = false
		}
		dnsMu.Unlock()
		if ok {
			dispatch(sessionID, netip.AddrPortFrom(entry.ip, port), payload)
			return
		}
		select {
		case dnsSem <- struct{}{}:
		default:
			return
		}
		pktCopy := make([]byte, len(payload))
		copy(pktCopy, payload)
		wg.Go(func() {
			defer func() { <-dnsSem }()
			resolveCtx, cancel := context.WithTimeout(connCtx, quicDNSTimeout)
			ips, err := net.DefaultResolver.LookupNetIP(resolveCtx, "ip", host)
			cancel()
			if err != nil || len(ips) == 0 {
				return
			}
			ip := ips[0].Unmap()
			dnsMu.Lock()
			if len(dnsCache) >= quicMaxUDPSessions {
				clear(dnsCache)
			}
			dnsCache[host] = quicDNSEntry{ip: ip, expires: time.Now().Add(quicDNSCacheTTL)}
			dnsMu.Unlock()
			dispatch(sessionID, netip.AddrPortFrom(ip, port), pktCopy)
		})
	}

	for {
		raw, err := conn.ReceiveDatagram(connCtx)
		if err != nil {
			return
		}
		dr, err := protocol.DecodeDatagramRaw(raw)
		if err != nil {
			continue
		}
		if dr.FragCount == 1 {
			dispatchAddr(dr.SessionID, string(dr.Addr), dr.Payload)
		} else {
			addr, full, complete := defragger.Feed(protocol.QUICDatagram{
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
			dispatchAddr(dr.SessionID, addr, full)
		}
	}
}

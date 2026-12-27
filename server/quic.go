package server

import (
	"context"
	"crypto/subtle"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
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

const quicStreamHandshakeTimeout = 10 * time.Second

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
	fallback, fallbackTr := newFallbackProxy(dest, destAddr)
	defer fallbackTr.CloseIdleConnections()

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

func newFallbackProxy(dest, destAddr string) (http.Handler, *http.Transport) {
	target := &url.URL{Scheme: "https", Host: destAddr}
	tr := &http.Transport{
		DialContext:     (&net.Dialer{Timeout: 10 * time.Second}).DialContext,
		TLSClientConfig: &tls.Config{ServerName: dest},
	}
	fallbackHost := dest
	if ip := net.ParseIP(fallbackHost); ip != nil && ip.To4() == nil {
		fallbackHost = "[" + fallbackHost + "]"
	}
	proxy := &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(target)
			if fallbackHost != "" {
				pr.Out.Host = fallbackHost
			}
			pr.Out.Header.Del(protocol.HeaderAuth)
			pr.Out.Header.Del(protocol.HeaderAuthNonce)
			pr.Out.Header.Del(protocol.HeaderCCRX)
			pr.Out.Header.Del(protocol.HeaderPadding)
		},
		Transport: tr,
		ErrorHandler: func(w http.ResponseWriter, _ *http.Request, _ error) {
			w.WriteHeader(http.StatusBadGateway)
		},
	}
	return proxy, tr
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
		slog.Warn(fmt.Sprintf("inbound/quic: %s: %s", conn.RemoteAddr(), failure(err)))
	}
	// 数据报接收阻塞在连接上下文上，先关闭连接再等待读取协程退出。
	if err := conn.CloseWithError(protocol.QUICCloseErrOK, ""); err != nil {
		slog.Warn(fmt.Sprintf("inbound/quic: close: %s", failure(err)))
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
	} else if strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]") {
		host = host[1 : len(host)-1]
	}
	return strings.EqualFold(host, dest)
}

func handleQUICTCPStream(ctx context.Context, str *quic.Stream, dialer protocol.ProxyDialer) {
	defer str.Close()
	defer str.CancelRead(0)

	if err := str.SetReadDeadline(time.Now().Add(quicStreamHandshakeTimeout)); err != nil {
		return
	}
	addr, err := protocol.ReadTCPRequest(str)
	if err != nil {
		return
	}
	if err := str.SetReadDeadline(time.Time{}); err != nil {
		return
	}
	target, err := dialer.DialTCP(str.Context(), addr)
	if err != nil {
		_ = str.SetWriteDeadline(time.Now().Add(quicStreamHandshakeTimeout))
		_ = protocol.WriteTCPResponse(str, false, "dial failed")
		return
	}
	closeTarget := sync.OnceFunc(func() {
		if err := target.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
			slog.Warn(fmt.Sprintf("inbound/quic: tcp close: %s", failure(err)))
		}
	})
	defer closeTarget()
	stopConn := context.AfterFunc(ctx, closeTarget)
	defer stopConn()

	if err := str.SetWriteDeadline(time.Now().Add(quicStreamHandshakeTimeout)); err != nil {
		return
	}
	if err := protocol.WriteTCPResponse(str, true, ""); err != nil {
		return
	}
	if err := str.SetWriteDeadline(time.Time{}); err != nil {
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

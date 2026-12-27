package protocol

import (
	"context"
	"io"
	"net"
	"net/http"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/http2"
)

const (
	udpTargetIdle     = 60 * time.Second
	h2VerifyTimeout   = 10 * time.Second
	h2ServerIdle      = 5 * time.Minute
	h2ServerReadIdle  = 60 * time.Second
	h2ServerPingWait  = 15 * time.Second
	h2UDPMaxDNSWorker = 16
)

// ProxyDialer 定义服务端出站 TCP/UDP 拨号能力，nil 时使用标准网络默认实现。
type ProxyDialer interface {
	DialTCP(ctx context.Context, addr string) (net.Conn, error)
	ListenUDP(ctx context.Context) (*net.UDPConn, error)
}

type defaultProxyDialer struct{}

func (defaultProxyDialer) DialTCP(ctx context.Context, addr string) (net.Conn, error) {
	return (&net.Dialer{Timeout: 10 * time.Second}).DialContext(ctx, "tcp", addr)
}

func (defaultProxyDialer) ListenUDP(context.Context) (*net.UDPConn, error) {
	return net.ListenUDP("udp", nil)
}

// ServeH2 在已验证的 TCP 隧道上运行服务端 HTTP/2 代理（支持 CONNECT 与 POST /mio-udp）。
func ServeH2(ctx context.Context, conn *TunnelConn, dialer ProxyDialer) error {
	if err := conn.SetReadDeadline(time.Now().Add(h2VerifyTimeout)); err != nil {
		_ = conn.Close()
		return err
	}
	if err := conn.VerifyFirst(); err != nil {
		_ = conn.Close()
		return err
	}
	if err := conn.SetReadDeadline(time.Time{}); err != nil {
		_ = conn.Close()
		return err
	}
	if dialer == nil {
		dialer = defaultProxyDialer{}
	}
	resolver := NewUDPResolver()
	srv := &http2.Server{
		MaxReadFrameSize:             16 << 10,
		MaxUploadBufferPerConnection: 16 << 20,
		MaxUploadBufferPerStream:     4 << 20,
		IdleTimeout:                  h2ServerIdle,
		ReadIdleTimeout:              h2ServerReadIdle,
		PingTimeout:                  h2ServerPingWait,
	}
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodConnect:
			serveH2Connect(w, r, dialer)
		case r.Method == http.MethodPost && r.URL.Path == h2UDPPath:
			serveH2UDP(w, r, dialer, resolver)
		default:
			http.Error(w, "not found", http.StatusNotFound)
		}
	})
	srv.ServeConn(conn, &http2.ServeConnOpts{
		Context: ctx,
		Handler: handler,
	})
	return nil
}

type flushWriter struct {
	w http.ResponseWriter
	f http.Flusher
}

func (fw flushWriter) Write(p []byte) (int, error) {
	n, err := fw.w.Write(p)
	if n > 0 && fw.f != nil {
		fw.f.Flush()
	}
	return n, err
}

func serveH2Connect(w http.ResponseWriter, r *http.Request, dialer ProxyDialer) {
	target, err := dialer.DialTCP(r.Context(), r.Host)
	if err != nil {
		http.Error(w, "dial failed", http.StatusBadGateway)
		return
	}
	closeTarget := sync.OnceFunc(func() { _ = target.Close() })
	defer closeTarget()
	stopCtx := context.AfterFunc(r.Context(), closeTarget)
	defer stopCtx()

	flusher, _ := w.(http.Flusher)
	w.WriteHeader(http.StatusOK)
	if flusher != nil {
		flusher.Flush()
	}

	done := make(chan struct{})
	go func() {
		defer close(done)
		bufPtr := copyPool.Get().(*[]byte)
		defer copyPool.Put(bufPtr)
		if _, err := io.CopyBuffer(target, r.Body, *bufPtr); err != nil {
			closeTarget()
			return
		}
		if cw, ok := target.(interface{ CloseWrite() error }); ok {
			if err := cw.CloseWrite(); err != nil {
				closeTarget()
			}
		}
	}()

	bufPtr := copyPool.Get().(*[]byte)
	_, _ = io.CopyBuffer(flushWriter{w: w, f: flusher}, target, *bufPtr)
	copyPool.Put(bufPtr)
	// 目标先结束时必须关闭 r.Body 解除上行读取阻塞，防止服务端与客户端互相等待死锁。
	closeTarget()
	_ = r.Body.Close()
	<-done
}

func serveH2UDP(w http.ResponseWriter, r *http.Request, dialer ProxyDialer, resolver *UDPResolver) {
	udpConn, err := dialer.ListenUDP(r.Context())
	if err != nil {
		http.Error(w, "udp unavailable", http.StatusBadGateway)
		return
	}
	defer udpConn.Close()

	flusher, _ := w.(http.Flusher)
	w.WriteHeader(http.StatusOK)
	if flusher != nil {
		flusher.Flush()
	}

	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()

	var lastActive atomic.Int64
	lastActive.Store(time.Now().UnixNano())

	downDone := make(chan struct{})
	go func() {
		defer close(downDone)
		defer r.Body.Close()
		rxBuf := AcquireUDPBuffer()
		defer ReleaseUDPBuffer(rxBuf)
		txBuf := udpBufPool.Get().(*[65765]byte)
		defer udpBufPool.Put(txBuf)
		for {
			dl, expired := NextIdleDeadline(lastActive.Load(), udpTargetIdle)
			if expired {
				return
			}
			_ = udpConn.SetReadDeadline(dl)
			n, src, err := udpConn.ReadFromUDPAddrPort(rxBuf[:maxUDPPayload])
			if err != nil {
				if ne, ok := err.(net.Error); ok && ne.Timeout() {
					continue
				}
				return
			}
			lastActive.Store(time.Now().UnixNano())
			frameLen, err := EncodeUDPAddrPortFrame(txBuf[:], UnmapAddrPort(src), rxBuf[:n])
			if err != nil {
				continue
			}
			_, werr := w.Write(txBuf[:frameLen])
			if werr == nil && flusher != nil {
				flusher.Flush()
			}
			if werr != nil {
				return
			}
		}
	}()

	dnsSem := make(chan struct{}, h2UDPMaxDNSWorker)
	var dnsWG sync.WaitGroup
	payloadBuf := AcquireUDPBuffer()
	defer ReleaseUDPBuffer(payloadBuf)
	for {
		addr, ap, n, err := ReadUDPFrame(r.Body, payloadBuf[:maxUDPPayload])
		if err != nil {
			break
		}
		lastActive.Store(time.Now().UnixNano())
		if ctx.Err() != nil {
			break
		}
		if ap.IsValid() {
			_, _ = udpConn.WriteToUDPAddrPort(payloadBuf[:n], UnmapAddrPort(ap))
			continue
		}
		host, portStr, err := net.SplitHostPort(addr)
		if err != nil {
			continue
		}
		portNum, err := strconv.ParseUint(portStr, 10, 16)
		if err != nil || portNum == 0 {
			continue
		}
		port := uint16(portNum)
		if ips, ok := resolver.LookupCached(host); ok {
			_ = WriteUDPWithFallback(udpConn, ips, port, payloadBuf[:n])
			continue
		}
		select {
		case dnsSem <- struct{}{}:
		default:
			continue
		}
		pktCopy := make([]byte, n)
		copy(pktCopy, payloadBuf[:n])
		dnsWG.Go(func() {
			defer func() { <-dnsSem }()
			ips, err := resolver.Resolve(ctx, host)
			if err != nil || len(ips) == 0 || ctx.Err() != nil {
				return
			}
			lastActive.Store(time.Now().UnixNano())
			_ = WriteUDPWithFallback(udpConn, ips, port, pktCopy)
		})
	}
	cancel()
	_ = udpConn.Close()
	dnsWG.Wait()
	<-downDone
}

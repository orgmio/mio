package protocol

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/http2"
)

const (
	// H2PoolSize 为 TCP 通道默认维持的并发 HTTP/2 长连接数。
	H2PoolSize = 4

	h2UDPPath            = "/mio-udp"
	defaultStreamTimeout = 3 * time.Second
	udpTargetIdle        = 60 * time.Second
)

var copyPool = sync.Pool{
	New: func() any {
		b := make([]byte, 32<<10)
		return &b
	},
}

var udpBufPool = sync.Pool{
	New: func() any {
		return new([65765]byte)
	},
}

// H2Pool 在 4 条并发 TCP 隧道上维护 HTTP/2 长连接池，按最少活跃流调度。
type H2Pool struct {
	dial          func(context.Context) (*TunnelConn, error)
	dest          string
	size          int
	streamTimeout time.Duration
	tr            *http2.Transport

	mu      sync.Mutex
	slots   []*h2Slot
	dialing []chan struct{}
	closed  atomic.Bool
}

type h2Slot struct {
	tunnel    *TunnelConn
	cc        *http2.ClientConn
	active    atomic.Int32
	lastUsed  atomic.Int64
	dead      atomic.Bool
	retired   atomic.Bool
	closeOnce sync.Once
}

// NewH2Pool 创建并发 HTTP/2 连接池。size <= 0 时默认使用 4 条连接。
func NewH2Pool(dial func(context.Context) (*TunnelConn, error), dest string, size int) *H2Pool {
	if size <= 0 {
		size = H2PoolSize
	}
	return &H2Pool{
		dial:          dial,
		dest:          dest,
		size:          size,
		streamTimeout: defaultStreamTimeout,
		tr: &http2.Transport{
			AllowHTTP:                  true,
			StrictMaxConcurrentStreams: true,
			ReadIdleTimeout:            45 * time.Second,
			PingTimeout:                10 * time.Second,
		},
		slots:   make([]*h2Slot, size),
		dialing: make([]chan struct{}, size),
	}
}

// SetStreamTimeout 调整单次建流超时检测窗口。
func (p *H2Pool) SetStreamTimeout(d time.Duration) {
	if d > 0 {
		p.streamTimeout = d
	}
}

func (s *h2Slot) healthy() bool {
	return s != nil && !s.dead.Load() && !s.retired.Load() && !s.tunnel.NeedRotate() && s.cc.CanTakeNewRequest()
}

func (s *h2Slot) release() {
	if s.active.Add(-1) == 0 && (s.retired.Load() || s.dead.Load()) {
		go s.close()
	}
}

func (s *h2Slot) retire(forceClose bool) {
	if s == nil {
		return
	}
	s.retired.Store(true)
	if forceClose || s.active.Load() == 0 {
		go s.close()
	}
}

func (s *h2Slot) close() {
	if s == nil {
		return
	}
	s.closeOnce.Do(func() {
		s.dead.Store(true)
		_ = s.cc.Close()
		_ = s.tunnel.Close()
	})
}

func (p *H2Pool) acquire(ctx context.Context) (*h2Slot, error) {
	for {
		if p.closed.Load() {
			return nil, net.ErrClosed
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}

		p.mu.Lock()
		var best *h2Slot
		emptyIdx := -1
		var waitCh chan struct{}

		for i := range p.size {
			s := p.slots[i]
			if s == nil {
				if p.dialing[i] == nil {
					if emptyIdx < 0 {
						emptyIdx = i
					}
				} else if waitCh == nil {
					waitCh = p.dialing[i]
				}
				continue
			}
			if !s.healthy() {
				// 达到轮换阈值但未死连接时仅退役不中断在途流；彻底失效时强制关闭。
				force := s.dead.Load() || !s.cc.CanTakeNewRequest()
				p.slots[i] = nil
				s.retire(force)
				if p.dialing[i] == nil && emptyIdx < 0 {
					emptyIdx = i
				}
				continue
			}
			if best == nil {
				best = s
				continue
			}
			sa, ba := s.active.Load(), best.active.Load()
			if sa < ba || (sa == ba && s.lastUsed.Load() > best.lastUsed.Load()) {
				best = s
			}
		}

		// 有空闲槽位（且当前最优槽位已有负载或尚无任何连接）时，按槽位占位去重，最多并发建连 size 条。
		if emptyIdx >= 0 && (best == nil || best.active.Load() > 0) {
			ch := make(chan struct{})
			p.dialing[emptyIdx] = ch
			p.mu.Unlock()

			fresh, err := p.openSlot(ctx)

			p.mu.Lock()
			p.dialing[emptyIdx] = nil
			close(ch)
			if err != nil {
				// 建连失败且已有健康槽位时退回复用，否则返回错误。
				if best != nil && best.healthy() {
					best.active.Add(1)
					best.lastUsed.Store(time.Now().UnixNano())
					p.mu.Unlock()
					return best, nil
				}
				p.mu.Unlock()
				return nil, err
			}
			if p.closed.Load() {
				p.mu.Unlock()
				fresh.close()
				return nil, net.ErrClosed
			}
			p.slots[emptyIdx] = fresh
			fresh.active.Add(1)
			fresh.lastUsed.Store(time.Now().UnixNano())
			p.mu.Unlock()
			return fresh, nil
		}

		if best != nil {
			best.active.Add(1)
			best.lastUsed.Store(time.Now().UnixNano())
			p.mu.Unlock()
			return best, nil
		}
		p.mu.Unlock()

		// 所有槽位都正在建连中：等待最早完成的建连槽位，避免重复建连。
		if waitCh != nil {
			select {
			case <-waitCh:
				continue
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
		return nil, errors.New("no healthy HTTP/2 tunnel slot available")
	}
}

func (p *H2Pool) openSlot(ctx context.Context) (*h2Slot, error) {
	tc, err := p.dial(ctx)
	if err != nil {
		return nil, err
	}
	cc, err := p.tr.NewClientConn(tc)
	if err != nil {
		_ = tc.Close()
		return nil, err
	}
	return &h2Slot{tunnel: tc, cc: cc}, nil
}

// DialTCP 通过 HTTP/2 CONNECT 建立到目标 host:port 的代理流。
func (p *H2Pool) DialTCP(ctx context.Context, addr string) (net.Conn, error) {
	slot, err := p.acquire(ctx)
	if err != nil {
		return nil, err
	}

	pr, pw := net.Pipe()
	reqCtx, cancel := context.WithCancel(context.Background())
	req := (&http.Request{
		Method: http.MethodConnect,
		URL:    &url.URL{Host: addr},
		Host:   addr,
		Header: make(http.Header),
		Body:   pr,
	}).WithContext(reqCtx)

	resp, err := p.roundTripWithTimeout(ctx, cancel, slot, req)
	if err != nil {
		cancel()
		_ = pw.Close()
		_ = pr.Close()
		slot.release()
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		_ = resp.Body.Close()
		cancel()
		_ = pw.Close()
		_ = pr.Close()
		slot.release()
		return nil, fmt.Errorf("HTTP/2 CONNECT failed: status %d", resp.StatusCode)
	}
	c := &h2StreamConn{
		body:   resp.Body,
		w:      pw,
		cancel: cancel,
		local:  slot.tunnel.LocalAddr(),
		remote: slot.tunnel.RemoteAddr(),
		onDone: slot.release,
	}
	c.ready.L = &c.mu
	go c.receive(c.body)
	return c, nil
}

// OpenUDP 通过 HTTP/2 POST /mio-udp 建立 UDP 关联流。
func (p *H2Pool) OpenUDP(ctx context.Context) (*H2UDP, error) {
	slot, err := p.acquire(ctx)
	if err != nil {
		return nil, err
	}

	pr, pw := io.Pipe()
	reqCtx, cancel := context.WithCancel(context.Background())
	dest := p.dest
	if dest == "" {
		dest = "localhost"
	}
	req := (&http.Request{
		Method:        http.MethodPost,
		URL:           &url.URL{Scheme: "http", Host: dest, Path: h2UDPPath},
		Host:          dest,
		Header:        make(http.Header),
		Body:          pr,
		ContentLength: -1,
	}).WithContext(reqCtx)

	resp, err := p.roundTripWithTimeout(ctx, cancel, slot, req)
	if err != nil {
		cancel()
		_ = pw.Close()
		_ = pr.Close()
		slot.release()
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		_ = resp.Body.Close()
		cancel()
		_ = pw.Close()
		_ = pr.Close()
		slot.release()
		return nil, fmt.Errorf("HTTP/2 UDP open failed: status %d", resp.StatusCode)
	}
	return &H2UDP{
		r:      resp.Body,
		w:      pw,
		cancel: cancel,
		onDone: slot.release,
	}, nil
}

func (p *H2Pool) roundTripWithTimeout(ctx context.Context, reqCancel context.CancelFunc, slot *h2Slot, req *http.Request) (*http.Response, error) {
	type rtRes struct {
		resp *http.Response
		err  error
	}
	ch := make(chan rtRes, 1)
	var abandoned atomic.Bool
	go func() {
		resp, err := slot.cc.RoundTrip(req)
		if !abandoned.CompareAndSwap(false, true) {
			if resp != nil && resp.Body != nil {
				_ = resp.Body.Close()
			}
			return
		}
		ch <- rtRes{resp: resp, err: err}
	}()

	timer := time.NewTimer(p.streamTimeout)
	defer timer.Stop()
	select {
	case res := <-ch:
		if res.err != nil && !slot.cc.CanTakeNewRequest() {
			slot.dead.Store(true)
			slot.retire(true)
		}
		return res.resp, res.err
	case <-timer.C:
		if !abandoned.CompareAndSwap(false, true) {
			if res := <-ch; res.resp != nil && res.resp.Body != nil {
				_ = res.resp.Body.Close()
			}
		}
		reqCancel()
		// 通过 HTTP/2 PING 区分“单个慢目标超时”与“隧道连接假死”，避免误杀同连接上的健康流。
		pingTimeout := min(time.Second, p.streamTimeout)
		pingCtx, pingCancel := context.WithTimeout(context.Background(), pingTimeout)
		pingErr := slot.cc.Ping(pingCtx)
		pingCancel()
		if pingErr != nil || !slot.cc.CanTakeNewRequest() {
			slot.dead.Store(true)
			slot.retire(true)
		}
		return nil, context.DeadlineExceeded
	case <-ctx.Done():
		if !abandoned.CompareAndSwap(false, true) {
			if res := <-ch; res.resp != nil && res.resp.Body != nil {
				_ = res.resp.Body.Close()
			}
		}
		reqCancel()
		return nil, ctx.Err()
	}
}

// Close 关闭连接池内所有 HTTP/2 隧道连接。
func (p *H2Pool) Close() error {
	if !p.closed.CompareAndSwap(false, true) {
		return nil
	}
	p.mu.Lock()
	slots := p.slots
	p.slots = make([]*h2Slot, p.size)
	p.mu.Unlock()
	for _, s := range slots {
		if s != nil {
			s.close()
		}
	}
	return nil
}

type h2StreamConn struct {
	h2Reader
	w      net.Conn
	body   io.ReadCloser
	cancel context.CancelFunc
	local  net.Addr
	remote net.Addr
	onDone func()
	once   sync.Once
}

func (c *h2StreamConn) Write(p []byte) (int, error) { return c.w.Write(p) }
func (c *h2StreamConn) CloseWrite() error           { return c.w.Close() }

func (c *h2StreamConn) Close() error {
	var err error
	c.once.Do(func() {
		c.cancel()
		c.h2Reader.close()
		err = errors.Join(c.w.Close(), c.body.Close())
		if c.onDone != nil {
			c.onDone()
		}
	})
	return err
}

func (c *h2StreamConn) LocalAddr() net.Addr  { return c.local }
func (c *h2StreamConn) RemoteAddr() net.Addr { return c.remote }
func (c *h2StreamConn) SetDeadline(d time.Time) error {
	return errors.Join(c.SetReadDeadline(d), c.SetWriteDeadline(d))
}
func (c *h2StreamConn) SetWriteDeadline(d time.Time) error { return c.w.SetWriteDeadline(d) }

// H2UDP 实现基于 HTTP/2 扩展流的 UDP 关联，兼容 client.Association 接口。
type H2UDP struct {
	r      io.ReadCloser
	w      *io.PipeWriter
	cancel context.CancelFunc
	onDone func()
	txMu   sync.Mutex
	once   sync.Once
}

func (u *H2UDP) Send(addr string, payload []byte) error {
	buf := udpBufPool.Get().(*[65765]byte)
	defer udpBufPool.Put(buf)
	n, err := EncodeUDPFrame(buf[:], addr, payload)
	if err != nil {
		return err
	}
	u.txMu.Lock()
	_, err = u.w.Write(buf[:n])
	u.txMu.Unlock()
	return err
}

func (u *H2UDP) Receive(buf []byte) (int, netip.AddrPort, error) {
	_, ap, n, err := ReadUDPFrame(u.r, buf)
	return n, ap, err
}

func (u *H2UDP) Close() error {
	var err error
	u.once.Do(func() {
		u.cancel()
		err = errors.Join(u.w.Close(), u.r.Close())
		if u.onDone != nil {
			u.onDone()
		}
	})
	return err
}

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
	if err := conn.VerifyFirst(); err != nil {
		_ = conn.Close()
		return err
	}
	if dialer == nil {
		dialer = defaultProxyDialer{}
	}
	srv := &http2.Server{
		MaxReadFrameSize:             16 << 10,
		MaxUploadBufferPerConnection: 16 << 20,
		MaxUploadBufferPerStream:     4 << 20,
	}
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodConnect:
			serveH2Connect(w, r, dialer)
		case r.Method == http.MethodPost && r.URL.Path == h2UDPPath:
			serveH2UDP(w, r, dialer)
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
	defer target.Close()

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
		_, _ = io.CopyBuffer(target, r.Body, *bufPtr)
		if cw, ok := target.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
	}()

	bufPtr := copyPool.Get().(*[]byte)
	_, _ = io.CopyBuffer(flushWriter{w: w, f: flusher}, target, *bufPtr)
	copyPool.Put(bufPtr)
	// 目标先结束时必须关闭 r.Body 解除上行读取阻塞，防止服务端与客户端互相等待死锁。
	_ = target.Close()
	_ = r.Body.Close()
	<-done
}

func serveH2UDP(w http.ResponseWriter, r *http.Request, dialer ProxyDialer) {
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

	var writeMu sync.Mutex
	downDone := make(chan struct{})
	go func() {
		defer close(downDone)
		defer r.Body.Close()
		rxBuf := udpBufPool.Get().(*[65765]byte)
		defer udpBufPool.Put(rxBuf)
		txBuf := udpBufPool.Get().(*[65765]byte)
		defer udpBufPool.Put(txBuf)
		for {
			_ = udpConn.SetReadDeadline(time.Now().Add(udpTargetIdle))
			n, src, err := udpConn.ReadFromUDPAddrPort(rxBuf[:maxUDPPayload])
			if err != nil {
				if ne, ok := err.(net.Error); ok && ne.Timeout() {
					if time.Since(time.Unix(0, lastActive.Load())) >= udpTargetIdle {
						return
					}
					continue
				}
				return
			}
			lastActive.Store(time.Now().UnixNano())
			frameLen, err := EncodeUDPAddrPortFrame(txBuf[:], src, rxBuf[:n])
			if err != nil {
				continue
			}
			writeMu.Lock()
			_, werr := w.Write(txBuf[:frameLen])
			if werr == nil && flusher != nil {
				flusher.Flush()
			}
			writeMu.Unlock()
			if werr != nil {
				return
			}
		}
	}()

	payloadBuf := udpBufPool.Get().(*[65765]byte)
	defer udpBufPool.Put(payloadBuf)
	for {
		addr, ap, n, err := ReadUDPFrame(r.Body, payloadBuf[:maxUDPPayload])
		if err != nil {
			break
		}
		lastActive.Store(time.Now().UnixNano())
		if !ap.IsValid() {
			resolved, err := net.ResolveUDPAddr("udp", addr)
			if err != nil {
				continue
			}
			ap = resolved.AddrPort()
		}
		if ctx.Err() != nil {
			break
		}
		_, _ = udpConn.WriteToUDPAddrPort(payloadBuf[:n], ap)
	}
	_ = udpConn.Close()
	<-downDone
}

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
		return new([65536]byte)
	},
}

// H2Pool 在 4 条并发 TCP 隧道上维护 HTTP/2 长连接池，按最少活跃流调度。
type H2Pool struct {
	dial          func(context.Context) (*TunnelConn, error)
	dest          string
	size          int
	streamTimeout time.Duration
	tr            *http2.Transport

	mu     sync.Mutex
	slots  []*h2Slot
	closed atomic.Bool
}

type h2Slot struct {
	tunnel   *TunnelConn
	cc       *http2.ClientConn
	active   atomic.Int32
	lastUsed atomic.Int64
	dead     atomic.Bool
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
		slots: make([]*h2Slot, size),
	}
}

// SetStreamTimeout 调整单次建流超时检测窗口。
func (p *H2Pool) SetStreamTimeout(d time.Duration) {
	if d > 0 {
		p.streamTimeout = d
	}
}

func (s *h2Slot) healthy() bool {
	return s != nil && !s.dead.Load() && !s.tunnel.Exhausted() && s.cc.CanTakeNewRequest()
}

func (s *h2Slot) close() {
	if s == nil {
		return
	}
	s.dead.Store(true)
	_ = s.cc.Close()
	_ = s.tunnel.Close()
}

func (p *H2Pool) acquire(ctx context.Context) (*h2Slot, error) {
	if p.closed.Load() {
		return nil, net.ErrClosed
	}

	// 快速路径：无死槽时直接找最少活跃流（同活跃数优先最新复用）。
	p.mu.Lock()
	var best *h2Slot
	emptyIdx := -1
	for i, s := range p.slots {
		if s == nil {
			if emptyIdx < 0 {
				emptyIdx = i
			}
			continue
		}
		if !s.healthy() {
			// 已失效或序号耗尽的连接在无活跃流时淘汰，否则标记替换槽位。
			if s.active.Load() == 0 {
				go s.close()
			}
			p.slots[i] = nil
			if emptyIdx < 0 {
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

	// 还有空闲槽位且当前最优连接已有并发流（或尚无任何连接），扩建新连接直到满 4 条。
	if emptyIdx >= 0 && (best == nil || best.active.Load() > 0) {
		p.mu.Unlock()
		fresh, err := p.openSlot(ctx)
		if err != nil {
			if best != nil && best.healthy() {
				best.active.Add(1)
				best.lastUsed.Store(time.Now().UnixNano())
				return best, nil
			}
			return nil, err
		}
		p.mu.Lock()
		if p.closed.Load() {
			p.mu.Unlock()
			fresh.close()
			return nil, net.ErrClosed
		}
		placed := false
		for i, s := range p.slots {
			if s == nil {
				p.slots[i] = fresh
				placed = true
				break
			}
		}
		if !placed {
			// 槽位已被并发协程填满，淘汰最老的空闲连接。
			victim := -1
			var oldest int64 = 1<<63 - 1
			for i, s := range p.slots {
				if s.active.Load() == 0 && s.lastUsed.Load() < oldest {
					oldest = s.lastUsed.Load()
					victim = i
				}
			}
			if victim >= 0 {
				old := p.slots[victim]
				p.slots[victim] = fresh
				go old.close()
			} else {
				p.mu.Unlock()
				fresh.close()
				return p.acquire(ctx)
			}
		}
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
	return nil, errors.New("no healthy HTTP/2 tunnel slot available")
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

	pr, pw := io.Pipe()
	reqCtx, cancel := context.WithCancel(context.Background())
	req := (&http.Request{
		Method: http.MethodConnect,
		URL:    &url.URL{Host: addr},
		Host:   addr,
		Header: make(http.Header),
		Body:   pr,
	}).WithContext(reqCtx)

	resp, err := p.roundTripWithTimeout(ctx, slot, req)
	if err != nil {
		cancel()
		_ = pw.Close()
		_ = pr.Close()
		slot.active.Add(-1)
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		_ = resp.Body.Close()
		cancel()
		_ = pw.Close()
		_ = pr.Close()
		slot.active.Add(-1)
		return nil, fmt.Errorf("HTTP/2 CONNECT failed: status %d", resp.StatusCode)
	}
	return &h2StreamConn{
		r:      resp.Body,
		w:      pw,
		cancel: cancel,
		local:  slot.tunnel.LocalAddr(),
		remote: slot.tunnel.RemoteAddr(),
		onDone: func() { slot.active.Add(-1) },
	}, nil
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

	resp, err := p.roundTripWithTimeout(ctx, slot, req)
	if err != nil {
		cancel()
		_ = pw.Close()
		_ = pr.Close()
		slot.active.Add(-1)
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		_ = resp.Body.Close()
		cancel()
		_ = pw.Close()
		_ = pr.Close()
		slot.active.Add(-1)
		return nil, fmt.Errorf("HTTP/2 UDP open failed: status %d", resp.StatusCode)
	}
	return &H2UDP{
		r:      resp.Body,
		w:      pw,
		cancel: cancel,
		onDone: func() { slot.active.Add(-1) },
	}, nil
}

func (p *H2Pool) roundTripWithTimeout(ctx context.Context, slot *h2Slot, req *http.Request) (*http.Response, error) {
	type rtRes struct {
		resp *http.Response
		err  error
	}
	ch := make(chan rtRes, 1)
	go func() {
		resp, err := slot.cc.RoundTrip(req)
		ch <- rtRes{resp: resp, err: err}
	}()

	timer := time.NewTimer(p.streamTimeout)
	defer timer.Stop()
	select {
	case res := <-ch:
		if res.err != nil && !slot.cc.CanTakeNewRequest() {
			slot.dead.Store(true)
		}
		return res.resp, res.err
	case <-timer.C:
		// 建流超时说明该 TCP 连接可能假死，立即标记失效防止阻塞后续流。
		slot.dead.Store(true)
		go slot.close()
		return nil, context.DeadlineExceeded
	case <-ctx.Done():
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
	r      io.ReadCloser
	w      *io.PipeWriter
	cancel context.CancelFunc
	local  net.Addr
	remote net.Addr
	onDone func()
	once   sync.Once
}

func (c *h2StreamConn) Read(p []byte) (int, error)  { return c.r.Read(p) }
func (c *h2StreamConn) Write(p []byte) (int, error) { return c.w.Write(p) }
func (c *h2StreamConn) CloseWrite() error           { return c.w.Close() }

func (c *h2StreamConn) Close() error {
	var err error
	c.once.Do(func() {
		c.cancel()
		err = errors.Join(c.w.Close(), c.r.Close())
		if c.onDone != nil {
			c.onDone()
		}
	})
	return err
}

func (c *h2StreamConn) LocalAddr() net.Addr                { return c.local }
func (c *h2StreamConn) RemoteAddr() net.Addr               { return c.remote }
func (c *h2StreamConn) SetDeadline(time.Time) error        { return nil }
func (c *h2StreamConn) SetReadDeadline(time.Time) error    { return nil }
func (c *h2StreamConn) SetWriteDeadline(time.Time) error   { return nil }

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
	buf := udpBufPool.Get().(*[65536]byte)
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
	_ = target.Close()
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

	// 按目标记录活跃时间，配合下行读循环按 60s 空闲自动退出。
	var lastActive atomic.Int64
	lastActive.Store(time.Now().UnixNano())

	var writeMu sync.Mutex
	downDone := make(chan struct{})
	go func() {
		defer close(downDone)
		rxBuf := udpBufPool.Get().(*[65536]byte)
		defer udpBufPool.Put(rxBuf)
		txBuf := udpBufPool.Get().(*[65536]byte)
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

	payloadBuf := udpBufPool.Get().(*[65536]byte)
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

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

	ctx    context.Context
	cancel context.CancelFunc

	mu      sync.Mutex
	slots   []*h2Slot
	dialing []chan struct{}
	epoch   uint64
	closed  atomic.Bool
}

type h2Slot struct {
	tunnel    *TunnelConn
	cc        *http2.ClientConn
	active    atomic.Int32
	lastUsed  atomic.Int64
	dead      atomic.Bool
	retired   atomic.Bool
	probing   atomic.Bool
	closeOnce sync.Once
}

// NewH2Pool 创建并发 HTTP/2 连接池。size <= 0 时默认使用 4 条连接。
func NewH2Pool(dial func(context.Context) (*TunnelConn, error), dest string, size int) *H2Pool {
	if size <= 0 {
		size = H2PoolSize
	}
	ctx, cancel := context.WithCancel(context.Background())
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
		ctx:     ctx,
		cancel:  cancel,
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

		// 已有健康热槽位时直接复用，同时在后台异步预热空闲槽位，避免阻塞新请求 3-4 RTT。
		if best != nil {
			needWarm := emptyIdx >= 0 && best.active.Load() > 0
			var warmCh chan struct{}
			var epoch uint64
			if needWarm {
				warmCh = make(chan struct{})
				p.dialing[emptyIdx] = warmCh
				epoch = p.epoch
			}
			best.active.Add(1)
			best.lastUsed.Store(time.Now().UnixNano())
			p.mu.Unlock()
			if needWarm {
				go p.warmSlot(emptyIdx, warmCh, epoch)
			}
			return best, nil
		}

		// 尚无任何可用连接且有空闲槽位：按槽位占位去重，最多并发建连 size 条。
		if emptyIdx >= 0 {
			ch := make(chan struct{})
			p.dialing[emptyIdx] = ch
			epoch := p.epoch
			p.mu.Unlock()

			fresh, err := p.openSlot(ctx)

			p.mu.Lock()
			p.dialing[emptyIdx] = nil
			close(ch)
			if err != nil {
				p.mu.Unlock()
				return nil, err
			}
			if p.closed.Load() {
				p.mu.Unlock()
				fresh.close()
				return nil, net.ErrClosed
			}
			if p.epoch != epoch {
				p.mu.Unlock()
				fresh.close()
				continue
			}
			p.slots[emptyIdx] = fresh
			fresh.active.Add(1)
			fresh.lastUsed.Store(time.Now().UnixNano())
			p.mu.Unlock()
			return fresh, nil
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

func (p *H2Pool) warmSlot(idx int, ch chan struct{}, epoch uint64) {
	dialCtx, cancel := context.WithTimeout(p.ctx, 10*time.Second)
	defer cancel()
	fresh, err := p.openSlot(dialCtx)
	if err == nil {
		// 主动发出 PING，使客户端首帧立即发出并通过服务端 VerifyFirst，避免预热空槽位在 10s 后被服务端超时掐断。
		if err = fresh.cc.Ping(dialCtx); err != nil {
			fresh.close()
			fresh = nil
		}
	}

	p.mu.Lock()
	p.dialing[idx] = nil
	close(ch)
	if err != nil {
		p.mu.Unlock()
		return
	}
	if p.closed.Load() || p.epoch != epoch || p.slots[idx] != nil {
		p.mu.Unlock()
		fresh.close()
		return
	}
	fresh.lastUsed.Store(time.Now().UnixNano())
	p.slots[idx] = fresh
	p.mu.Unlock()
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
		if resp.StatusCode == http.StatusBadGateway {
			return nil, fmt.Errorf("%w: HTTP/2 CONNECT status %d", ErrRemoteDial, resp.StatusCode)
		}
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
	dest := formatHostForURL(p.dest)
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
		// 异步 PING 探活，避免在慢目标超时路径上继续同步阻塞调用方 1 秒。
		if slot.probing.CompareAndSwap(false, true) {
			pingTimeout := min(time.Second, p.streamTimeout)
			go func() {
				defer slot.probing.Store(false)
				pingCtx, pingCancel := context.WithTimeout(p.ctx, pingTimeout)
				pingErr := slot.cc.Ping(pingCtx)
				pingCancel()
				if pingErr != nil || !slot.cc.CanTakeNewRequest() {
					slot.dead.Store(true)
					slot.retire(true)
				}
			}()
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

// Reset 退役池中当前所有连接槽位而不中断在途流，网络切换后新请求立即重建连接。
func (p *H2Pool) Reset() {
	p.mu.Lock()
	p.epoch++
	slots := p.slots
	p.slots = make([]*h2Slot, p.size)
	p.mu.Unlock()
	for _, s := range slots {
		if s != nil {
			s.retire(false)
		}
	}
}

// Close 关闭连接池内所有 HTTP/2 隧道连接。
func (p *H2Pool) Close() error {
	if !p.closed.CompareAndSwap(false, true) {
		return nil
	}
	p.cancel()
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

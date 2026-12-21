package client

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type noopAssoc struct{}

func (noopAssoc) Send(string, []byte) error                  { return nil }
func (noopAssoc) Receive([]byte) (int, netip.AddrPort, error) { return 0, netip.AddrPort{}, net.ErrClosed }
func (noopAssoc) Close() error                               { return nil }

type fakePath struct {
	name      string
	dialCount atomic.Int32
	dialErr   atomic.Pointer[error]
	closed    atomic.Bool
	onDial    func(ctx context.Context, addr string) (net.Conn, error)
}

func (f *fakePath) DialTCP(ctx context.Context, addr string) (net.Conn, error) {
	f.dialCount.Add(1)
	if f.onDial != nil {
		return f.onDial(ctx, addr)
	}
	if ep := f.dialErr.Load(); ep != nil && *ep != nil {
		return nil, *ep
	}
	if f.closed.Load() {
		return nil, net.ErrClosed
	}
	a, b := net.Pipe()
	_ = b.Close()
	return a, nil
}

func (f *fakePath) OpenUDP(_ context.Context) (Association, error) {
	if ep := f.dialErr.Load(); ep != nil && *ep != nil {
		return nil, *ep
	}
	if f.closed.Load() {
		return nil, net.ErrClosed
	}
	return noopAssoc{}, nil
}

func (f *fakePath) Closed() bool { return f.closed.Load() }
func (f *fakePath) Close() error { f.closed.Store(true); return nil }

func TestRouterColdStartTCPAndGracefulUpgrade(t *testing.T) {
	// 保持在途 TCP 流，确认升级到 QUIC 时不掐断旧 TCP 流且新流切至 QUIC。
	tcpPath := &fakePath{name: "tcp"}
	var inFlightPeer net.Conn
	tcpPath.onDial = func(_ context.Context, _ string) (net.Conn, error) {
		a, b := net.Pipe()
		inFlightPeer = b
		return a, nil
	}

	probeGate := make(chan struct{})
	quicPath := &fakePath{name: "quic"}

	r, err := NewRouter(RouterConfig{
		Transport: "auto",
		TCP:       tcpPath,
		DialQUIC: func(ctx context.Context) (PathSession, error) {
			<-probeGate
			return quicPath, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()

	// 冷启动首连立即走 TCP，不被阻塞中的 QUIC 探测拖慢。
	c1, err := r.DialTCP(context.Background(), "example.com:443")
	if err != nil {
		t.Fatalf("first DialTCP: %v", err)
	}
	defer c1.Close()
	if tcpPath.dialCount.Load() != 1 || r.State() != StateTCPActive {
		t.Fatalf("expected TCP_ACTIVE on cold start, state=%v tcp=%d", r.State(), tcpPath.dialCount.Load())
	}

	// 放行后台 QUIC 探针并等待优雅升级
	close(probeGate)
	deadline := time.Now().Add(time.Second)
	for r.State() != StateQUICActive && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if r.State() != StateQUICActive {
		t.Fatalf("expected QUIC_ACTIVE after probe, got %v", r.State())
	}

	// 验证在途 TCP 流 0 断连
	go func() { _, _ = inFlightPeer.Write([]byte("still-alive")) }()
	buf := make([]byte, 16)
	n, err := c1.Read(buf)
	if err != nil || string(buf[:n]) != "still-alive" {
		t.Fatalf("in-flight TCP stream disrupted on QUIC upgrade: n=%d err=%v", n, err)
	}
	_ = inFlightPeer.Close()

	// 新流走 QUIC
	c2, err := r.DialTCP(context.Background(), "example.com:443")
	if err != nil {
		t.Fatalf("second DialTCP: %v", err)
	}
	_ = c2.Close()
	if quicPath.dialCount.Load() != 1 {
		t.Fatalf("expected new stream on QUIC, count=%d", quicPath.dialCount.Load())
	}
}

func TestRouterHardBlockBackoffAndNetworkReset(t *testing.T) {
	var mu sync.Mutex
	now := time.Unix(1_700_000_000, 0)
	getNow := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return now
	}
	advance := func(d time.Duration) {
		mu.Lock()
		now = now.Add(d)
		mu.Unlock()
	}

	tcpPath := &fakePath{name: "tcp"}
	var quicProbes atomic.Int32
	var allowQUIC atomic.Bool

	r, err := NewRouter(RouterConfig{
		Transport:   "auto",
		TCP:         tcpPath,
		BaseBackoff: 60 * time.Second,
		MaxBackoff:  30 * time.Minute,
		Now:         getNow,
		DialQUIC: func(context.Context) (PathSession, error) {
			quicProbes.Add(1)
			if !allowQUIC.Load() {
				return nil, errors.New("udp blocked")
			}
			return &fakePath{name: "quic"}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()

	// 首次请求走 TCP，触发后台 QUIC 探测失败进入 QUIC_BROKEN（冷却 60s）
	c, err := r.DialTCP(context.Background(), "example.com:443")
	if err != nil {
		t.Fatal(err)
	}
	_ = c.Close()

	deadline := time.Now().Add(time.Second)
	for r.State() != StateQUICBroken && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if r.State() != StateQUICBroken {
		t.Fatalf("expected QUIC_BROKEN, got %v", r.State())
	}

	// 冷却期内多次请求不再反复撞 QUIC
	advance(30 * time.Second)
	for range 5 {
		c, err := r.DialTCP(context.Background(), "example.com:443")
		if err != nil {
			t.Fatal(err)
		}
		_ = c.Close()
	}
	if quicProbes.Load() != 1 {
		t.Fatalf("expected 1 probe during cooldown, got %d", quicProbes.Load())
	}

	// 冷却到期（>=60s），仍阻断则第二次失败并指数退避到 120s
	advance(31 * time.Second)
	c, _ = r.DialTCP(context.Background(), "example.com:443")
	_ = c.Close()
	deadline = time.Now().Add(time.Second)
	for quicProbes.Load() < 2 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	time.Sleep(20 * time.Millisecond)
	// 前进 90s（小于 120s 二次冷却），仍不应探测
	advance(90 * time.Second)
	c, _ = r.DialTCP(context.Background(), "example.com:443")
	_ = c.Close()
	if quicProbes.Load() != 2 {
		t.Fatalf("expected exponential backoff (120s) to suppress probe, probes=%d", quicProbes.Load())
	}

	// 网络切换重置立即清空 Broken 并允许恢复
	allowQUIC.Store(true)
	r.ResetNetwork()
	if r.State() != StateInit {
		t.Fatalf("expected INIT after ResetNetwork, got %v", r.State())
	}
	c, _ = r.DialTCP(context.Background(), "example.com:443")
	_ = c.Close()
	deadline = time.Now().Add(time.Second)
	for r.State() != StateQUICActive && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if r.State() != StateQUICActive {
		t.Fatalf("expected QUIC_ACTIVE after network reset, got %v", r.State())
	}
}

func TestRouterSoftInterferenceHysteresis(t *testing.T) {
	tcpPath := &fakePath{name: "tcp"}
	quicPath := &fakePath{name: "quic"}

	r, err := NewRouter(RouterConfig{
		Transport:      "auto",
		TCP:            tcpPath,
		BaseBackoff:    time.Millisecond,
		DegradeWindows: 2,
		DegradeLoss:    0.08,
		RecoverLoss:    0.02,
		DialQUIC: func(context.Context) (PathSession, error) {
			return quicPath, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()

	// 先切入 QUIC_ACTIVE
	r.promoteQUIC(quicPath, 40*time.Millisecond)
	if r.State() != StateQUICActive {
		t.Fatalf("expected QUIC_ACTIVE, got %v", r.State())
	}

	// 单个劣化窗口不立即降级（防抖）
	r.ReportQUICQuality(0.10, 80*time.Millisecond)
	if r.State() != StateQUICActive {
		t.Fatalf("single bad window should not degrade, state=%v", r.State())
	}

	// 连续两个劣化窗口触发软降级
	r.ReportQUICQuality(0.12, 90*time.Millisecond)
	if r.State() != StateQUICBroken {
		t.Fatalf("expected QUIC_BROKEN after 2 bad windows, got %v", r.State())
	}
}

func TestRouterDelayedRaceReconnect(t *testing.T) {
	tcpPath := &fakePath{name: "tcp"}
	q1 := &fakePath{name: "quic-1"}
	q2 := &fakePath{name: "quic-2"}

	var slowQUIC atomic.Bool
	r, err := NewRouter(RouterConfig{
		Transport:    "auto",
		TCP:          tcpPath,
		MaxRaceDelay: 40 * time.Millisecond,
		ProbeTimeout: 500 * time.Millisecond,
		DialQUIC: func(ctx context.Context) (PathSession, error) {
			if slowQUIC.Load() {
				select {
				case <-time.After(200 * time.Millisecond):
				case <-ctx.Done():
					return nil, ctx.Err()
				}
			}
			return q2, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()

	// 先建立已知可用的 QUIC，再模拟旧 QUIC 会话断连
	r.promoteQUIC(q1, 10*time.Millisecond)
	_ = q1.Close()

	// 快速 QUIC 应在延迟窗口内直接胜出，不触发 TCP
	c, err := r.DialTCP(context.Background(), "example.com:443")
	if err != nil {
		t.Fatalf("fast QUIC race failed: %v", err)
	}
	_ = c.Close()
	if tcpPath.dialCount.Load() != 0 || q2.dialCount.Load() != 1 {
		t.Fatalf("expected QUIC win without TCP dial: tcp=%d quic=%d", tcpPath.dialCount.Load(), q2.dialCount.Load())
	}

	// 再断开 QUIC 并让 QUIC 变慢，超过延迟窗口后 TCP 应胜出并标 Broken
	_ = q2.Close()
	slowQUIC.Store(true)
	c, err = r.DialTCP(context.Background(), "example.com:443")
	if err != nil {
		t.Fatalf("slow QUIC race fallback failed: %v", err)
	}
	_ = c.Close()
	if tcpPath.dialCount.Load() != 1 || r.State() != StateQUICBroken {
		t.Fatalf("expected TCP win and QUIC_BROKEN: tcp=%d state=%v", tcpPath.dialCount.Load(), r.State())
	}
}

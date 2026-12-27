package client

import (
	"context"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/orgmio/mio/v2/protocol"
)

// 回归测试：并发重连 QUIC 时必须去重，不能触发多次重复握手。
func TestRouterQUICConcurrentReconnectDedup(t *testing.T) {
	for _, mode := range []string{"udp", "auto"} {
		t.Run(mode, func(t *testing.T) {
			var dials atomic.Int32
			tcpPath := &fakePath{name: "tcp"}
			r, err := NewRouter(RouterConfig{
				Transport:    mode,
				TCP:          tcpPath,
				MaxRaceDelay: 200 * time.Millisecond,
				ProbeTimeout: 2 * time.Second,
				DialQUIC: func(ctx context.Context) (PathSession, error) {
					dials.Add(1)
					select {
					case <-time.After(40 * time.Millisecond):
					case <-ctx.Done():
						return nil, ctx.Err()
					}
					return &fakePath{name: "quic"}, nil
				},
			})
			if err != nil {
				t.Fatal(err)
			}
			defer r.Close()

			if mode == "auto" {
				// 预置已知可用 QUIC 再断开，触发延迟竞速重连。
				old := &fakePath{name: "old-quic"}
				r.promoteQUIC(old, 15*time.Millisecond)
				_ = old.Close()
			}

			var wg sync.WaitGroup
			for range 16 {
				wg.Go(func() {
					c, err := r.DialTCP(context.Background(), "example.com:443")
					if err != nil {
						t.Errorf("DialTCP: %v", err)
						return
					}
					_ = c.Close()
				})
			}
			wg.Wait()

			if got := dials.Load(); got != 1 {
				t.Fatalf("mode=%s concurrent QUIC dials = %d, want 1", mode, got)
			}
		})
	}
}

type qualityPath struct {
	fakePath
	mu    sync.Mutex
	stats LinkStats
}

func (q *qualityPath) setStats(st LinkStats) {
	q.mu.Lock()
	q.stats = st
	q.mu.Unlock()
}

func (q *qualityPath) LinkStats() LinkStats {
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.stats
}

// 回归测试：接入真实链路质量监测（无需手工调用 ReportQUICQuality）与恢复滞回校验。
func TestRouterRealQualityMonitorAndRecoveryHysteresis(t *testing.T) {
	tcpPath := &fakePath{name: "tcp"}
	q1 := &qualityPath{fakePath: fakePath{name: "q1"}}
	q1.setStats(LinkStats{Acked: 100, Lost: 0, SRTT: 30 * time.Millisecond, MinRTT: 30 * time.Millisecond})

	var probeStage atomic.Int32
	r, err := NewRouter(RouterConfig{
		Transport:         "auto",
		TCP:               tcpPath,
		BaseBackoff:       30 * time.Millisecond,
		HealthInterval:    15 * time.Millisecond,
		MinQualitySamples: 20,
		DegradeWindows:    2,
		DegradeLoss:       0.08,
		RecoverLoss:       0.02,
		DisableNetMonitor: true,
		DialQUIC: func(context.Context) (PathSession, error) {
			stage := probeStage.Add(1)
			qp := &qualityPath{fakePath: fakePath{name: "probe"}}
			if stage == 1 {
				// 第一次恢复探针处于高丢包/滞回区间（5% > RecoverLoss 2%），应被拒绝恢复！
				qp.setStats(LinkStats{Acked: 95, Lost: 5, SRTT: 40 * time.Millisecond, MinRTT: 30 * time.Millisecond})
				return qp, nil
			}
			// 第二次探针链路完全恢复（0% 丢包、低延迟），应成功升级回 QUIC_ACTIVE。
			qp.setStats(LinkStats{Acked: 100, Lost: 0, SRTT: 32 * time.Millisecond, MinRTT: 30 * time.Millisecond})
			return qp, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()

	r.promoteQUIC(q1, 30*time.Millisecond)
	time.Sleep(25 * time.Millisecond)

	// 连续两个采样周期出现 15% 真实丢包，后台健康监测应自动触发软降级。
	q1.setStats(LinkStats{Acked: 185, Lost: 15, SRTT: 40 * time.Millisecond, MinRTT: 30 * time.Millisecond})
	time.Sleep(25 * time.Millisecond)
	q1.setStats(LinkStats{Acked: 270, Lost: 30, SRTT: 40 * time.Millisecond, MinRTT: 30 * time.Millisecond})

	deadline := time.Now().Add(time.Second)
	for r.State() != StateQUICBroken && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if r.State() != StateQUICBroken {
		t.Fatalf("expected auto soft-downgrade to QUIC_BROKEN via real quality monitor, got %v", r.State())
	}

	// 冷却到期后触发第 1 次探针（5% 丢包处于滞回区），应保持 QUIC_BROKEN 不横跳。
	time.Sleep(40 * time.Millisecond)
	c, _ := r.DialTCP(context.Background(), "example.com:443")
	_ = c.Close()
	deadline = time.Now().Add(time.Second)
	for probeStage.Load() < 1 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	time.Sleep(20 * time.Millisecond)
	if r.State() != StateQUICBroken {
		t.Fatalf("hysteresis should reject 5%%-loss recovery probe, got %v", r.State())
	}

	// 第二次冷却（60ms）到期后探针质量干净，应成功恢复为 QUIC_ACTIVE。
	time.Sleep(70 * time.Millisecond)
	c, _ = r.DialTCP(context.Background(), "example.com:443")
	_ = c.Close()
	deadline = time.Now().Add(time.Second)
	for r.State() != StateQUICActive && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if r.State() != StateQUICActive {
		t.Fatalf("expected recovery to QUIC_ACTIVE on clean probe, got %v", r.State())
	}
}

// 回归测试：网络接口 IP 变化时，后台网络监控自动触发 ResetNetwork 清空 Broken 状态。
func TestRouterNetworkMonitorAutoReset(t *testing.T) {
	var fp atomic.Value
	fp.Store("en0:192.168.1.10")

	tcpPath := &fakePath{name: "tcp"}
	r, err := NewRouter(RouterConfig{
		Transport:        "auto",
		TCP:              tcpPath,
		BaseBackoff:      10 * time.Minute,
		NetCheckInterval: 15 * time.Millisecond,
		NetFingerprint: func() string {
			return fp.Load().(string)
		},
		DialQUIC: func(context.Context) (PathSession, error) {
			return &fakePath{name: "quic"}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()

	// 先置为长时间 Broken
	r.markQUICBroken()
	if r.State() != StateQUICBroken {
		t.Fatalf("expected QUIC_BROKEN, got %v", r.State())
	}

	// 模拟切换到蜂窝网络 / 新出口 IP
	fp.Store("pdp_ip0:10.24.0.5")

	deadline := time.Now().Add(time.Second)
	for r.State() != StateInit && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if r.State() != StateInit {
		t.Fatalf("expected network change to auto-reset state to INIT, got %v", r.State())
	}
}

// 回归测试：真实 DialQUIC 耗时含握手与 /auth（>= 2 RTT），只要 SRTT 健康应允许从 QUIC_BROKEN 恢复。
func TestRouterRecoveryAllowsMultiRTTDialWhenSRTTHealthy(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	var nowMu sync.Mutex
	getNow := func() time.Time {
		nowMu.Lock()
		defer nowMu.Unlock()
		return now
	}
	advance := func(d time.Duration) {
		nowMu.Lock()
		now = now.Add(d)
		nowMu.Unlock()
	}

	tcpPath := &fakePath{name: "tcp"}
	q1 := &qualityPath{fakePath: fakePath{name: "q1"}}
	q1.setStats(LinkStats{Acked: 100, Lost: 0, SRTT: 50 * time.Millisecond, MinRTT: 50 * time.Millisecond})

	r, err := NewRouter(RouterConfig{
		Transport:         "auto",
		TCP:               tcpPath,
		BaseBackoff:       10 * time.Millisecond,
		HealthInterval:    time.Hour,
		DisableNetMonitor: true,
		Now:               getNow,
		DialQUIC: func(context.Context) (PathSession, error) {
			// 模拟 1-RTT 握手 + 1-RTT /auth，总建连耗时 110ms（> 1.5 * 50ms），但真实 SRTT 仅 52ms。
			advance(110 * time.Millisecond)
			qp := &qualityPath{fakePath: fakePath{name: "q2"}}
			qp.setStats(LinkStats{Acked: 20, Lost: 0, SRTT: 52 * time.Millisecond, MinRTT: 50 * time.Millisecond})
			return qp, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()

	r.promoteQUIC(q1, 50*time.Millisecond)
	r.markQUICBroken()
	advance(20 * time.Millisecond)

	c, err := r.DialTCP(context.Background(), "example.com:443")
	if err != nil {
		t.Fatal(err)
	}
	_ = c.Close()

	deadline := time.Now().Add(time.Second)
	for r.State() != StateQUICActive && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if r.State() != StateQUICActive {
		t.Fatalf("healthy SRTT probe should recover from QUIC_BROKEN even when DialQUIC takes >1.5*MinRTT, got %v", r.State())
	}
}

// 回归测试：支持 QualityProvider 的 QUIC 会话上，远端目标站点建连慢不应误触发 QUIC 软降级。
func TestRouterSlowTargetDialDoesNotDegradeQualityQUIC(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	var nowMu sync.Mutex
	getNow := func() time.Time {
		nowMu.Lock()
		defer nowMu.Unlock()
		return now
	}
	advance := func(d time.Duration) {
		nowMu.Lock()
		now = now.Add(d)
		nowMu.Unlock()
	}

	q := &qualityPath{fakePath: fakePath{
		name: "q",
		onDial: func(context.Context, string) (net.Conn, error) {
			advance(250 * time.Millisecond) // 远端目标建连耗时 250ms（远大于 3 * 30ms）
			c1, c2 := net.Pipe()
			_ = c2.Close()
			return c1, nil
		},
	}}
	q.setStats(LinkStats{Acked: 100, Lost: 0, SRTT: 30 * time.Millisecond, MinRTT: 30 * time.Millisecond})

	r, err := NewRouter(RouterConfig{
		Transport:         "auto",
		TCP:               &fakePath{name: "tcp"},
		WindowSize:        4,
		DegradeWindows:    2,
		HealthInterval:    time.Hour,
		DisableNetMonitor: true,
		Now:               getNow,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()

	r.promoteQUIC(q, 30*time.Millisecond)
	for range 12 {
		c, err := r.DialTCP(context.Background(), "slow-origin.example:443")
		if err != nil {
			t.Fatal(err)
		}
		_ = c.Close()
	}
	if r.State() != StateQUICActive {
		t.Fatalf("slow remote target dial should not degrade healthy QUIC link, got %v", r.State())
	}
}

// 回归测试：热 TCP 赢得单次重连竞速时，不得误判 QUIC_BROKEN，后台握手完成后应正常切回 QUIC。
func TestRouterWarmTCPWinDoesNotBreakQUIC(t *testing.T) {
	gate := make(chan struct{})
	q := &fakePath{name: "new-quic"}
	tcp := &fakePath{name: "warm-tcp"}
	r, err := NewRouter(RouterConfig{
		Transport:         "auto",
		TCP:               tcp,
		MaxRaceDelay:      5 * time.Millisecond,
		ProbeTimeout:      2 * time.Second,
		DisableNetMonitor: true,
		DialQUIC: func(ctx context.Context) (PathSession, error) {
			select {
			case <-gate:
				return q, nil
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()

	old := &fakePath{name: "old-quic"}
	r.promoteQUIC(old, 150*time.Millisecond)
	_ = old.Close()

	// 热 TCP 立刻赢得竞速返回，但后台 QUIC 握手尚未结束。
	c, err := r.DialTCP(context.Background(), "example.com:443")
	if err != nil {
		t.Fatal(err)
	}
	_ = c.Close()
	if r.State() == StateQUICBroken {
		t.Fatal("热 TCP 赢得竞速不应误判 QUIC_BROKEN")
	}

	// 放行后台 QUIC 握手，应自动升级为 QUIC_ACTIVE。
	close(gate)
	deadline := time.Now().Add(time.Second)
	for r.State() != StateQUICActive && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if r.State() != StateQUICActive || q.Closed() {
		t.Fatalf("后台 QUIC 握手完成后应恢复 QUIC_ACTIVE，当前状态 %v", r.State())
	}
}

// 回归测试：从 QUIC_BROKEN 恢复时，握手期极少量包（不足 MinQualitySamples）丢 1 包不得触发滞回拒收。
func TestRouterRecoveryAllowsSmallSampleHandshakeLoss(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	var nowMu sync.Mutex
	getNow := func() time.Time {
		nowMu.Lock()
		defer nowMu.Unlock()
		return now
	}

	r, err := NewRouter(RouterConfig{
		Transport:         "auto",
		TCP:               &fakePath{name: "tcp"},
		BaseBackoff:       10 * time.Millisecond,
		MinQualitySamples: 20,
		RecoverLoss:       0.02,
		HealthInterval:    time.Hour,
		DisableNetMonitor: true,
		Now:               getNow,
		DialQUIC: func(context.Context) (PathSession, error) {
			qp := &qualityPath{fakePath: fakePath{name: "q-recover"}}
			qp.setStats(LinkStats{Acked: 2, Lost: 1, SRTT: 130 * time.Millisecond, MinRTT: 125 * time.Millisecond})
			return qp, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()

	r.markQUICBroken()
	nowMu.Lock()
	now = now.Add(20 * time.Millisecond)
	nowMu.Unlock()

	c, err := r.DialTCP(context.Background(), "example.com:443")
	if err != nil {
		t.Fatal(err)
	}
	_ = c.Close()

	deadline := time.Now().Add(time.Second)
	for r.State() != StateQUICActive && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if r.State() != StateQUICActive {
		t.Fatalf("握手期小样本偶发丢包不应拒收恢复，当前状态 %v", r.State())
	}
}

func TestRouterIgnoresStaleQuality(t *testing.T) {
	q := &qualityPath{}
	r := &Router{
		cfg: RouterConfig{
			Transport: "auto", MinQualitySamples: 20, DegradeWindows: 2,
			DegradeLoss: .2, DegradeRTTMult: 3, Now: time.Now,
		},
		state: StateQUICActive, quic: q,
	}
	prev := LinkStats{Acked: 10, MinRTT: 50 * time.Millisecond}
	r.sampleLink(q, prev, LinkStats{}, true)
	r.sampleLink(&qualityPath{}, LinkStats{MinRTT: time.Millisecond}, prev, true)
	if r.baselineRTT != prev.MinRTT {
		t.Fatal("旧会话污染了当前基线")
	}
	st := prev
	st.Acked++
	st.SRTT = 200 * time.Millisecond
	r.sampleLink(q, st, prev, false)
	r.sampleLink(q, st, st, false)
	prev = st
	st.Lost++
	r.sampleLink(q, st, prev, false)
	if r.badWindows != 1 || r.State() != StateQUICActive {
		t.Fatal("同一次延迟尖峰被重复计算")
	}
	prev = st
	st.Acked++
	r.sampleLink(q, st, prev, false)
	if r.State() != StateQUICBroken {
		t.Fatal("新确认携带的持续高延迟未触发降级")
	}
}

// 回归测试：BaseBackoff < ProbeTimeout 时，跨冷却期完成的旧 autoPromote 握手不得绕过滞回校验直接上线。
func TestRouterBrokenProbeDoesNotBypassHysteresisOnSharedFlight(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	var nowMu sync.Mutex
	getNow := func() time.Time {
		nowMu.Lock()
		defer nowMu.Unlock()
		return now
	}
	advance := func(d time.Duration) {
		nowMu.Lock()
		now = now.Add(d)
		nowMu.Unlock()
	}

	started := make(chan struct{}, 1)
	release := make(chan struct{})
	poorQUIC := &qualityPath{fakePath: fakePath{name: "poor-quic"}}
	poorQUIC.setStats(LinkStats{Acked: 50, Lost: 0, SRTT: 200 * time.Millisecond, MinRTT: 200 * time.Millisecond})

	r, err := NewRouter(RouterConfig{
		Transport:         "auto",
		TCP:               &fakePath{name: "tcp"},
		BaseBackoff:       20 * time.Millisecond,
		ProbeTimeout:      5 * time.Second,
		MaxRaceDelay:      time.Millisecond,
		RecoverRTTMult:    1.5,
		HealthInterval:    time.Hour,
		DisableNetMonitor: true,
		Now:               getNow,
		DialQUIC: func(ctx context.Context) (PathSession, error) {
			select {
			case started <- struct{}{}:
			default:
			}
			select {
			case <-release:
				return poorQUIC, nil
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()

	// 先建立 30ms 基线 RTT 并让旧会话失效，确保进入重连竞速发起 autoPromote 握手。
	old := &fakePath{name: "old-quic"}
	r.promoteQUIC(old, 30*time.Millisecond)
	_ = old.Close()

	// 触发一次 racePath：启动 autoPromote=true 的 dialFlight 后由热 TCP 快速返回。
	c, err := r.DialTCP(context.Background(), "example.com:443")
	if err != nil {
		t.Fatal(err)
	}
	_ = c.Close()
	<-started

	// 在旧 dialFlight 尚未完成时进入 QUIC_BROKEN，并推进时钟越过冷却期。
	r.markQUICBroken()
	advance(50 * time.Millisecond)

	// 再次发起请求触发 maybeStartBackgroundProbe，复用同一个尚未结束的 dialFlight。
	c2, err := r.DialTCP(context.Background(), "example.com:443")
	if err != nil {
		t.Fatal(err)
	}
	_ = c2.Close()

	// 放行握手（SRTT=200ms 远超 30ms 基线的恢复滞回阈值），必须被滞回拒收并关闭，绝不可绕过晋升。
	close(release)
	deadline := time.Now().Add(2 * time.Second)
	for !poorQUIC.Closed() && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if !poorQUIC.Closed() {
		t.Fatal("不符合滞回条件的共享握手会话未被关闭")
	}
	if r.State() != StateQUICBroken {
		t.Fatalf("旧 autoPromote 握手绕过了滞回校验，当前状态 %v", r.State())
	}
}

type resettableFakePath struct {
	fakePath
	resets atomic.Int32
}

func (p *resettableFakePath) Reset() {
	p.resets.Add(1)
}

// 回归测试：ResetNetwork 退役 TCP 连接池，且 udp 模式下网络变化监控可自动关闭旧 QUIC 会话。
func TestRouterResetNetworkResetsTCPAndUDPMode(t *testing.T) {
	tcp := &resettableFakePath{fakePath: fakePath{name: "tcp"}}
	rAuto, err := NewRouter(RouterConfig{
		Transport:         "auto",
		TCP:               tcp,
		DisableNetMonitor: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer rAuto.Close()
	rAuto.ResetNetwork()
	if got := tcp.resets.Load(); got != 1 {
		t.Fatalf("ResetNetwork 未触发 TCP 通道池重置: got %d want 1", got)
	}

	var fp atomic.Value
	fp.Store("en0:192.0.2.1")
	q1 := &fakePath{name: "udp-q1"}
	q2 := &fakePath{name: "udp-q2"}
	var dials atomic.Int32
	rUDP, err := NewRouter(RouterConfig{
		Transport:        "udp",
		NetCheckInterval: 10 * time.Millisecond,
		NetFingerprint:   func() string { return fp.Load().(string) },
		DialQUIC: func(context.Context) (PathSession, error) {
			if dials.Add(1) == 1 {
				return q1, nil
			}
			return q2, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer rUDP.Close()

	c1, err := rUDP.DialTCP(context.Background(), "example.com:443")
	if err != nil {
		t.Fatal(err)
	}
	_ = c1.Close()

	// 模拟网卡 IP 变更，udp 模式下也应由网络监控触发 ResetNetwork 关闭旧会话。
	fp.Store("en0:198.51.100.2")
	deadline := time.Now().Add(2 * time.Second)
	for !q1.Closed() && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if !q1.Closed() {
		t.Fatal("udp 模式下切网后旧 QUIC 会话未被关闭")
	}

	c2, err := rUDP.DialTCP(context.Background(), "example.com:443")
	if err != nil {
		t.Fatal(err)
	}
	_ = c2.Close()
	if got := dials.Load(); got != 2 {
		t.Fatalf("udp 模式切网后未重建 QUIC 会话: dials=%d want 2", got)
	}
}

// 回归测试：远端目标拨号失败（ErrRemoteDial）不得误记为 QUIC 劣化，也不得重复经 TCP 拨号。
func TestRouterRemoteDialErrorDoesNotDegradeOrFallback(t *testing.T) {
	tcp := &fakePath{name: "tcp"}
	q := &fakePath{name: "quic"}
	remoteErr := protocol.ErrRemoteDial
	q.dialErr.Store(&remoteErr)

	r, err := NewRouter(RouterConfig{
		Transport:         "auto",
		TCP:               tcp,
		WindowSize:        4,
		DegradeWindows:    2,
		HealthInterval:    time.Hour,
		DisableNetMonitor: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	r.promoteQUIC(q, 20*time.Millisecond)

	for range 12 {
		_, err := r.DialTCP(context.Background(), "dead.example:443")
		if err == nil {
			t.Fatal("预期返回远端拨号失败")
		}
	}
	if r.State() != StateQUICActive {
		t.Fatalf("远端目标不可达误触发 QUIC 降级，当前状态 %v", r.State())
	}
	if got := tcp.dialCount.Load(); got != 0 {
		t.Fatalf("远端目标不可达不应回退重复经 TCP 拨号: tcp dials=%d", got)
	}
}

// 回归测试：后台健康巡检发现已关闭 QUIC 会话时应与 acquireQUIC 一致切到 TCP_ACTIVE 而非直接标 BROKEN。
func TestRouterHealthMonitorClosedQUICTransitionsToTCPActive(t *testing.T) {
	q := &fakePath{name: "quic"}
	r, err := NewRouter(RouterConfig{
		Transport:         "auto",
		TCP:               &fakePath{name: "tcp"},
		HealthInterval:    10 * time.Millisecond,
		DisableNetMonitor: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	r.promoteQUIC(q, 20*time.Millisecond)
	_ = q.Close()

	deadline := time.Now().Add(time.Second)
	for r.State() != StateTCPActive && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if r.State() != StateTCPActive {
		t.Fatalf("健康巡检检测到旧 QUIC 关闭后状态 = %v，期望 TCP_ACTIVE", r.State())
	}
}

// 回归测试：后台探针完成时若已有并发上线的健康 QUIC 会话，不得覆盖并关闭现有会话。
func TestRouterProbeDoesNotOverwriteHealthyQUIC(t *testing.T) {
	gate := make(chan struct{})
	probeSess := &fakePath{name: "probe-quic"}
	winner := &fakePath{name: "winner-quic"}

	r, err := NewRouter(RouterConfig{
		Transport:         "auto",
		TCP:               &fakePath{name: "tcp"},
		HealthInterval:    time.Hour,
		DisableNetMonitor: true,
		DialQUIC: func(context.Context) (PathSession, error) {
			<-gate
			return probeSess, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()

	// 冷启动触发后台探针
	c, err := r.DialTCP(context.Background(), "example.com:443")
	if err != nil {
		t.Fatal(err)
	}
	_ = c.Close()

	// 在后台探针尚未返回前，并发上线一个健康会话
	r.promoteQUIC(winner, 15*time.Millisecond)
	close(gate)

	deadline := time.Now().Add(time.Second)
	for !probeSess.Closed() && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if !probeSess.Closed() || winner.Closed() {
		t.Fatalf("后台探针应关闭自身多余会话并保留健康会话: probeClosed=%v winnerClosed=%v", probeSess.Closed(), winner.Closed())
	}
}

// 回归测试：QUIC 建流超时且全程 0 新确认时立即判定黑洞切回 TCP；期间有新确认的慢目标不误降级。
func TestRouterQUICBlackholeVsSlowTargetTimeout(t *testing.T) {
	t.Run("blackhole-zero-ack", func(t *testing.T) {
		tcp := &fakePath{name: "tcp"}
		q := &qualityPath{fakePath: fakePath{name: "blackhole-quic"}}
		q.setStats(LinkStats{Acked: 50, Lost: 0, SRTT: 30 * time.Millisecond, MinRTT: 30 * time.Millisecond})
		timeoutErr := context.DeadlineExceeded
		q.dialErr.Store(&timeoutErr)

		r, err := NewRouter(RouterConfig{
			Transport:         "auto",
			TCP:               tcp,
			HealthInterval:    time.Hour,
			DisableNetMonitor: true,
		})
		if err != nil {
			t.Fatal(err)
		}
		defer r.Close()
		r.promoteQUIC(q, 30*time.Millisecond)

		c, err := r.DialTCP(context.Background(), "example.com:443")
		if err != nil {
			t.Fatalf("黑洞回退 TCP 失败: %v", err)
		}
		_ = c.Close()
		if r.State() != StateQUICBroken {
			t.Fatalf("0-ACK 超时黑洞应立即切入 QUIC_BROKEN，实际为 %v", r.State())
		}
	})

	t.Run("slow-target-with-ack", func(t *testing.T) {
		tcp := &fakePath{name: "tcp"}
		q := &qualityPath{fakePath: fakePath{name: "healthy-quic"}}
		q.setStats(LinkStats{Acked: 50, Lost: 0, SRTT: 30 * time.Millisecond, MinRTT: 30 * time.Millisecond})
		q.onDial = func(context.Context, string) (net.Conn, error) {
			// 服务端收到 TCPRequest 并回复了 QUIC ACK，只是目标站超时。
			q.setStats(LinkStats{Acked: 51, Lost: 0, SRTT: 30 * time.Millisecond, MinRTT: 30 * time.Millisecond})
			return nil, context.DeadlineExceeded
		}

		r, err := NewRouter(RouterConfig{
			Transport:         "auto",
			TCP:               tcp,
			WindowSize:        16,
			DegradeWindows:    3,
			HealthInterval:    time.Hour,
			DisableNetMonitor: true,
		})
		if err != nil {
			t.Fatal(err)
		}
		defer r.Close()
		r.promoteQUIC(q, 30*time.Millisecond)

		c, err := r.DialTCP(context.Background(), "slow.example:443")
		if err != nil {
			t.Fatal(err)
		}
		_ = c.Close()
		if r.State() != StateQUICActive {
			t.Fatalf("期间有新 QUIC ACK 的慢目标不应立刻硬降级 QUIC，实际为 %v", r.State())
		}
	})
}

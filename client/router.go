package client

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"sync"
	"time"

	"github.com/orgmio/mio/v2/protocol"
)

// RouteState 表示 Happy Eyeballs 选路器当前状态。
type RouteState int

const (
	StateInit RouteState = iota
	StateTCPActive
	StateQUICActive
	StateQUICBroken
)

func (s RouteState) String() string {
	switch s {
	case StateInit:
		return "INIT"
	case StateTCPActive:
		return "TCP_ACTIVE"
	case StateQUICActive:
		return "QUIC_ACTIVE"
	case StateQUICBroken:
		return "QUIC_BROKEN"
	default:
		return "UNKNOWN"
	}
}

// RouterConfig 配置双路径选路器参数，未设置的超时/阈值使用 Chromium Happy Eyeballs 建议默认值。
type RouterConfig struct {
	Transport string // "auto"（默认）、"tcp"、"udp"
	Server    string // host:port
	PortJump  protocol.PortJump
	Dest      string
	PublicKey string
	Padding   *protocol.PaddingScheme

	// 可选注入，留空时使用真实 MIO v4 TCP（4 条 H2）与 QUIC（Hysteria 2 + cubo）实现。
	TCP      PathSession
	DialQUIC func(ctx context.Context) (PathSession, error)

	// Happy Eyeballs 与退避/滞回调优参数（测试可缩短时长）。
	BaseBackoff       time.Duration // 默认 3s
	MaxBackoff        time.Duration // 默认 30m
	MaxRaceDelay      time.Duration // 默认 500ms
	ProbeTimeout      time.Duration // 默认 5s
	WindowSize        int           // 流级回退滑动窗口大小，默认 16
	DegradeWindows    int           // 连续劣化窗口数阈值，默认 3
	DegradeLoss       float64       // 降级丢包/失败率阈值，默认 0.20
	RecoverLoss       float64       // 恢复丢包/失败率阈值，默认 0.02（滞回防抖）
	DegradeRTTMult    float64       // 降级 RTT 倍数阈值，默认 3.0
	RecoverRTTMult    float64       // 恢复 RTT 倍数阈值，默认 1.5
	HealthInterval    time.Duration // 真实链路质量监测周期，默认 1s
	MinQualitySamples uint64        // 触发真实丢包率判定的最小单窗口包数，默认 20
	NetCheckInterval  time.Duration // 网络环境变化检测周期，默认 3s
	NetFingerprint    func() string // 可选注入，默认读取系统活跃网卡与 IP
	DisableNetMonitor bool          // 设为 true 时关闭后台网络变化监控
	Now               func() time.Time
}

// Router 实现对齐 Chromium Happy Eyeballs 的 TCP/QUIC 双路径选路器，满足 Upstream 接口。
type Router struct {
	cfg RouterConfig
	tcp PathSession

	mu               sync.Mutex
	state            RouteState
	quic             PathSession
	use              *quicUse
	draining         map[*quicUse]struct{}
	dialFlight       *quicFlight
	netEpoch         uint64
	knownQUIC        bool
	probing          bool
	lastHandshakeRTT time.Duration
	baselineRTT      time.Duration

	brokenCount int
	brokenUntil time.Time

	// 软干扰滑动窗口状态
	winTotal    int
	winFailed   int
	winRTTSum   time.Duration
	winRTTCount int
	badWindows  int

	ctx    context.Context
	cancel context.CancelFunc

	bgWG   sync.WaitGroup
	closed bool
}

var _ Upstream = (*Router)(nil)

// NewRouter 创建双路径选路器，并在 auto 模式下启动真实链路质量监测与网络环境变化监控。
func NewRouter(cfg RouterConfig) (*Router, error) {
	if cfg.Transport == "" {
		cfg.Transport = "auto"
	}
	if cfg.Transport != "auto" && cfg.Transport != "tcp" && cfg.Transport != "udp" {
		return nil, errors.New("invalid transport mode")
	}
	if cfg.BaseBackoff <= 0 {
		cfg.BaseBackoff = 3 * time.Second
	}
	if cfg.MaxBackoff <= 0 {
		cfg.MaxBackoff = 30 * time.Minute
	}
	if cfg.MaxRaceDelay <= 0 {
		cfg.MaxRaceDelay = 500 * time.Millisecond
	}
	if cfg.ProbeTimeout <= 0 {
		cfg.ProbeTimeout = 5 * time.Second
	}
	if cfg.WindowSize <= 0 {
		cfg.WindowSize = 16
	}
	if cfg.DegradeWindows <= 0 {
		cfg.DegradeWindows = 3
	}
	if cfg.DegradeLoss <= 0 {
		cfg.DegradeLoss = 0.20
	}
	if cfg.RecoverLoss <= 0 {
		cfg.RecoverLoss = 0.02
	}
	if cfg.DegradeRTTMult <= 0 {
		cfg.DegradeRTTMult = 3.0
	}
	if cfg.RecoverRTTMult <= 0 {
		cfg.RecoverRTTMult = 1.5
	}
	if cfg.HealthInterval <= 0 {
		cfg.HealthInterval = time.Second
	}
	if cfg.MinQualitySamples == 0 {
		cfg.MinQualitySamples = 20
	}
	if cfg.NetCheckInterval <= 0 {
		cfg.NetCheckInterval = 3 * time.Second
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}

	r := &Router{
		cfg:   cfg,
		state: StateInit,
	}

	if cfg.Transport != "udp" {
		if cfg.TCP != nil {
			r.tcp = cfg.TCP
		} else {
			cli, err := protocol.NewClient(cfg.PublicKey)
			if err != nil {
				return nil, err
			}
			pad := cfg.Padding
			if pad == nil {
				pad = protocol.DefaultPadding()
			}
			pool := protocol.NewH2Pool(func(ctx context.Context) (*protocol.TunnelConn, error) {
				c, err := cli.Dial(ctx, cfg.Server, cfg.Dest)
				if err != nil {
					return nil, err
				}
				return c.Tunnel(pad), nil
			}, cfg.Dest, protocol.H2PoolSize)
			r.tcp = &h2PathAdapter{pool: pool}
		}
	}

	if cfg.Transport != "tcp" && cfg.DialQUIC == nil {
		server, dest, pub, jump := cfg.Server, cfg.Dest, cfg.PublicKey, cfg.PortJump
		r.cfg.DialQUIC = func(ctx context.Context) (PathSession, error) {
			s, err := jump.DialQUIC(ctx, server, dest, pub, 0)
			if err != nil {
				return nil, err
			}
			return &quicPathAdapter{sess: s}, nil
		}
	}

	r.ctx, r.cancel = context.WithCancel(context.Background())
	if cfg.Transport == "auto" {
		r.bgWG.Go(r.runHealthMonitor)
	}
	if !cfg.DisableNetMonitor {
		snap := cfg.NetFingerprint
		if snap == nil {
			snap = networkFingerprint
		}
		initFP := snap()
		r.bgWG.Go(func() {
			runNetworkMonitor(r.ctx.Done(), cfg.NetCheckInterval, initFP, snap, cfg.Now, r.ResetNetwork)
		})
	}

	return r, nil
}

// State 返回选路器当前状态。
func (r *Router) State() RouteState {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.state
}

// ResetNetwork 在检测到网络切换或休眠唤醒时立即清空 Broken 状态与退避计数，重新评估链路。
func (r *Router) ResetNetwork() {
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return
	}
	draining := r.draining
	r.draining, r.use = nil, nil
	oldQUIC := r.quic
	r.quic = nil
	r.dialFlight = nil
	r.netEpoch++
	r.baselineRTT = 0
	r.lastHandshakeRTT = 0
	r.probing = false
	r.knownQUIC = false
	r.brokenCount = 0
	r.brokenUntil = time.Time{}
	r.badWindows = 0
	r.winTotal = 0
	r.winFailed = 0
	r.winRTTSum = 0
	r.winRTTCount = 0
	if r.cfg.Transport == "auto" {
		r.state = StateInit
	}
	r.mu.Unlock()
	for q := range draining {
		go q.Close()
	}
	if oldQUIC != nil {
		go oldQUIC.Close()
	}
	if rt, ok := r.tcp.(pathResetter); ok {
		rt.Reset()
	}
}

// Close 关闭选路器持有的后台监测协程与所有底层路径。
func (r *Router) Close() error {
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return nil
	}
	r.closed = true
	r.cancel()
	draining := r.draining
	r.draining, r.use = nil, nil
	q := r.quic
	r.quic = nil
	r.dialFlight = nil

	r.mu.Unlock()

	r.bgWG.Wait()

	var err error
	for old := range draining {
		err = errors.Join(err, old.Close())
	}
	if q != nil {
		err = errors.Join(err, q.Close())
	}
	if r.tcp != nil {
		err = errors.Join(err, r.tcp.Close())
	}
	return err
}

// DialTCP 按当前选路策略为新 TCP 代理流选择路径。
func (r *Router) DialTCP(ctx context.Context, addr string) (net.Conn, error) {
	switch r.cfg.Transport {
	case "tcp":
		r.mu.Lock()
		if r.state == StateInit {
			r.state = StateTCPActive
		}
		r.mu.Unlock()
		return r.tcp.DialTCP(ctx, addr)
	case "udp":
		q, err := r.ensureQUICDirect(ctx)
		if err != nil {
			return nil, err
		}
		return q.DialTCP(ctx, addr)
	}

	// auto 模式（Chromium Happy Eyeballs）
	if q := r.acquireQUIC(nil); q != nil {
		var ackedBefore uint64
		qp, hasQP := q.PathSession.(QualityProvider)
		if hasQP {
			ackedBefore = qp.LinkStats().Acked
		}
		start := r.cfg.Now()
		conn, err := q.DialTCP(ctx, addr)
		if err == nil {
			// 支持 QualityProvider 的 QUIC 会话由后台健康监测用真实 SRTT 评估链路延迟，
			// 避免把服务端拨号远端目标站点的耗时误算为 QUIC 链路劣化。
			var streamRTT time.Duration
			if !hasQP {
				streamRTT = r.cfg.Now().Sub(start)
			}
			r.recordStreamSample(q.PathSession, false, streamRTT)
			return conn, nil
		}
		if ctx.Err() != nil || errors.Is(err, protocol.ErrRemoteDial) {
			return nil, err
		}
		// QUIC 流握手超时且全程 0 新确认时，可区分 UDP 黑洞（立刻硬降级）与慢目标（有 ACK，不误杀 QUIC）。
		blackhole := hasQP &&
			(errors.Is(err, context.DeadlineExceeded) || errors.Is(err, os.ErrDeadlineExceeded)) &&
			qp.LinkStats().Acked == ackedBefore
		if q.Closed() || blackhole {
			r.handleQUICHardFailure(q.PathSession)
		} else {
			r.recordStreamSample(q.PathSession, true, 0)
		}
		return r.tcp.DialTCP(ctx, addr)
	}

	if r.shouldDelayRace() {
		return racePath(ctx, r, func(ctx context.Context, path PathSession) (net.Conn, error) { return path.DialTCP(ctx, addr) })
	}

	r.maybeStartBackgroundProbe()
	return r.tcp.DialTCP(ctx, addr)
}

// OpenUDP 按当前选路策略为新 UDP 关联选择路径。
func (r *Router) OpenUDP(ctx context.Context) (Association, error) {
	switch r.cfg.Transport {
	case "tcp":
		r.mu.Lock()
		if r.state == StateInit {
			r.state = StateTCPActive
		}
		r.mu.Unlock()
		return r.tcp.OpenUDP(ctx)
	case "udp":
		q, err := r.ensureQUICDirect(ctx)
		if err != nil {
			return nil, err
		}
		return q.OpenUDP(ctx)
	}

	if q := r.acquireQUIC(nil); q != nil {
		assoc, err := q.OpenUDP(ctx)
		if err == nil {
			return assoc, nil
		}
		if ctx.Err() != nil {
			return nil, err
		}
		if q.Closed() {
			r.handleQUICHardFailure(q.PathSession)
		}
		return r.tcp.OpenUDP(ctx)
	}

	if r.shouldDelayRace() {
		return racePath(ctx, r, func(ctx context.Context, path PathSession) (Association, error) { return path.OpenUDP(ctx) })
	}

	r.maybeStartBackgroundProbe()
	return r.tcp.OpenUDP(ctx)
}

func (r *Router) activateQUICLocked(q PathSession, rtt time.Duration) PathSession {
	old := r.quic
	var toClose PathSession
	if old != nil && old != q {
		if u := r.use; u != nil && u.PathSession == old {
			r.use = nil
			if u.refs > 0 && !old.Closed() {
				if r.draining == nil {
					r.draining = make(map[*quicUse]struct{})
				}
				r.draining[u] = struct{}{}
			} else {
				toClose = old
			}
		} else {
			toClose = old
		}
	}
	r.quic = q
	r.state = StateQUICActive
	r.knownQUIC = true
	r.brokenCount = 0
	r.brokenUntil = time.Time{}
	r.badWindows = 0
	r.lastHandshakeRTT = rtt
	if rtt > 0 && (r.baselineRTT == 0 || rtt < r.baselineRTT) {
		r.baselineRTT = rtt
	}
	return toClose
}

func (r *Router) clearClosedQUIC(q PathSession) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed || r.quic != q || !q.Closed() {
		return
	}
	if r.use != nil && r.use.PathSession == q {
		r.use = nil
	}
	r.quic = nil
	if r.state == StateQUICActive {
		r.state = StateTCPActive
	}
}

func (r *Router) handleQUICHardFailure(failed PathSession) {
	r.mu.Lock()
	var cooldown time.Duration
	if !r.closed && r.quic == failed {
		cooldown = r.markQUICBrokenLocked()
	}
	r.mu.Unlock()
	if cooldown > 0 {
		slog.Warn(fmt.Sprintf("router: QUIC hard failure, falling back to TCP (cooldown %v)", cooldown))
	}
}

func (r *Router) markQUICBroken() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.markQUICBrokenLocked()
}

func (r *Router) markQUICBrokenLocked() time.Duration {
	old := r.quic
	r.use = nil
	r.quic = nil
	r.state = StateQUICBroken
	cooldown := r.cfg.BaseBackoff
	for range min(r.brokenCount, 10) {
		if cooldown >= r.cfg.MaxBackoff/2 {
			cooldown = r.cfg.MaxBackoff
			break
		}
		cooldown *= 2
	}
	if cooldown > r.cfg.MaxBackoff {
		cooldown = r.cfg.MaxBackoff
	}
	r.brokenCount++
	r.brokenUntil = r.cfg.Now().Add(cooldown)
	r.badWindows = 0
	r.winTotal = 0
	r.winFailed = 0
	r.winRTTSum = 0
	r.winRTTCount = 0
	if old != nil {
		go old.Close()
	}
	return cooldown
}

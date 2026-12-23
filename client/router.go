package client

import (
	"context"
	"errors"
	"log/slog"
	"net"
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

// LinkStats 表示底层通道的真实丢包与 RTT 统计快照。
type LinkStats struct {
	Acked  uint64
	Lost   uint64
	SRTT   time.Duration
	MinRTT time.Duration
}

// QualityProvider 由支持实时链路质量采样的 PathSession 实现（如 QUICSession + cubo）。
type QualityProvider interface {
	LinkStats() LinkStats
}

// PathSession 抽象单条底层代理传输通道（TCP 连接池或 QUIC 会话）。
type PathSession interface {
	DialTCP(ctx context.Context, addr string) (net.Conn, error)
	OpenUDP(ctx context.Context) (Association, error)
	Closed() bool
	Close() error
}

// RouterConfig 配置双路径选路器参数，未设置的超时/阈值使用 Chromium Happy Eyeballs 建议默认值。
type RouterConfig struct {
	Transport string // "auto"（默认）、"tcp"、"udp"
	Server    string // host:port
	Dest      string
	PublicKey string
	Padding   *protocol.PaddingScheme

	// 可选注入，留空时使用真实 MIO v4 TCP（4 条 H2）与 QUIC（Hysteria 2 + cubo）实现。
	TCP      PathSession
	DialQUIC func(ctx context.Context) (PathSession, error)

	// Happy Eyeballs 与退避/滞回调优参数（测试可缩短时长）。
	BaseBackoff       time.Duration // 默认 60s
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

type quicFlight struct {
	done  chan struct{}
	epoch uint64
	sess  PathSession
	rtt   time.Duration
	err   error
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
		cfg.BaseBackoff = 60 * time.Second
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
		server, dest, pub := cfg.Server, cfg.Dest, cfg.PublicKey
		r.cfg.DialQUIC = func(ctx context.Context) (PathSession, error) {
			s, err := protocol.DialQUIC(ctx, server, dest, pub, 0)
			if err != nil {
				return nil, err
			}
			return &quicPathAdapter{sess: s}, nil
		}
	}

	r.ctx, r.cancel = context.WithCancel(context.Background())
	if cfg.Transport == "auto" {
		r.bgWG.Go(r.runHealthMonitor)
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
}

func (r *Router) degradeRTTThreshold(base time.Duration) time.Duration {
	if base <= 0 {
		return 0
	}
	return max(time.Duration(float64(base)*r.cfg.DegradeRTTMult), base+50*time.Millisecond)
}

func (r *Router) recoverRTTThreshold(base time.Duration) time.Duration {
	if base <= 0 {
		return 0
	}
	return max(time.Duration(float64(base)*r.cfg.RecoverRTTMult), base+15*time.Millisecond)
}

// ReportQUICQuality 上报滑动窗口内的 QUIC 链路质量（用于软干扰检测与滞回防抖）。
func (r *Router) ReportQUICQuality(lossRate float64, rtt time.Duration) {
	r.reportQuality(nil, lossRate, rtt)
}

func (r *Router) reportQuality(q PathSession, lossRate float64, rtt time.Duration) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.cfg.Transport != "auto" || r.state != StateQUICActive || (q != nil && q != r.quic) {
		return
	}
	if rtt > 0 && (r.baselineRTT == 0 || rtt < r.baselineRTT) {
		r.baselineRTT = rtt
	}
	degraded := lossRate >= r.cfg.DegradeLoss
	if !degraded && r.baselineRTT > 0 && rtt >= r.degradeRTTThreshold(r.baselineRTT) {
		degraded = true
	}
	if degraded {
		r.badWindows++
		if r.badWindows >= r.cfg.DegradeWindows {
			if q := r.use; q != nil && q.PathSession == r.quic && q.refs > 0 {
				if r.draining == nil {
					r.draining = make(map[*quicUse]struct{})
				}
				r.draining[q] = struct{}{}
				r.quic = nil
			}
			cooldown := r.markQUICBrokenLocked()
			slog.Warn("QUIC soft-downgraded to TCP", "loss", lossRate, "rtt", rtt, "baseline_rtt", r.baselineRTT, "cooldown", cooldown)
		}
		return
	}
	// 滞回区间内（RecoverLoss < lossRate < DegradeLoss 或 RTT 介于恢复与降级阈值间）保持计数不重置，防止边界抖动。
	rttHealthy := r.baselineRTT == 0 || rtt == 0 || rtt <= r.recoverRTTThreshold(r.baselineRTT)
	if lossRate <= r.cfg.RecoverLoss && rttHealthy {
		r.badWindows = 0
	}
}

func (r *Router) runHealthMonitor() {
	ticker := time.NewTicker(r.cfg.HealthInterval)
	defer ticker.Stop()

	var tracked PathSession
	var prevAck, prevLost uint64
	for {
		select {
		case <-r.ctx.Done():
			return
		case <-ticker.C:
			r.mu.Lock()
			q := r.quic
			active := r.state == StateQUICActive && q != nil
			r.mu.Unlock()
			if !active {
				tracked = nil
				continue
			}
			if q.Closed() {
				r.handleQUICHardFailure(q)
				tracked = nil
				continue
			}
			qp, ok := q.(QualityProvider)
			if !ok {
				continue
			}
			st := qp.LinkStats()
			if q != tracked {
				tracked = q
				prevAck, prevLost = st.Acked, st.Lost
				if st.MinRTT > 0 {
					r.mu.Lock()
					if r.baselineRTT == 0 || st.MinRTT < r.baselineRTT {
						r.baselineRTT = st.MinRTT
					}
					r.mu.Unlock()
				}
				continue
			}
			var dAck, dLost uint64
			if st.Acked >= prevAck {
				dAck = st.Acked - prevAck
			}
			if st.Lost >= prevLost {
				dLost = st.Lost - prevLost
			}
			prevAck, prevLost = st.Acked, st.Lost

			if st.MinRTT > 0 {
				r.mu.Lock()
				if r.baselineRTT == 0 || st.MinRTT < r.baselineRTT {
					r.baselineRTT = st.MinRTT
				}
				r.mu.Unlock()
			}
			total := dAck + dLost
			if total >= r.cfg.MinQualitySamples {
				lossRate := float64(dLost) / float64(total)
				r.reportQuality(q, lossRate, st.SRTT)
			} else if st.SRTT > 0 {
				// 流量稀疏时若 SRTT 显著恶化，也上报 RTT（丢包率置 0）。
				r.mu.Lock()
				base := r.baselineRTT
				r.mu.Unlock()
				if base > 0 && st.SRTT >= r.degradeRTTThreshold(base) {
					r.reportQuality(q, 0, st.SRTT)
				}
			}
		}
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
		start := r.cfg.Now()
		conn, err := q.DialTCP(ctx, addr)
		if err == nil {
			// 支持 QualityProvider 的 QUIC 会话由后台健康监测用真实 SRTT 评估链路延迟，
			// 避免把服务端拨号远端目标站点的耗时误算为 QUIC 链路劣化。
			var streamRTT time.Duration
			if _, ok := q.PathSession.(QualityProvider); !ok {
				streamRTT = r.cfg.Now().Sub(start)
			}
			r.recordStreamSample(q.PathSession, false, streamRTT)
			return conn, nil
		}
		if ctx.Err() != nil {
			return nil, err
		}
		r.recordStreamSample(q.PathSession, true, 0)
		if q.Closed() {
			r.handleQUICHardFailure(q.PathSession)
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

// startOrJoinQUICDial 对并发 QUIC 建连/重连去重，确保同一时刻最多只发起一次底层 QUIC 握手。
func (r *Router) startOrJoinQUICDial(autoPromote bool) (*quicFlight, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.cfg.Transport == "auto" && r.state == StateQUICBroken {
		return nil, net.ErrClosed
	}
	return r.startDialLocked(autoPromote)
}

func (r *Router) startDialLocked(autoPromote bool) (*quicFlight, error) {
	if r.closed {
		return nil, net.ErrClosed
	}
	if r.quic != nil && !r.quic.Closed() {
		done := make(chan struct{})
		close(done)
		f := &quicFlight{done: done, epoch: r.netEpoch, sess: r.quic, rtt: r.lastHandshakeRTT}
		return f, nil
	}
	if r.dialFlight != nil {
		return r.dialFlight, nil
	}
	f := &quicFlight{done: make(chan struct{}), epoch: r.netEpoch}
	r.dialFlight = f

	go func() {
		dialCtx, cancel := context.WithTimeout(r.ctx, r.cfg.ProbeTimeout)
		defer cancel()

		start := r.cfg.Now()
		q, err := r.cfg.DialQUIC(dialCtx)
		rtt := r.cfg.Now().Sub(start)

		var staleToClose PathSession
		r.mu.Lock()
		if r.dialFlight == f {
			r.dialFlight = nil
		}
		if err != nil {
			f.err = err
		} else if r.closed || f.epoch != r.netEpoch || (autoPromote && r.cfg.Transport == "auto" && r.state == StateQUICBroken && r.cfg.Now().Before(r.brokenUntil)) {
			staleToClose = q
			f.err = net.ErrClosed
		} else {
			f.sess = q
			f.rtt = rtt
			if autoPromote {
				if r.quic != nil && r.quic != q && !r.quic.Closed() {
					staleToClose = q
					f.sess = r.quic
				} else {
					old := r.quic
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
					if old != nil && old != q {
						staleToClose = old
					}
					slog.Info("QUIC path active", "rtt", rtt)
				}
			}
		}
		r.mu.Unlock()
		close(f.done)

		if staleToClose != nil {
			_ = staleToClose.Close()
		}
	}()

	return f, nil
}

func (r *Router) ensureQUICDirect(ctx context.Context) (PathSession, error) {
	f, err := r.startOrJoinQUICDial(true)
	if err != nil {
		return nil, err
	}
	select {
	case <-f.done:
		if f.err != nil {
			return nil, f.err
		}
		return f.sess, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (r *Router) acquireQUIC(want PathSession) *quicUse {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.state != StateQUICActive || r.quic == nil || (want != nil && want != r.quic) {
		return nil
	}
	if r.quic.Closed() {
		r.quic = nil
		r.state = StateTCPActive
		return nil
	}
	if r.use == nil || r.use.PathSession != r.quic {
		r.use = &quicUse{PathSession: r.quic, router: r}
	}
	r.use.refs++
	return r.use
}

func (r *Router) shouldDelayRace() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	// 处于 QUIC_BROKEN 时一律走带滞回校验的后台探针恢复，不绕过滞回直接竞速晋升。
	if r.closed || !r.knownQUIC || r.quic != nil || r.state == StateQUICBroken {
		return false
	}
	return true
}

func (r *Router) raceDelay() time.Duration {
	r.mu.Lock()
	rtt := r.lastHandshakeRTT
	maxDelay := r.cfg.MaxRaceDelay
	r.mu.Unlock()
	if rtt <= 0 {
		return min(maxDelay, 150*time.Millisecond)
	}
	delay := time.Duration(float64(rtt) * 1.5)
	if delay > maxDelay {
		return maxDelay
	}
	if delay < time.Millisecond {
		return time.Millisecond
	}
	return delay
}

func (r *Router) maybeStartBackgroundProbe() {
	r.mu.Lock()
	if r.closed || r.probing || r.cfg.Transport != "auto" {
		r.mu.Unlock()
		return
	}
	if r.state == StateInit {
		r.state = StateTCPActive
	}
	if r.state == StateQUICBroken && r.cfg.Now().Before(r.brokenUntil) {
		r.mu.Unlock()
		return
	}
	if r.quic != nil && !r.quic.Closed() {
		r.mu.Unlock()
		return
	}
	r.probing = true
	wasBroken := r.state == StateQUICBroken
	baseRTT := r.baselineRTT
	f, err := r.startDialLocked(false)
	r.mu.Unlock()
	if err != nil {
		return
	}

	go func() {
		<-f.done

		if f.err != nil || f.sess == nil {
			r.mu.Lock()
			if f.epoch == r.netEpoch {
				r.probing = false
			}
			var cooldown time.Duration
			if !r.closed && f.epoch == r.netEpoch {
				cooldown = r.markQUICBrokenLocked()
			}
			r.mu.Unlock()
			if cooldown > 0 {
				slog.Warn("QUIC background probe failed", "err", f.err, "cooldown", cooldown)
			}
			return
		}

		// 恢复滞回校验：仅样本量充足时才按丢包率拒收，避免握手期少量包偶发丢包导致反复延长退避。
		if wasBroken {
			reject := false
			hasSRTT := false
			if qp, ok := f.sess.(QualityProvider); ok {
				st := qp.LinkStats()
				if total := st.Acked + st.Lost; total >= r.cfg.MinQualitySamples {
					if float64(st.Lost)/float64(total) > r.cfg.RecoverLoss {
						reject = true
					}
				}
				if st.SRTT > 0 {
					hasSRTT = true
					if baseRTT > 0 && st.SRTT > r.recoverRTTThreshold(baseRTT) {
						reject = true
					}
				}
			}
			// 仅在会话未提供真实 1-RTT SRTT 时回退用建连耗时 f.rtt 比较，
			// 避免真实 DialQUIC（握手 + /auth 至少 2 RTT）永远大于 1.5*MinRTT 导致无法恢复。
			if !reject && !hasSRTT && baseRTT > 0 && f.rtt > r.recoverRTTThreshold(baseRTT) {
				reject = true
			}
			if reject {
				_ = f.sess.Close()
				r.mu.Lock()
				if f.epoch == r.netEpoch {
					r.probing = false
				}
				var cooldown time.Duration
				if !r.closed && f.epoch == r.netEpoch {
					cooldown = r.markQUICBrokenLocked()
				}
				r.mu.Unlock()
				if cooldown > 0 {
					slog.Warn("QUIC recovery probe rejected by hysteresis", "rtt", f.rtt, "cooldown", cooldown)
				}
				return
			}
		}

		r.mu.Lock()
		if f.epoch == r.netEpoch {
			r.probing = false
		}

		if r.closed || f.epoch != r.netEpoch {
			r.mu.Unlock()
			_ = f.sess.Close()
			return
		}
		// 先建后切、只切新流：不关闭 r.tcp，让在途 TCP 流继续自然完成。
		old := r.quic
		r.quic = f.sess
		r.state = StateQUICActive
		r.knownQUIC = true
		r.brokenCount = 0
		r.brokenUntil = time.Time{}
		r.badWindows = 0
		r.lastHandshakeRTT = f.rtt
		if f.rtt > 0 && (r.baselineRTT == 0 || f.rtt < r.baselineRTT) {
			r.baselineRTT = f.rtt
		}
		r.mu.Unlock()
		slog.Info("QUIC upgraded from background probe", "rtt", f.rtt)

		if old != nil && old != f.sess {
			_ = old.Close()
		}
	}()
}

func (r *Router) promoteQUIC(q PathSession, rtt time.Duration) {
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		_ = q.Close()
		return
	}
	old := r.quic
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
	r.mu.Unlock()
	if old != nil && old != q {
		_ = old.Close()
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
		slog.Warn("QUIC hard failure, falling back to TCP", "cooldown", cooldown)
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
	shift := min(r.brokenCount, 10)
	cooldown := r.cfg.BaseBackoff << shift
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

func (r *Router) recordStreamSample(q PathSession, failed bool, rtt time.Duration) {
	r.mu.Lock()
	if r.state != StateQUICActive || q != r.quic {
		r.mu.Unlock()
		return
	}
	r.winTotal++
	if failed {
		r.winFailed++
	} else if rtt > 0 {
		r.winRTTSum += rtt
		r.winRTTCount++
	}
	if r.winTotal < r.cfg.WindowSize {
		r.mu.Unlock()
		return
	}
	lossRate := float64(r.winFailed) / float64(r.winTotal)
	var avgRTT time.Duration
	if r.winRTTCount > 0 {
		avgRTT = r.winRTTSum / time.Duration(r.winRTTCount)
	}
	r.winTotal = 0
	r.winFailed = 0
	r.winRTTSum = 0
	r.winRTTCount = 0
	r.mu.Unlock()

	r.reportQuality(q, lossRate, avgRTT)
}

type h2PathAdapter struct {
	pool *protocol.H2Pool
}

func (a *h2PathAdapter) DialTCP(ctx context.Context, addr string) (net.Conn, error) {
	return a.pool.DialTCP(ctx, addr)
}

func (a *h2PathAdapter) OpenUDP(ctx context.Context) (Association, error) {
	return a.pool.OpenUDP(ctx)
}

func (a *h2PathAdapter) Closed() bool { return false }
func (a *h2PathAdapter) Close() error { return a.pool.Close() }

type quicPathAdapter struct {
	sess *protocol.QUICSession
}

func (a *quicPathAdapter) DialTCP(ctx context.Context, addr string) (net.Conn, error) {
	return a.sess.DialTCP(ctx, addr)
}

func (a *quicPathAdapter) OpenUDP(ctx context.Context) (Association, error) {
	return a.sess.OpenUDP(ctx)
}

func (a *quicPathAdapter) LinkStats() LinkStats {
	st := a.sess.Stats()
	return LinkStats{
		Acked:  st.Acked,
		Lost:   st.Lost,
		SRTT:   st.SRTT,
		MinRTT: st.MinRTT,
	}
}

func (a *quicPathAdapter) Closed() bool { return a.sess.Closed() }
func (a *quicPathAdapter) Close() error { return a.sess.Close() }

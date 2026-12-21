package client

import (
	"context"
	"errors"
	"net"
	"sync"
	"time"

	"github.com/orgmio/mio/protocol"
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
	TCP  PathSession
	DialQUIC func(ctx context.Context) (PathSession, error)

	// Happy Eyeballs 与退避/滞回调优参数（测试可缩短时长）。
	BaseBackoff    time.Duration // 默认 60s
	MaxBackoff     time.Duration // 默认 30m
	MaxRaceDelay   time.Duration // 默认 300ms
	ProbeTimeout   time.Duration // 默认 5s
	WindowSize     int           // 软干扰滑动窗口大小，默认 16
	DegradeWindows int           // 连续劣化窗口数阈值，默认 2
	DegradeLoss    float64       // 降级丢包/失败率阈值，默认 0.08
	RecoverLoss    float64       // 恢复丢包/失败率阈值，默认 0.02（滞回防抖）
	DegradeRTTMult float64       // 降级 RTT 倍数阈值，默认 3.0
	RecoverRTTMult float64       // 恢复 RTT 倍数阈值，默认 1.5
	Now            func() time.Time
}

// Router 实现对齐 Chromium Happy Eyeballs 的 TCP/QUIC 双路径选路器，满足 Upstream 接口。
type Router struct {
	cfg RouterConfig
	tcp PathSession

	mu               sync.Mutex
	state            RouteState
	quic             PathSession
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

	closed bool
}

var _ Upstream = (*Router)(nil)

// NewRouter 创建双路径选路器。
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
		cfg.MaxRaceDelay = 300 * time.Millisecond
	}
	if cfg.ProbeTimeout <= 0 {
		cfg.ProbeTimeout = 5 * time.Second
	}
	if cfg.WindowSize <= 0 {
		cfg.WindowSize = 16
	}
	if cfg.DegradeWindows <= 0 {
		cfg.DegradeWindows = 2
	}
	if cfg.DegradeLoss <= 0 {
		cfg.DegradeLoss = 0.08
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
	oldQUIC := r.quic
	r.quic = nil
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
	if oldQUIC != nil {
		go oldQUIC.Close()
	}
}

// ReportQUICQuality 上报滑动窗口内的 QUIC 链路质量（用于软干扰检测与滞回防抖）。
func (r *Router) ReportQUICQuality(lossRate float64, rtt time.Duration) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.cfg.Transport != "auto" || r.state != StateQUICActive {
		return
	}
	if rtt > 0 && (r.baselineRTT == 0 || rtt < r.baselineRTT) {
		r.baselineRTT = rtt
	}
	degraded := lossRate >= r.cfg.DegradeLoss
	if !degraded && r.baselineRTT > 0 && rtt > 0 &&
		float64(rtt) >= r.cfg.DegradeRTTMult*float64(r.baselineRTT) && rtt >= 150*time.Millisecond {
		degraded = true
	}
	if degraded {
		r.badWindows++
		if r.badWindows >= r.cfg.DegradeWindows {
			r.markQUICBrokenLocked()
		}
	} else if lossRate <= r.cfg.RecoverLoss {
		r.badWindows = 0
	}
}

// Close 关闭选路器持有的所有底层路径。
func (r *Router) Close() error {
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return nil
	}
	r.closed = true
	q := r.quic
	r.quic = nil
	r.mu.Unlock()

	var err error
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
	if q := r.selectActiveQUIC(ctx); q != nil {
		start := r.cfg.Now()
		conn, err := q.DialTCP(ctx, addr)
		if err == nil {
			r.recordStreamSample(false, r.cfg.Now().Sub(start))
			return conn, nil
		}
		if ctx.Err() != nil {
			return nil, err
		}
		// QUIC 建流失败或黑洞断连：记录劣化并在活跃会话失效时秒回退 TCP。
		r.recordStreamSample(true, 0)
		if q.Closed() {
			r.handleQUICHardFailure(q)
		}
		return r.tcp.DialTCP(ctx, addr)
	}

	// 已知 QUIC 可用且当前断连未处于 Broken 冷却期时，执行延迟竞速重连。
	if r.shouldDelayRace() {
		return r.raceDialTCP(ctx, addr)
	}

	// 默认冷启动首连先走 TCP，同时后台异步探测 QUIC（或冷却到期后后台复测）。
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

	if q := r.selectActiveQUIC(ctx); q != nil {
		assoc, err := q.OpenUDP(ctx)
		if err == nil {
			return assoc, nil
		}
		if ctx.Err() != nil {
			return nil, err
		}
		if q.Closed() {
			r.handleQUICHardFailure(q)
		}
		return r.tcp.OpenUDP(ctx)
	}

	if r.shouldDelayRace() {
		return r.raceOpenUDP(ctx)
	}

	r.maybeStartBackgroundProbe()
	return r.tcp.OpenUDP(ctx)
}

func (r *Router) ensureQUICDirect(ctx context.Context) (PathSession, error) {
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return nil, net.ErrClosed
	}
	if r.quic != nil && !r.quic.Closed() {
		q := r.quic
		r.mu.Unlock()
		return q, nil
	}
	r.mu.Unlock()

	start := r.cfg.Now()
	q, err := r.cfg.DialQUIC(ctx)
	if err != nil {
		return nil, err
	}
	rtt := r.cfg.Now().Sub(start)

	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		_ = q.Close()
		return nil, net.ErrClosed
	}
	if r.quic != nil && !r.quic.Closed() {
		existing := r.quic
		r.mu.Unlock()
		_ = q.Close()
		return existing, nil
	}
	r.quic = q
	r.state = StateQUICActive
	r.knownQUIC = true
	r.lastHandshakeRTT = rtt
	if rtt > 0 && (r.baselineRTT == 0 || rtt < r.baselineRTT) {
		r.baselineRTT = rtt
	}
	r.mu.Unlock()
	return q, nil
}

func (r *Router) selectActiveQUIC(_ context.Context) PathSession {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.state != StateQUICActive || r.quic == nil {
		return nil
	}
	if r.quic.Closed() {
		// 活跃 QUIC 连接意外断开：保持 knownQUIC 以触发延迟竞速重连。
		r.quic = nil
		r.state = StateTCPActive
		return nil
	}
	return r.quic
}

func (r *Router) shouldDelayRace() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed || !r.knownQUIC || r.quic != nil {
		return false
	}
	if r.state == StateQUICBroken && r.cfg.Now().Before(r.brokenUntil) {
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

func (r *Router) raceDialTCP(ctx context.Context, addr string) (net.Conn, error) {
	delay := r.raceDelay()
	qCtx, qCancel := context.WithTimeout(ctx, r.cfg.ProbeTimeout)

	type dialRes struct {
		conn net.Conn
		sess PathSession
		rtt  time.Duration
		err  error
	}
	qCh := make(chan dialRes, 1)
	go func() {
		start := r.cfg.Now()
		q, err := r.cfg.DialQUIC(qCtx)
		if err != nil {
			qCh <- dialRes{err: err}
			return
		}
		rtt := r.cfg.Now().Sub(start)
		c, err := q.DialTCP(qCtx, addr)
		if err != nil {
			_ = q.Close()
			qCh <- dialRes{err: err}
			return
		}
		qCh <- dialRes{conn: c, sess: q, rtt: rtt}
	}()

	timer := time.NewTimer(delay)
	select {
	case res := <-qCh:
		timer.Stop()
		qCancel()
		if res.err == nil {
			r.promoteQUIC(res.sess, res.rtt)
			return res.conn, nil
		}
		r.markQUICBroken()
		return r.tcp.DialTCP(ctx, addr)
	case <-timer.C:
	case <-ctx.Done():
		timer.Stop()
		qCancel()
		return nil, ctx.Err()
	}

	// 延迟窗口到期，拉起 TCP 与 QUIC 竞速，先通者胜出。
	tCtx, tCancel := context.WithCancel(ctx)
	tCh := make(chan dialRes, 1)
	go func() {
		c, err := r.tcp.DialTCP(tCtx, addr)
		tCh <- dialRes{conn: c, err: err}
	}()

	select {
	case res := <-qCh:
		if res.err == nil {
			tCancel()
			go func() {
				if tres := <-tCh; tres.conn != nil {
					_ = tres.conn.Close()
				}
			}()
			qCancel()
			r.promoteQUIC(res.sess, res.rtt)
			return res.conn, nil
		}
		qCancel()
		r.markQUICBroken()
		tres := <-tCh
		tCancel()
		return tres.conn, tres.err
	case tres := <-tCh:
		tCancel()
		if tres.err == nil {
			// TCP 竞速胜出，静默清理 QUIC 尝试并标记 Broken 进入退避。
			qCancel()
			r.markQUICBroken()
			go func() {
				if qres := <-qCh; qres.conn != nil {
					_ = qres.conn.Close()
					_ = qres.sess.Close()
				}
			}()
			return tres.conn, nil
		}
		qres := <-qCh
		qCancel()
		if qres.err == nil {
			r.promoteQUIC(qres.sess, qres.rtt)
			return qres.conn, nil
		}
		r.markQUICBroken()
		return nil, tres.err
	case <-ctx.Done():
		qCancel()
		tCancel()
		return nil, ctx.Err()
	}
}

func (r *Router) raceOpenUDP(ctx context.Context) (Association, error) {
	delay := r.raceDelay()
	qCtx, qCancel := context.WithTimeout(ctx, r.cfg.ProbeTimeout)

	type udpRes struct {
		assoc Association
		sess  PathSession
		rtt   time.Duration
		err   error
	}
	qCh := make(chan udpRes, 1)
	go func() {
		start := r.cfg.Now()
		q, err := r.cfg.DialQUIC(qCtx)
		if err != nil {
			qCh <- udpRes{err: err}
			return
		}
		rtt := r.cfg.Now().Sub(start)
		a, err := q.OpenUDP(qCtx)
		if err != nil {
			_ = q.Close()
			qCh <- udpRes{err: err}
			return
		}
		qCh <- udpRes{assoc: a, sess: q, rtt: rtt}
	}()

	timer := time.NewTimer(delay)
	select {
	case res := <-qCh:
		timer.Stop()
		qCancel()
		if res.err == nil {
			r.promoteQUIC(res.sess, res.rtt)
			return res.assoc, nil
		}
		r.markQUICBroken()
		return r.tcp.OpenUDP(ctx)
	case <-timer.C:
		qCancel()
		r.markQUICBroken()
		go func() {
			if qres := <-qCh; qres.assoc != nil {
				_ = qres.assoc.Close()
				_ = qres.sess.Close()
			}
		}()
		return r.tcp.OpenUDP(ctx)
	case <-ctx.Done():
		timer.Stop()
		qCancel()
		return nil, ctx.Err()
	}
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
	r.mu.Unlock()

	go func() {
		probeCtx, cancel := context.WithTimeout(context.Background(), r.cfg.ProbeTimeout)
		defer cancel()

		start := r.cfg.Now()
		q, err := r.cfg.DialQUIC(probeCtx)
		rtt := r.cfg.Now().Sub(start)

		if err != nil {
			r.mu.Lock()
			r.probing = false
			if !r.closed {
				r.markQUICBrokenLocked()
			}
			r.mu.Unlock()
			return
		}

		// 滞回防抖：从软/硬降级恢复时，探针握手延迟需显著优于降级阈值才允许重新升级。
		if wasBroken && baseRTT > 0 && float64(rtt) > r.cfg.RecoverRTTMult*float64(baseRTT) && rtt > 150*time.Millisecond {
			_ = q.Close()
			r.mu.Lock()
			r.probing = false
			if !r.closed {
				r.markQUICBrokenLocked()
			}
			r.mu.Unlock()
			return
		}

		r.mu.Lock()
		r.probing = false
		if r.closed {
			r.mu.Unlock()
			_ = q.Close()
			return
		}
		// 先建后切、只切新流：不关闭 r.tcp，让在途 TCP 流继续自然完成。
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
	if r.quic == failed {
		r.quic = nil
	}
	r.markQUICBrokenLocked()
	r.mu.Unlock()
}

func (r *Router) markQUICBroken() {
	r.mu.Lock()
	r.markQUICBrokenLocked()
	r.mu.Unlock()
}

func (r *Router) markQUICBrokenLocked() {
	old := r.quic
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
}

func (r *Router) recordStreamSample(failed bool, rtt time.Duration) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.state != StateQUICActive {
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

	if avgRTT > 0 && (r.baselineRTT == 0 || avgRTT < r.baselineRTT) {
		r.baselineRTT = avgRTT
	}
	degraded := lossRate >= r.cfg.DegradeLoss
	if !degraded && r.baselineRTT > 0 && avgRTT > 0 &&
		float64(avgRTT) >= r.cfg.DegradeRTTMult*float64(r.baselineRTT) && avgRTT >= 150*time.Millisecond {
		degraded = true
	}
	if degraded {
		r.badWindows++
		if r.badWindows >= r.cfg.DegradeWindows {
			r.markQUICBrokenLocked()
		}
	} else if lossRate <= r.cfg.RecoverLoss {
		r.badWindows = 0
	}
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

func (a *quicPathAdapter) Closed() bool { return a.sess.Closed() }
func (a *quicPathAdapter) Close() error { return a.sess.Close() }

// Package cubo 实现 cubo 混合拥塞控制算法的纯 Go 定点数状态机与 QUIC 发送端控制器。
//
// cubo 综合了 BBR 风格的指数级快速启动与 Pacing 整形，以及 CUBIC 风格的稳态极限带宽探测：
//   - STARTUP  : 以 2.885x 增益快速撑开管道，容忍轻量随机丢包，在连续 3 轮带宽增长不足 25% 或队列重度拥塞时退出；
//   - DRAIN    : 以 0.50x 速率短暂排空启动残留队列，使在途量回到约 1 BDP；
//   - CRUISE   : 按 RFC 9438 CUBIC 曲线探测上限，配合 +6.25% 低排队 Pacing 余量、非排队随机丢包 BDP 保护下限、带宽增长追赶与深缓冲延迟软刹车；
//   - PROBE_RTT: 仅在 min_rtt 过期且确实存在排队抬升时触发温和探测（>= BDP/2），刷新基准传播延迟。
package cubo

const (
	gainShift = 8
	gainUnit  = uint32(1 << gainShift) // 256 == 1.00x

	bwShift   = 6
	bwUsecNum = uint64(15625) // 1,000,000 / 64

	betaScale = uint32(1024)
	betaCubic = uint32(717) // 717/1024 ~= 0.7002
	cCubic    = uint32(410) // 410/1024 ~= 0.4004
	hzShift   = 10          // 1024 ticks/sec

	defaultStartupGain      = uint32(739) // 2/ln(2) ~= 2.885x
	drainGain               = uint32(128) // 0.50x
	defaultProbeGain        = uint32(272) // 1.0625x
	steadyGain              = uint32(256) // 1.00x
	probeRTTGain            = uint32(192) // 0.75x
	recoveryGain            = uint32(230) // ~0.90x
	bwWinRounds             = uint32(10)
	fullBwRounds            = uint32(3)
	defaultProbeRTTInterval = uint32(10000)
	defaultProbeRTTDuration = uint32(200)
	defaultDelayBrakePct    = uint32(250)
	delayBrakeMinQueueUs    = uint32(40000)
	maxDrainRounds          = uint32(2)
	infiniteSsthresh        = uint32(0x7fffffff)

	usecPerMsec = uint64(1000)
	usecPerSec  = uint64(1000000)
	u16Max      = uint32(0xffff)
	u32Max      = ^uint32(0)
	u64Max      = ^uint64(0)
)

type caState uint8

const (
	caOpen caState = iota
	caDisorder
	caCWR
	caRecovery
	caLoss
)

type mode uint8

const (
	modeStartup mode = iota
	modeDrain
	modeCruise
	modeProbeRTT
)

const (
	flagHasRTT uint8 = 1 << iota
	flagFullBwReached
	flagRoundStart
	flagIdleRestart
	flagProbeRTTArmed
	flagCongReduced
	flagProbeRTTDrained
	flagProbeRTTAborted
)

type minmaxSample struct {
	t uint32
	v uint32
}

type minmax struct {
	s [3]minmaxSample
}

func (m *minmax) get() uint32 {
	return m.s[0].v
}

func (m *minmax) reset(t, meas uint32) uint32 {
	val := minmaxSample{t: t, v: meas}
	m.s[2] = val
	m.s[1] = val
	m.s[0] = val
	return m.s[0].v
}

func (m *minmax) subwinUpdate(win uint32, val minmaxSample) uint32 {
	dt := val.t - m.s[0].t
	if dt > win {
		m.s[0] = m.s[1]
		m.s[1] = m.s[2]
		m.s[2] = val
		if val.t-m.s[0].t > win {
			m.s[0] = m.s[1]
			m.s[1] = m.s[2]
			m.s[2] = val
		}
	} else if m.s[1].t == m.s[0].t && dt > win/4 {
		m.s[2] = val
		m.s[1] = val
	} else if m.s[2].t == m.s[1].t && dt > win/2 {
		m.s[2] = val
	}
	return m.s[0].v
}

func (m *minmax) runningMax(win, t, meas uint32) uint32 {
	val := minmaxSample{t: t, v: meas}
	if val.v >= m.s[0].v || (t-m.s[2].t) > win {
		return m.reset(t, meas)
	}
	if val.v >= m.s[1].v {
		m.s[2] = val
		m.s[1] = val
	} else if val.v >= m.s[2].v {
		m.s[2] = val
	}
	return m.subwinUpdate(win, val)
}

func cbrt64(x uint64) uint32 {
	if x == 0 {
		return 0
	}
	var bits uint32
	for tmp := x; tmp > 0; tmp >>= 1 {
		bits++
	}
	lo := uint64(1) << ((bits - 1) / 3)
	hi := uint64(1) << ((bits + 2) / 3)
	if hi > 2642245 {
		hi = 2642245
	}
	if lo > hi {
		lo = hi
	}
	var ans uint64
	for lo <= hi {
		mid := lo + ((hi - lo) >> 1)
		cube := mid * mid * mid
		if cube == x {
			return uint32(mid)
		}
		if cube < x {
			ans = mid
			lo = mid + 1
		} else {
			if mid == 0 {
				break
			}
			hi = mid - 1
		}
	}
	return uint32(ans)
}

type coreParams struct {
	startupGain        uint32
	probeGain          uint32
	delayBrakePct      uint32
	probeRTTIntervalMs uint32
	probeRTTDurationMs uint32
	tcpFriendliness    bool
	fastConvergence    bool
}

func defaultParams() coreParams {
	return coreParams{
		startupGain:        defaultStartupGain,
		probeGain:          defaultProbeGain,
		delayBrakePct:      defaultDelayBrakePct,
		probeRTTIntervalMs: defaultProbeRTTInterval,
		probeRTTDurationMs: defaultProbeRTTDuration,
		tcpFriendliness:    true,
		fastConvergence:    true,
	}
}

type coreState struct {
	bw               minmax
	minRTTUs         uint32
	minRTTStampMs    uint32
	nextRTTDelivered uint32
	roundCnt         uint32
	fullBw           uint32
	roundBwHi        uint32

	lastMaxCwnd    uint32
	bicOriginPoint uint32
	bicK           uint32
	epochStartMs   uint32
	savedCwnd      uint32
	tcpCwnd        uint32
	ackCnt         uint32
	probeRTTMinUs  uint32
	lastRTTUs      uint32
	probeRTTDoneMs uint32
	prevSrttUs     uint32

	roundDelivered uint16
	roundLosses    uint16

	mode        mode
	fullBwCnt   uint8
	bwDropCnt   uint8
	flags       uint8
	caStatePrev caState
}

type ackIn struct {
	nowUs             uint64
	maxPacingRate     uint64
	currentPacingRate uint64

	delivered        uint32
	priorDelivered   uint32
	rsDelivered      uint32
	rsDeliveredBytes uint64
	rsIntervalUs     int32
	rsRTTUs          int32
	rsLosses         int32
	ackedSacked      uint32
	srttUs           uint32
	mss              uint32
	cwnd             uint32
	cwndCnt          uint32
	cwndClamp        uint32
	ssthresh         uint32
	packetsInFlight  uint32
	priorCwnd        uint32

	caState       caState
	isAppLimited  bool
	isCwndLimited bool
}

type ackOut struct {
	pacingRate uint64
	cwnd       uint32
	cwndCnt    uint32
}

func nowMs(nowUs uint64) uint32 {
	ms := uint32(nowUs / usecPerMsec)
	if ms == 0 {
		return 1
	}
	return ms
}

func safeMSS(mss uint32) uint32 {
	if mss > 0 {
		return mss
	}
	return 1200
}

func bwToRateBps(bw64, gainQ8 uint32, maxPacingRate uint64) uint64 {
	bps := uint64(bw64) << bwShift
	var rate uint64
	if gainQ8 > 0 && bps > u64Max/uint64(gainQ8) {
		rate = (bps >> gainShift) * uint64(gainQ8)
	} else {
		rate = (bps * uint64(gainQ8)) >> gainShift
	}
	if maxPacingRate > 0 && rate > maxPacingRate {
		rate = maxPacingRate
	}
	return rate
}

func cwndToRateBps(cwnd, mss, rttUs, gainQ8 uint32, maxPacingRate uint64) uint64 {
	bytes := uint64(cwnd) * uint64(safeMSS(mss))
	denom := usecPerMsec
	if rttUs > 0 {
		denom = uint64(rttUs)
	}
	var baseBps uint64
	if bytes <= u64Max/usecPerSec {
		baseBps = (bytes * usecPerSec) / denom
	} else {
		baseBps = (bytes / denom) * usecPerSec
	}
	var rate uint64
	if gainQ8 > 0 && baseBps > u64Max/uint64(gainQ8) {
		rate = (baseBps >> gainShift) * uint64(gainQ8)
	} else {
		rate = (baseBps * uint64(gainQ8)) >> gainShift
	}
	if maxPacingRate > 0 && rate > maxPacingRate {
		rate = maxPacingRate
	}
	return rate
}

func (c *coreState) bwBps() uint64 {
	return uint64(c.bw.get()) << bwShift
}

func (c *coreState) bdpPkts(mss uint32) uint32 {
	bw64 := c.bw.get()
	smss := uint64(safeMSS(mss))
	if bw64 == 0 || c.minRTTUs == 0 {
		return 4
	}
	bps := uint64(bw64) << bwShift
	var bdpBytes uint64
	if bps <= u64Max/uint64(c.minRTTUs) {
		bdpBytes = (bps * uint64(c.minRTTUs)) / usecPerSec
	} else {
		bdpBytes = (bps / usecPerSec) * uint64(c.minRTTUs)
	}
	pkts := (bdpBytes + smss - 1) / smss
	if pkts < 2 {
		return 2
	}
	if pkts > uint64(u32Max) {
		return u32Max
	}
	return uint32(pkts)
}

func (c *coreState) isQueueLow(srttUs uint32) bool {
	if (c.flags&flagHasRTT) == 0 || c.minRTTUs == 0 || srttUs == 0 {
		return true
	}
	threshUs := uint32((uint64(c.minRTTUs) * 5) / 4)
	if srttUs <= threshUs {
		return true
	}
	if c.mode == modeCruise &&
		c.lastRTTUs > 0 && c.lastRTTUs <= threshUs &&
		c.prevSrttUs > 0 && srttUs <= c.prevSrttUs {
		return true
	}
	return false
}

func (c *coreState) isAckQueued(in *ackIn) bool {
	if !c.isQueueLow(in.srttUs) {
		return true
	}
	if (c.flags&flagHasRTT) != 0 && c.minRTTUs > 0 && in.rsRTTUs > 0 {
		if uint64(uint32(in.rsRTTUs)) > (uint64(c.minRTTUs)*5)/4 {
			return true
		}
	}
	return false
}

func (c *coreState) isDelayBraked(params *coreParams, srttUs uint32) bool {
	if params.delayBrakePct == 0 || (c.flags&flagHasRTT) == 0 ||
		c.minRTTUs == 0 || srttUs <= c.minRTTUs {
		return false
	}
	threshUs := (uint64(c.minRTTUs) * uint64(params.delayBrakePct)) / 100
	if uint64(srttUs) <= threshUs {
		return false
	}
	return (srttUs - c.minRTTUs) > delayBrakeMinQueueUs
}

func (c *coreState) pacingGainQ8(params *coreParams, srttUs uint32) uint32 {
	switch c.mode {
	case modeStartup:
		return params.startupGain
	case modeDrain:
		return drainGain
	case modeProbeRTT:
		return probeRTTGain
	default:
		if c.caStatePrev >= caCWR && !c.isQueueLow(srttUs) {
			return recoveryGain
		}
		if c.isDelayBraked(params, srttUs) {
			return steadyGain
		}
		if c.isQueueLow(srttUs) && c.bwDropCnt == 0 && c.caStatePrev < caCWR {
			return params.probeGain
		}
		return steadyGain
	}
}

func (c *coreState) enterCruise(cwnd, mss uint32) {
	bdp := c.bdpPkts(mss)
	anchor := max(cwnd, bdp)
	c.mode = modeCruise
	c.epochStartMs = 0
	c.ackCnt = 0
	c.lastRTTUs = 0
	c.prevSrttUs = 0
	c.roundBwHi = 0
	c.bwDropCnt = 0
	c.tcpCwnd = anchor
	if c.lastMaxCwnd < anchor {
		c.lastMaxCwnd = anchor
	}
}

func (c *coreState) enterDrain(cwnd, mss, srttUs, curMs uint32) {
	bdp := c.bdpPkts(mss)
	drainMs := uint32(50)
	if srttUs > 0 {
		drainMs = max(10, (srttUs/1000)*maxDrainRounds)
	}
	c.mode = modeDrain
	c.probeRTTDoneMs = curMs + drainMs
	if c.lastMaxCwnd == 0 {
		c.lastMaxCwnd = max(bdp, cwnd)
	}
}

func (c *coreState) updateBwAndRound(in *ackIn) bool {
	mss := safeMSS(in.mss)
	curBw := c.bw.get()
	bwContracted := false

	c.flags &^= flagRoundStart

	if int32(in.priorDelivered-c.nextRTTDelivered) >= 0 {
		c.nextRTTDelivered = in.delivered
		c.roundCnt++
		c.flags |= flagRoundStart

		if c.mode == modeCruise && !in.isAppLimited &&
			uint64(in.cwnd) >= (uint64(c.bdpPkts(mss))*4)/5 &&
			c.roundBwHi > 0 && curBw > 0 {
			if uint64(c.roundBwHi) < (uint64(curBw)*3)/4 {
				c.bwDropCnt++
				if c.bwDropCnt >= 3 {
					curBw = c.bw.reset(c.roundCnt, c.roundBwHi)
					c.bwDropCnt = 0
					bwContracted = true
				}
			} else {
				c.bwDropCnt = 0
			}
		}
		if c.mode >= modeCruise {
			c.roundBwHi = 0
		}
		if c.mode != modeStartup {
			c.roundDelivered = 0
			c.roundLosses = 0
		}
	}

	if in.rsDelivered > 0 {
		d := uint32(c.roundDelivered) + in.rsDelivered
		c.roundDelivered = uint16(min(d, u16Max))
	}
	if in.rsLosses > 0 {
		l := uint32(c.roundLosses) + uint32(in.rsLosses)
		c.roundLosses = uint16(min(l, u16Max))
	}

	if (in.rsDelivered == 0 && in.rsDeliveredBytes == 0) || in.rsIntervalUs <= 0 {
		return bwContracted
	}

	deliveredBytes := in.rsDeliveredBytes
	if deliveredBytes == 0 {
		deliveredBytes = uint64(in.rsDelivered) * uint64(mss)
	}
	bwSample := (deliveredBytes * bwUsecNum) / uint64(uint32(in.rsIntervalUs))
	if bwSample == 0 && deliveredBytes > 0 {
		bwSample = 1
	}
	if bwSample > uint64(u32Max) {
		bwSample = uint64(u32Max)
	}

	if c.mode >= modeCruise && !in.isAppLimited {
		if uint32(bwSample) > c.roundBwHi {
			c.roundBwHi = uint32(bwSample)
		}

		if curBw > 0 &&
			c.isAckQueued(in) &&
			bwSample < (uint64(curBw)*7)/10 &&
			((in.rsLosses >= 4 &&
				uint64(uint32(in.rsLosses))*100 >= uint64(max(in.rsDelivered, 1))*5) ||
				(c.roundLosses >= 4 &&
					c.roundDelivered >= 20 &&
					uint32(c.roundLosses)*100 >= uint32(c.roundDelivered)*5)) {
			c.bw.reset(c.roundCnt, uint32(bwSample))
			c.bwDropCnt = 0
			return true
		}
	}

	if !in.isAppLimited || uint32(bwSample) >= curBw {
		c.bw.runningMax(bwWinRounds, c.roundCnt, uint32(bwSample))
	}

	return bwContracted
}

func (c *coreState) updateMinRTT(params *coreParams, in *ackIn, curMs uint32) {
	srtt := in.srttUs
	expired := false
	if (c.flags & flagHasRTT) != 0 {
		age := int32(curMs - c.minRTTStampMs)
		expired = age >= int32(params.probeRTTIntervalMs)
	}

	if in.rsRTTUs > 0 {
		rtt := uint32(in.rsRTTUs)
		if (c.flags&flagHasRTT) == 0 || rtt <= c.minRTTUs {
			c.minRTTUs = rtt
			c.minRTTStampMs = curMs
			c.flags |= flagHasRTT
			return
		}
		if c.mode != modeProbeRTT && expired && uint64(rtt) <= (uint64(c.minRTTUs)*5)/4 {
			c.minRTTUs = rtt
			c.minRTTStampMs = curMs
			return
		}
	} else if (c.flags&flagHasRTT) == 0 && srtt > 0 {
		c.minRTTUs = srtt
		c.minRTTStampMs = curMs
		c.flags |= flagHasRTT
		return
	}

	if expired && c.mode == modeCruise &&
		in.caState < caCWR &&
		(c.flags&flagIdleRestart) == 0 &&
		uint64(srtt) > (uint64(c.minRTTUs)*5)/4 {
		c.savedCwnd = in.cwnd
		c.mode = modeProbeRTT
		c.flags &^= flagProbeRTTArmed | flagProbeRTTDrained | flagProbeRTTAborted
		c.probeRTTDoneMs = curMs + 1000
		c.probeRTTMinUs = 0
	}
}

func (c *coreState) checkStartupDone(in *ackIn, curMs uint32) {
	if c.mode != modeStartup || (c.flags&flagRoundStart) == 0 {
		return
	}
	curBw := c.bw.get()
	heavyLoss := c.roundLosses >= 4 &&
		uint32(c.roundLosses)*100 >= uint32(max(c.roundDelivered, 1))*5 &&
		!c.isQueueLow(in.srttUs)

	severeQueue := c.roundCnt >= 4 &&
		(c.flags&flagHasRTT) != 0 &&
		c.minRTTUs > 0 &&
		uint64(in.srttUs) > (uint64(c.minRTTUs)*5)/2 &&
		(in.srttUs-c.minRTTUs) > delayBrakeMinQueueUs

	if curBw > 0 && !in.isAppLimited {
		thresh := (uint64(c.fullBw) * 5) >> 2
		if uint64(curBw) >= thresh {
			c.fullBw = curBw
			c.fullBwCnt = 0
		} else {
			c.fullBwCnt++
			if uint32(c.fullBwCnt) >= fullBwRounds {
				c.flags |= flagFullBwReached
			}
		}
	}

	c.roundDelivered = 0
	c.roundLosses = 0

	if (c.flags&flagFullBwReached) != 0 || heavyLoss || severeQueue {
		bdp := c.bdpPkts(in.mss)
		if heavyLoss {
			c.lastMaxCwnd = max(bdp, uint32((uint64(in.cwnd)*uint64(betaCubic))>>10))
		} else {
			c.lastMaxCwnd = max(bdp, in.cwnd)
		}
		c.enterDrain(in.cwnd, in.mss, in.srttUs, curMs)
	}
}

func (c *coreState) checkDrainDone(in *ackIn, curMs uint32, cwnd uint32) uint32 {
	if c.mode != modeDrain {
		return cwnd
	}
	bdp := c.bdpPkts(in.mss)
	timedOut := int32(curMs-c.probeRTTDoneMs) >= 0
	if in.packetsInFlight <= bdp || timedOut {
		anchor := max(bdp, 4)
		if timedOut && in.packetsInFlight > anchor {
			anchor = min(cwnd, in.packetsInFlight)
		}
		c.enterCruise(anchor, in.mss)
		return anchor
	}
	return cwnd
}

func (c *coreState) resetProbeRTTState() {
	c.mode = modeCruise
	c.flags &^= flagProbeRTTArmed | flagProbeRTTDrained
	c.lastRTTUs = 0
	c.prevSrttUs = 0
	c.epochStartMs = 0
}

func (c *coreState) checkProbeRTTDone(params *coreParams, in *ackIn, curMs uint32, cwnd uint32) uint32 {
	if c.mode != modeProbeRTT {
		return cwnd
	}
	bdp := c.bdpPkts(in.mss)
	probeTarget := max(uint32(4), bdp/2)

	if in.packetsInFlight <= probeTarget {
		c.flags |= flagProbeRTTDrained
	}

	if (c.flags&flagProbeRTTDrained) != 0 && in.rsRTTUs > 0 {
		rtt := uint32(in.rsRTTUs)
		if c.probeRTTMinUs == 0 || rtt < c.probeRTTMinUs {
			c.probeRTTMinUs = rtt
		}
	}

	if (c.flags & flagProbeRTTArmed) == 0 {
		drainTimedOut := int32(curMs-c.probeRTTDoneMs) >= 0
		if (c.flags&flagProbeRTTDrained) != 0 || drainTimedOut {
			rttMs := uint32(10)
			if in.srttUs > 0 {
				rttMs = (in.srttUs + 999) / 1000
			}
			c.probeRTTDoneMs = curMs + max(params.probeRTTDurationMs, rttMs)
			c.flags |= flagProbeRTTArmed
		}
		return max(probeTarget, min(cwnd, in.packetsInFlight+in.ackedSacked))
	}

	if int32(curMs-c.probeRTTDoneMs) >= 0 {
		if (c.flags&flagProbeRTTDrained) != 0 && c.probeRTTMinUs > 0 {
			c.minRTTUs = c.probeRTTMinUs
			c.flags |= flagHasRTT
		} else if in.rsRTTUs > 0 && uint32(in.rsRTTUs) < c.minRTTUs {
			c.minRTTUs = uint32(in.rsRTTUs)
		}
		c.minRTTStampMs = curMs
		c.resetProbeRTTState()
		return max(cwnd, c.savedCwnd)
	}
	return probeTarget
}

func (c *coreState) cubicUpdate(params *coreParams, in *ackIn, curMs uint32) uint32 {
	cwnd := in.cwnd
	acked := max(in.ackedSacked, 1)
	bdp := c.bdpPkts(in.mss)

	c.ackCnt += acked

	if c.epochStartMs == 0 {
		c.epochStartMs = curMs
		c.ackCnt = acked
		c.tcpCwnd = cwnd

		if c.lastMaxCwnd <= cwnd {
			c.bicK = 0
			c.bicOriginPoint = cwnd
		} else {
			diff := uint64(c.lastMaxCwnd - cwnd)
			cubeFactor := (uint64(1) << 40) / uint64(cCubic)
			c.bicK = cbrt64(cubeFactor * diff)
			c.bicOriginPoint = c.lastMaxCwnd
		}
	}

	elapsedMs := uint64(uint32(curMs - c.epochStartMs))
	rttUs := uint64(in.srttUs)
	if (c.flags & flagHasRTT) != 0 {
		rttUs = uint64(c.minRTTUs)
	}
	tTicks := ((elapsedMs*1000 + rttUs) << hzShift) / 1000000

	var offs uint64
	if tTicks < uint64(c.bicK) {
		offs = uint64(c.bicK) - tTicks
	} else {
		offs = tTicks - uint64(c.bicK)
	}
	if offs > 1048576 {
		offs = 1048576
	}

	cube := (offs * offs * offs) >> 20
	delta := (cube * uint64(cCubic)) >> 20

	var bicTarget uint32
	if tTicks < uint64(c.bicK) {
		if uint64(c.bicOriginPoint) > delta {
			bicTarget = uint32(uint64(c.bicOriginPoint) - delta)
		} else {
			bicTarget = 1
		}
	} else {
		sum := uint64(c.bicOriginPoint) + delta
		if sum > uint64(u32Max) {
			bicTarget = u32Max
		} else {
			bicTarget = uint32(sum)
		}
	}

	target := bicTarget
	if cwnd < bdp && c.isQueueLow(in.srttUs) {
		target = max(target, bdp)
	}

	var cnt uint32
	if target > cwnd {
		cnt = max(cwnd/(target-cwnd), 2)
	} else {
		cnt = 100 * max(cwnd, 1)
	}

	if params.tcpFriendliness {
		renoDelta := max(uint32((uint64(cwnd)*15)>>3), 1)
		for c.ackCnt >= renoDelta {
			c.ackCnt -= renoDelta
			c.tcpCwnd++
		}
		if c.tcpCwnd > cwnd {
			maxCnt := max(cwnd/(c.tcpCwnd-cwnd), 2)
			if cnt > maxCnt {
				cnt = maxCnt
			}
		}
	}

	if c.isDelayBraked(params, in.srttUs) {
		cnt = max(cnt, 4*max(cwnd, 1))
	}

	return cnt
}

func advanceCwndCnt(cwnd, cwndCnt *uint32, acked, cnt uint32) {
	if cnt == 0 {
		cnt = 1
	}
	if *cwndCnt >= cnt {
		*cwndCnt = 0
	}
	total := *cwndCnt + acked
	if total >= cnt {
		inc := min(total/cnt, acked)
		*cwnd += inc
		*cwndCnt = total % cnt
	} else {
		*cwndCnt = total
	}
}

func (c *coreState) updatePacingRate(params *coreParams, in *ackIn, newCwnd uint32) uint64 {
	bw64 := c.bw.get()
	gain := c.pacingGainQ8(params, in.srttUs)
	refRTT := in.srttUs
	if refRTT == 0 {
		if (c.flags & flagHasRTT) != 0 {
			refRTT = c.minRTTUs
		} else {
			refRTT = uint32(usecPerMsec)
		}
	}
	bwRate := bwToRateBps(bw64, gain, in.maxPacingRate)
	cwndRate := cwndToRateBps(newCwnd, in.mss, refRTT, gain, in.maxPacingRate)

	var rate uint64
	switch c.mode {
	case modeStartup:
		rate = max(bwRate, cwndRate)
		if in.currentPacingRate > rate {
			rate = in.currentPacingRate
		}
	case modeDrain, modeProbeRTT:
		if bwRate > 0 {
			rate = bwRate
		} else {
			rate = cwndRate
		}
	default:
		if in.caState >= caCWR {
			if in.caState == caLoss || c.isAckQueued(in) {
				if bwRate > 0 {
					rate = min(bwRate, cwndRate)
				} else {
					rate = cwndRate
				}
			} else if bwRate > 0 {
				rate = bwRate
			} else {
				rate = cwndRate
			}
		} else if bwRate > 0 &&
			(c.bwDropCnt > 0 || (c.isAckQueued(in) && uint64(newCwnd) > 2*uint64(c.bdpPkts(in.mss)))) {
			rate = bwRate
		} else {
			rate = max(bwRate, cwndRate)
			if bwRate > 0 {
				ceiling := (bwRate * 5) >> 2
				if rate > ceiling {
					rate = ceiling
				}
			}
		}
	}

	if in.maxPacingRate > 0 && rate > in.maxPacingRate {
		rate = in.maxPacingRate
	}
	return max(rate, 1)
}

func (c *coreState) init(nowUs uint64, srttUs, cwnd, mss uint32, maxPacingRate uint64, params *coreParams) uint64 {
	*c = coreState{}
	rtt := srttUs
	if rtt == 0 {
		rtt = uint32(usecPerMsec)
	}
	c.mode = modeStartup
	c.minRTTStampMs = nowMs(nowUs)
	if srttUs > 0 {
		c.minRTTUs = srttUs
		c.flags |= flagHasRTT
	}
	c.savedCwnd = cwnd
	c.tcpCwnd = cwnd

	return cwndToRateBps(max(cwnd, 2), mss, rtt, params.startupGain, maxPacingRate)
}

func (c *coreState) onAck(params *coreParams, in *ackIn, out *ackOut) {
	curMs := nowMs(in.nowUs)
	cwnd := in.cwnd
	cwndCnt := in.cwndCnt
	acked := in.ackedSacked

	if c.roundCnt == 0 && c.nextRTTDelivered == 0 {
		c.nextRTTDelivered = in.delivered
	}

	bwContracted := c.updateBwAndRound(in)

	if (c.flags & flagProbeRTTAborted) != 0 {
		c.minRTTStampMs = curMs
		c.flags &^= flagProbeRTTAborted
	}
	if c.mode == modeProbeRTT && in.caState >= caCWR {
		c.resetProbeRTTState()
		c.savedCwnd = cwnd
		c.minRTTStampMs = curMs
	}

	if c.mode == modeCruise && in.rsRTTUs > 0 {
		c.lastRTTUs = uint32(in.rsRTTUs)
	}

	c.updateMinRTT(params, in, curMs)

	if (c.flags&flagIdleRestart) != 0 && acked > 0 {
		c.flags &^= flagIdleRestart
		if c.mode == modeCruise && c.epochStartMs != 0 {
			c.lastMaxCwnd = max(c.lastMaxCwnd, cwnd)
			c.epochStartMs = 0
		}
	}

	switch c.mode {
	case modeStartup:
		c.checkStartupDone(in, curMs)
	case modeDrain:
		cwnd = c.checkDrainDone(in, curMs, cwnd)
	}

	if in.caState == caLoss {
		if acked > 0 && cwnd < in.ssthresh {
			cwnd = min(cwnd+acked, in.ssthresh)
		}
	} else if in.caState == caRecovery || in.caState == caCWR {
		if c.mode == modeStartup {
			bdp := c.bdpPkts(in.mss)
			target := uint32((uint64(bdp)*uint64(params.startupGain))>>gainShift) + 4
			if c.bw.get() == 0 {
				target = cwnd + acked
			}
			if c.isQueueLow(in.srttUs) {
				if cwnd < target {
					cwnd = min(cwnd+acked, target)
				}
			} else if cwnd < target {
				cwnd = min(target, max(cwnd, in.packetsInFlight+acked))
			}
		} else {
			bdp := c.bdpPkts(in.mss)
			target := max(in.ssthresh, 2)
			floorCap := bdp + (bdp >> 3) + 4
			queuedOrShrunk := bwContracted || c.isAckQueued(in)

			if bwContracted && c.mode == modeCruise {
				capCwnd := max(bdp, 4)
				cwndCnt = 0
				target = min(target, capCwnd)
				cwnd = min(cwnd, capCwnd)
				c.lastMaxCwnd = capCwnd
				c.tcpCwnd = capCwnd
				c.epochStartMs = 0
			} else if c.lastMaxCwnd > 0 &&
				target > c.lastMaxCwnd &&
				(c.isAckQueued(in) || cwnd > c.lastMaxCwnd) {
				target = max(c.lastMaxCwnd, 2)
			}

			if !queuedOrShrunk && in.caState != caLoss &&
				c.mode == modeCruise && bdp > 2 && target < floorCap {
				target = floorCap
			}

			if cwnd > target && acked > 0 {
				gap := cwnd - target
				flight := max(in.packetsInFlight, 1)
				dec := uint32((uint64(acked) * uint64(gap)) / uint64(flight))
				cwndCnt = 0
				if dec == 0 {
					dec = 1
				}
				if cwnd > target+dec {
					cwnd -= dec
				} else {
					cwnd = target
				}
			} else if c.mode == modeCruise &&
				!queuedOrShrunk &&
				in.caState != caLoss &&
				acked > 0 &&
				(in.isCwndLimited || !in.isAppLimited) {
				cnt := c.cubicUpdate(params, in, curMs)
				advanceCwndCnt(&cwnd, &cwndCnt, acked, cnt)
			} else {
				cwndCnt = 0
			}
		}
	} else if c.mode == modeProbeRTT {
		cwnd = c.checkProbeRTTDone(params, in, curMs, cwnd)
	} else if c.mode == modeStartup {
		if acked > 0 {
			bdp := c.bdpPkts(in.mss)
			var target uint32
			if c.bw.get() == 0 ||
				(in.delivered <= 20 && (!in.isAppLimited || in.isCwndLimited || in.packetsInFlight >= (cwnd>>1))) {
				if !in.isAppLimited || in.isCwndLimited || in.packetsInFlight >= (cwnd>>1) {
					target = cwnd + acked
				} else {
					target = cwnd
				}
			} else {
				target = uint32((uint64(bdp)*uint64(params.startupGain))>>gainShift) + 4
			}
			if cwnd < target {
				cwnd = min(cwnd+acked, target)
			}
		}
	} else if c.mode == modeDrain {
		bdp := c.bdpPkts(in.mss)
		cwnd = max(cwnd, max(bdp, 4))
	} else {
		if acked > 0 && (in.isCwndLimited || !in.isAppLimited) {
			freshEpoch := c.epochStartMs == 0
			cnt := c.cubicUpdate(params, in, curMs)
			if freshEpoch {
				cwndCnt = 0
			}
			advanceCwndCnt(&cwnd, &cwndCnt, acked, cnt)
		}
	}

	if in.cwndClamp > 0 {
		cwnd = min(max(cwnd, 2), in.cwndClamp)
	} else {
		cwnd = max(cwnd, 2)
	}

	if c.mode == modeCruise {
		if in.rsRTTUs > 0 {
			c.lastRTTUs = uint32(in.rsRTTUs)
		}
		c.prevSrttUs = in.srttUs
	}
	c.caStatePrev = in.caState
	if in.caState < caCWR {
		c.flags &^= flagCongReduced
	}

	out.cwnd = cwnd
	out.cwndCnt = cwndCnt
	out.pacingRate = c.updatePacingRate(params, in, cwnd)
}

func (c *coreState) ssthresh(params *coreParams, cwnd, mss, srttUs uint32, state caState) uint32 {
	bdp := c.bdpPkts(mss)
	queueLow := state != caLoss &&
		(c.flags&flagHasRTT) != 0 &&
		c.minRTTUs > 0 &&
		c.isQueueLow(srttUs)

	if c.mode == modeStartup && state != caLoss {
		if c.isQueueLow(srttUs) {
			return max(2, max(cwnd, bdp))
		}
	}

	if (c.flags & flagCongReduced) == 0 {
		if !queueLow {
			if params.fastConvergence && cwnd < c.lastMaxCwnd {
				c.lastMaxCwnd = uint32((uint64(cwnd) * uint64(betaScale+betaCubic)) / uint64(2*betaScale))
			} else {
				c.lastMaxCwnd = cwnd
			}
			c.epochStartMs = 0
		} else {
			anchor := cwnd
			if bdp > 2 {
				anchor = bdp
			}
			if c.lastMaxCwnd < anchor {
				c.lastMaxCwnd = anchor
			}
		}
		c.flags |= flagCongReduced
	}

	cubicSS := max(uint32(2), uint32((uint64(cwnd)*uint64(betaCubic))/uint64(betaScale)))

	if queueLow && bdp > 2 {
		bdpHeadroom := bdp + (bdp >> 3) + 4
		bdpFloor := min(cwnd, bdpHeadroom)
		return max(cubicSS, max(2, bdpFloor))
	}

	return cubicSS
}

func (c *coreState) onStateChange(newState caState, cwnd uint32) {
	if c.mode == modeProbeRTT && newState >= caCWR {
		c.resetProbeRTTState()
		c.savedCwnd = cwnd
		c.flags |= flagProbeRTTAborted
	}
	switch {
	case newState == caLoss:
		c.epochStartMs = 0
		c.savedCwnd = max(c.savedCwnd, cwnd)
	case newState == caRecovery || newState == caCWR:
		if c.caStatePrev < caCWR {
			c.savedCwnd = cwnd
		}
	default:
		if c.caStatePrev >= caCWR && c.mode == modeCruise && cwnd < c.savedCwnd {
			c.epochStartMs = 0
		}
		c.flags &^= flagCongReduced
	}
	c.caStatePrev = newState
}

func (c *coreState) onTxStart(isAppLimited bool, maxPacingRate, currentPacingRate uint64) uint64 {
	if !isAppLimited {
		return currentPacingRate
	}
	c.flags |= flagIdleRestart
	bw64 := c.bw.get()
	if c.mode == modeStartup {
		var startupRate uint64
		if bw64 > 0 {
			startupRate = bwToRateBps(bw64, defaultStartupGain, maxPacingRate)
		}
		return max(currentPacingRate, startupRate)
	}
	if c.mode == modeDrain {
		return currentPacingRate
	}
	if bw64 > 0 {
		rate := bwToRateBps(bw64, gainUnit, maxPacingRate)
		if rate > 0 {
			return rate
		}
	}
	return currentPacingRate
}

func (c *coreState) undoCwnd(cwnd, priorCwnd uint32) uint32 {
	restored := max(cwnd, max(priorCwnd, c.savedCwnd))
	return max(restored, c.lastMaxCwnd)
}

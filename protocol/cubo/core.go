package cubo

const (
	gainShift  = 8
	gainUnit   = uint32(1) << gainShift
	bwShift    = 6
	bwUsecNum  = uint64(15625)
	usecPerMs  = uint64(1000)
	usecPerSec = uint64(1_000_000)
	u32Max     = ^uint32(0)
	u64Max     = ^uint64(0)
	u16Max     = uint32(^uint16(0))

	startCwndMax      = uint32(709) // 启动阶段在途上限约 2.77 BDP
	startupRefillGain = uint32(384) // 1.5x
	fastGain          = uint32(768) // 3.0x
	probeGainMax      = uint32(384) // 1.5x（1.30 / 1.40 / 1.50 封顶）
	bwWinRounds       = uint32(10)
	refRTTIntervalMs  = uint32(15000)
	refRTTDurationMs  = uint32(200)
	minCwndPkts       = uint32(4)
	infiniteSsthresh  = uint32(0x7fffffff)
	shortRTTUs        = uint32(2000)
	fallbackMSS       = uint32(1200)
)

type caState uint8

const (
	caOpen caState = iota
	caDisorder
	caCWR
	caRecovery
	caLoss
)

type phase uint8

const (
	phaseFastStart phase = iota
	phaseActiveProbe
	phaseRefRTT
	phaseDrain
)

const (
	flagHasRTT uint16 = 1 << iota
	flagRoundStart
	flagIdleRestart
	flagEpisodeCut
	flagProbeActive
	flagRefRTTDrained
	flagDraining
	flagWait
	flagMeasure
	flagSkim
	flagSkimDone
	flagLimited
	flagProbeOK
	flagRestricted
	flagRestore
	flagRetry
)

const flagCycle = flagProbeActive | flagDraining | flagWait | flagProbeOK | flagSkim

type params struct {
	startupGain        uint32
	probeGain          uint32
	probeRTTIntervalMs uint32
	probeRTTDurationMs uint32
}

func defaultParams() params {
	return params{
		startupGain:        fastGain,
		probeGain:          probeGainMax,
		probeRTTIntervalMs: refRTTIntervalMs,
		probeRTTDurationMs: refRTTDurationMs,
	}
}

type minmaxSample struct {
	t uint32
	v uint32
}

type minmax struct {
	s [3]minmaxSample
}

func (m *minmax) get() uint32 { return m.s[0].v }

func (m *minmax) reset(t, meas uint32) uint32 {
	val := minmaxSample{t: t, v: meas}
	m.s[0], m.s[1], m.s[2] = val, val, val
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

// coreState 严格对齐 libcubo v0.3.6 核心状态机（纯 Go 二次实现）。
type coreState struct {
	maxBW            minmax
	targetRate       uint32
	roundBWHi        uint32
	minRTTUs         uint32
	minRTTStampMs    uint32
	nextRTTDelivered uint32
	roundCnt         uint32
	savedCwnd        uint32
	phaseStartUs     uint32
	// 与 libcubo 联合体对应：FAST_START 期间作为 fastBaseBW，ACTIVE_PROBE 期间作为 safeRate。
	baseRate         uint32
	probeDelivered   uint32
	candidateUs      uint32
	shrinkBW         uint32
	measureDelivered uint32

	flags          uint16
	roundDelivered uint16
	roundLosses    uint16

	samples       uint8
	elevated      uint8
	phase         phase
	recoveryProbe bool
	rateCapped    uint8
	caStatePrev   caState
	step          uint8
	stallRounds   uint8
	queued        uint8
	startupGuard  bool
	candidates    uint8
	waitRounds    uint8
	policer       bool
	lossy         uint8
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
	cwndClamp        uint32
	ssthresh         uint32
	packetsInFlight  uint32

	caState       caState
	isAppLimited  bool
	isCwndLimited bool
	isRwndLimited bool
}

type ackOut struct {
	pacingRate uint64
	cwnd       uint32
}

func nowMs(nowUs uint64) uint32 {
	ms := uint32(nowUs / usecPerMs)
	if ms == 0 {
		return 1
	}
	return ms
}

func safeMSS(mss uint32) uint32 {
	if mss > 0 {
		return mss
	}
	return fallbackMSS
}

func scaleQ8(value, gain uint32) uint32 {
	v := (uint64(value) * uint64(gain)) >> gainShift
	if v > uint64(u32Max) {
		return u32Max
	}
	return uint32(v)
}

func bwToRateBps(bw64 uint32, gainQ8 uint32, maxPacingRate uint64) uint64 {
	bps := uint64(bw64) << bwShift
	var rate uint64
	if bps > u64Max/uint64(gainQ8) {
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
	denom := uint64(rttUs)
	if denom == 0 {
		denom = usecPerMs
	}
	var baseBps uint64
	if bytes <= u64Max/usecPerSec {
		baseBps = (bytes * usecPerSec) / denom
	} else {
		baseBps = (bytes / denom) * usecPerSec
	}
	var rate uint64
	if baseBps > u64Max/uint64(gainQ8) {
		rate = (baseBps >> gainShift) * uint64(gainQ8)
	} else {
		rate = (baseBps * uint64(gainQ8)) >> gainShift
	}
	if maxPacingRate > 0 && rate > maxPacingRate {
		rate = maxPacingRate
	}
	return rate
}

func rateToPkts(rate64, rttUs, mss uint32) uint32 {
	smss := uint64(safeMSS(mss))
	if rate64 == 0 || rttUs == 0 {
		return minCwndPkts
	}
	bps := uint64(rate64) << bwShift
	var bytes uint64
	if bps <= u64Max/uint64(rttUs) {
		bytes = (bps * uint64(rttUs)) / usecPerSec
	} else {
		bytes = (bps / usecPerSec) * uint64(rttUs)
	}
	pkts := (bytes + smss - 1) / smss
	if pkts < 2 {
		return 2
	}
	if pkts > uint64(u32Max) {
		return u32Max
	}
	return uint32(pkts)
}

func (c *coreState) isShortRTT() bool {
	return c.minRTTUs > 0 && c.minRTTUs <= shortRTTUs
}

func (c *coreState) bdpPkts(mss uint32) uint32 {
	bw64 := c.maxBW.get()
	if bw64 == 0 || c.minRTTUs == 0 {
		return minCwndPkts
	}
	return rateToPkts(bw64, c.minRTTUs, mss)
}

func (c *coreState) maxSaneBW64(in *ackIn) uint32 {
	rtt := in.srttUs
	if (c.flags&flagHasRTT) != 0 && c.minRTTUs > 0 {
		rtt = c.minRTTUs
	}
	if rtt == 0 {
		return u32Max
	}
	flight := max(max(in.cwnd, in.packetsInFlight), minCwndPkts)
	bytes := uint64(flight+4) * uint64(safeMSS(in.mss))
	var baseBps uint64
	if bytes <= u64Max/usecPerSec {
		baseBps = (bytes * usecPerSec) / uint64(rtt)
	} else {
		baseBps = (bytes / uint64(rtt)) * usecPerSec
	}
	var capBps uint64
	if baseBps > u64Max/384 {
		capBps = (baseBps >> gainShift) * 384
	} else {
		capBps = (baseBps * 384) >> gainShift
	}
	if in.maxPacingRate > 0 && capBps > in.maxPacingRate {
		capBps = in.maxPacingRate
	}
	cap64 := (capBps >> bwShift) + 1
	if cap64 > uint64(u32Max) {
		return u32Max
	}
	return uint32(cap64)
}

func (c *coreState) sampleBW64(in *ackIn, mss, curBW uint32) uint32 {
	deliveredBytes := in.rsDeliveredBytes
	if deliveredBytes == 0 {
		deliveredBytes = uint64(in.rsDelivered) * uint64(mss)
	}
	effInterval := uint32(in.rsIntervalUs)
	if (c.flags&flagHasRTT) != 0 && c.minRTTUs > 0 {
		floorInt := c.minRTTUs
		if c.isShortRTT() && in.rsRTTUs > int32(floorInt) {
			floorInt = min(uint32(in.rsRTTUs), c.minRTTUs+(c.minRTTUs>>1))
		}
		if effInterval < floorInt {
			effInterval = floorInt
		}
	}
	bwSample := (deliveredBytes * bwUsecNum) / uint64(effInterval)
	if bwSample == 0 && deliveredBytes > 0 {
		bwSample = 1
	}
	if bwSample > uint64(u32Max) {
		bwSample = uint64(u32Max)
	}
	if c.isShortRTT() {
		saneCap := c.maxSaneBW64(in)
		if bwSample > uint64(saneCap) {
			bwSample = uint64(saneCap)
		}
		if in.isRwndLimited && curBW > 0 && bwSample > uint64(curBW) {
			bwSample = uint64(curBW)
		}
		if c.phase == phaseActiveProbe && in.currentPacingRate > 0 {
			pace64 := (in.currentPacingRate >> bwShift) + 1
			paceCap := (pace64 * 276) >> gainShift
			if paceCap > 0 && bwSample > paceCap {
				bwSample = paceCap
			}
		}
	}
	return uint32(bwSample)
}

func (c *coreState) init(p *params, nowUs uint64, srttUs, cwnd, mss uint32, maxPacingRate uint64) uint64 {
	*c = coreState{
		phase:         phaseFastStart,
		minRTTStampMs: nowMs(nowUs),
		savedCwnd:     cwnd,
	}
	rtt := srttUs
	if rtt == 0 {
		rtt = uint32(usecPerMs)
	} else {
		c.minRTTUs = srttUs
		c.flags |= flagHasRTT
	}
	return cwndToRateBps(max(cwnd, 2), mss, rtt, p.startupGain, maxPacingRate)
}

func (c *coreState) probeGain(p *params) uint32 {
	gains := [3]uint32{333, 358, 384}
	if c.policer {
		return min(269, p.probeGain)
	}
	idx := min(int(c.step), 2)
	return min(gains[idx], p.probeGain)
}

func (c *coreState) pacingGainQ8(p *params) uint32 {
	if c.phase == phaseFastStart {
		if c.startupGuard {
			return min(p.startupGain, startupRefillGain)
		}
		return p.startupGain
	}
	if c.phase == phaseDrain {
		return 65536 / max(p.startupGain, gainUnit)
	}
	if (c.flags & flagProbeActive) != 0 {
		return c.probeGain(p)
	}
	if (c.flags & flagDraining) != 0 {
		return 192
	}
	if (c.flags & flagSkim) != 0 {
		return 230
	}
	return gainUnit
}

func (c *coreState) cwndGainQ8(p *params) uint32 {
	if c.phase == phaseRefRTT {
		return 0
	}
	if c.phase == phaseFastStart {
		return min(p.startupGain, startCwndMax)
	}
	return 640
}

func (c *coreState) cruise(now uint32, rounds uint8) {
	c.phase = phaseActiveProbe
	c.flags &^= flagCycle | flagRefRTTDrained
	c.flags |= flagWait
	c.phaseStartUs = now
	c.waitRounds = rounds
	c.recoveryProbe = false
	c.targetRate = c.maxBW.get()
}

func (c *coreState) armMeasurement(delivered uint32) {
	c.measureDelivered = delivered
	c.flags |= flagMeasure
}

func (c *coreState) setBaseline(rtt, now uint32) {
	c.minRTTUs = rtt
	c.minRTTStampMs = now
	c.flags |= flagHasRTT
	c.flags &^= flagMeasure | flagSkimDone | flagRetry
	c.candidates = 0
	c.queued = 0
}

func (c *coreState) severeCongestion(in *ackIn) bool {
	return in.caState == caCWR || in.caState == caLoss ||
		c.shrinkBW != 0 ||
		(c.roundDelivered >= 32 && c.roundLosses > 0 &&
			49*uint32(c.roundLosses) >= uint32(c.roundDelivered))
}

func (c *coreState) lowFlightTarget(in *ackIn, bdp uint32) bool {
	if in.packetsInFlight <= bdp {
		return true
	}
	if c.candidateUs == 0 || c.candidateUs <= c.minRTTUs {
		return false
	}
	return in.packetsInFlight <= rateToPkts(c.maxBW.get(), c.candidateUs, in.mss)
}

func (c *coreState) observeRTT(in *ackIn, now uint32) {
	if in.rsRTTUs <= 0 {
		return
	}
	rtt := uint32(in.rsRTTUs)
	if c.minRTTUs == 0 || rtt < c.minRTTUs {
		c.setBaseline(rtt, now)
		return
	}
	var blocked bool
	if c.phase == phaseRefRTT {
		blocked = in.caState == caCWR || in.caState == caLoss
	} else {
		blocked = c.severeCongestion(in)
	}
	if (c.flags&flagMeasure) == 0 || blocked || in.rsLosses > 0 || int32(in.priorDelivered-c.measureDelivered) < 0 {
		return
	}
	c.flags &^= flagMeasure
	if rtt-c.minRTTUs <= max(1000, c.minRTTUs/20) {
		if in.caState == caOpen || c.phase == phaseRefRTT {
			c.setBaseline(c.minRTTUs, now)
		}
		return
	}
	if c.phase == phaseRefRTT {
		c.setBaseline(rtt, now)
		return
	}
	delta := max(rtt, c.candidateUs) - min(rtt, c.candidateUs)
	if c.candidates == 0 || delta > min(rtt, c.candidateUs)/20 {
		c.candidateUs = rtt
		c.candidates = 1
	} else {
		c.candidateUs = min(rtt, c.candidateUs)
		c.candidates++
		if c.candidates == 3 {
			c.setBaseline(c.candidateUs, now)
		}
	}
}

func (c *coreState) finishRound(in *ackIn) {
	bw := c.maxBW.get()
	d := c.roundBWHi
	high := c.samples > 0 && 10*uint32(c.elevated) > 9*uint32(c.samples)
	loss := c.roundDelivered >= 32 && c.roundLosses > 0 && 49*uint32(c.roundLosses) >= uint32(c.roundDelivered)
	limited := (c.flags & flagLimited) != 0
	wasCapped := c.rateCapped != 0
	shrunk := false

	c.flags &^= flagLimited
	if d > 0 && !limited && c.phase != phaseRefRTT {
		c.roundCnt++
		if c.rateCapped > 0 {
			c.rateCapped--
		}
		if c.roundLosses > 0 && !high && !c.isShortRTT() {
			c.lossy = uint8(min(uint32(c.lossy)+1, 3))
		} else {
			c.lossy = 0
		}
		if !high && uint32(c.roundLosses)*8 > uint32(c.roundDelivered) && c.roundDelivered >= 32 &&
			(c.isShortRTT() || c.phase == phaseActiveProbe) {
			c.policer = true
		}
		if high {
			c.queued = uint8(min(uint32(c.queued)+1, 2))
		} else {
			c.queued = 0
		}
		if c.phase == phaseFastStart {
			guarded := c.startupGuard
			if c.baseRate == 0 || 4*uint64(bw) >= 5*uint64(c.baseRate) {
				c.baseRate = bw
				c.stallRounds = 0
			} else {
				c.stallRounds++
			}
			c.startupGuard = loss && !guarded && c.stallRounds == 0 &&
				c.roundLosses <= 2 && c.samples > 0 && c.elevated == 0 &&
				!c.isShortRTT() && in.srttUs > 0 &&
				in.srttUs <= c.minRTTUs+c.minRTTUs/10 &&
				in.caState != caLoss
			if (loss && !c.startupGuard) || c.stallRounds >= 4 ||
				((guarded || c.queued >= 2) && c.stallRounds > 0) {
				c.phase = phaseDrain
				c.phaseStartUs = uint32(in.nowUs)
				c.startupGuard = false
			}
		}
		if (high || c.roundLosses > 0) && 100*uint64(d) < 74*uint64(bw) &&
			(c.shrinkBW != 0 || !wasCapped) {
			if c.shrinkBW != 0 {
				bw = c.maxBW.reset(c.roundCnt, max(c.shrinkBW, d))
				c.savedCwnd = c.bdpPkts(in.mss)
				c.shrinkBW = 0
				shrunk = true
			} else {
				c.shrinkBW = d
				c.savedCwnd = min(c.savedCwnd, scaleQ8(rateToPkts(d, c.minRTTUs, in.mss), 640))
			}
		} else {
			c.shrinkBW = 0
		}
		if shrunk {
			c.cruise(uint32(in.nowUs), 4)
			c.flags &^= flagRestricted
			c.step = 0
		} else if c.phase == phaseActiveProbe &&
			(loss || c.shrinkBW != 0 ||
				(!wasCapped && c.queued >= 2 && 100*uint64(d) < 74*uint64(bw))) {
			c.cruise(uint32(in.nowUs), 4)
			c.flags |= flagRestricted
			if (high && c.shrinkBW != 0) || (c.queued >= 2 && c.roundLosses == 0) {
				c.targetRate = min(bw, d)
			} else {
				c.targetRate = bw
			}
			c.step = 0
		} else if c.shrinkBW == 0 {
			if (c.flags&flagRestricted) != 0 && in.caState == caRecovery && c.waitRounds > 3 {
				c.waitRounds = 3
			}
			c.flags &^= flagRestricted
		}
	}
	c.samples = 0
	c.elevated = 0
	c.roundDelivered = 0
	c.roundLosses = 0
	c.roundBWHi = 0
}

func (c *coreState) measure(in *ackIn) uint32 {
	var d uint32
	r := c.minRTTUs
	limited := in.isAppLimited || in.isRwndLimited

	c.flags &^= flagRoundStart
	if in.ackedSacked > 0 && int32(in.priorDelivered-c.nextRTTDelivered) >= 0 {
		c.finishRound(in)
		c.flags |= flagRoundStart
		c.nextRTTDelivered = in.delivered
	}
	if !limited && (c.phase == phaseRefRTT || (c.flags&flagRestore) != 0 ||
		(!in.isCwndLimited && c.phase == phaseFastStart &&
			max(uint64(in.packetsInFlight)+uint64(in.ackedSacked), uint64(in.rsDelivered)) < uint64(in.cwnd/4))) {
		limited = true
	}
	if limited {
		c.flags |= flagLimited
	}
	if in.rsRTTUs > 0 && r > 0 {
		if c.samples == 255 {
			c.samples >>= 1
			c.elevated >>= 1
		}
		c.samples++
		if uint32(in.rsRTTUs) > r+max(5000, r/20*3) {
			c.elevated++
		}
	}
	c.roundDelivered = uint16(min(uint64(c.roundDelivered)+uint64(in.ackedSacked), uint64(u16Max)))
	if in.rsLosses > 0 {
		c.roundLosses = uint16(min(uint32(c.roundLosses)+uint32(in.rsLosses), u16Max))
	}
	if in.rsIntervalUs > 0 && in.rsDelivered > 0 {
		bw := c.maxBW.get()
		d = c.sampleBW64(in, safeMSS(in.mss), bw)
		if d > c.roundBWHi {
			c.roundBWHi = d
		}
		if d > 0 && !limited && c.baseRate == 0 && c.phase == phaseFastStart {
			c.baseRate = d
		}
		if (!limited && c.phase != phaseRefRTT) || d > bw {
			c.maxBW.runningMax(bwWinRounds, c.roundCnt, d)
		}
	}
	return d
}

func (c *coreState) refillGain(in *ackIn, bdp uint32) uint32 {
	r := c.minRTTUs
	if in.caState != caRecovery || c.shrinkBW != 0 || c.queued != 0 ||
		in.isAppLimited || in.isRwndLimited || in.ackedSacked == 0 ||
		in.rsRTTUs <= 0 || r == 0 {
		return 0
	}
	flat := uint32(in.rsRTTUs) <= r+r/20
	if flat && c.phase == phaseFastStart {
		return startupRefillGain
	}
	if flat && c.lossy >= 2 {
		return 320
	}
	if c.phase != phaseActiveProbe || c.lossy == 0 || c.policer ||
		(c.flags&(flagRestricted|flagDraining)) != 0 ||
		100*uint32(c.roundLosses) > bdp || in.srttUs == 0 ||
		in.srttUs > r+r/10 ||
		uint32(in.rsRTTUs) > r+max(5000, r/20*3) {
		return 0
	}
	if flat {
		return 320 // 1.25x
	}
	return 282 // 1.10x
}

func (c *coreState) advance(p *params, in *ackIn, d uint32) {
	now := uint32(in.nowUs)
	ms := nowMs(in.nowUs)
	age := ms - c.minRTTStampMs
	elapsed := now - c.phaseStartUs
	r := c.minRTTUs
	bw := c.maxBW.get()
	bdp := c.bdpPkts(in.mss)
	blocked := in.isAppLimited || in.isRwndLimited
	loss := in.caState >= caCWR || in.rsLosses > 0
	severe := c.severeCongestion(in)

	if loss {
		c.step = 0
		if severe && c.phase != phaseRefRTT {
			c.candidates = 0
			c.flags &^= flagMeasure
		}
		if in.caState == caCWR && c.phase == phaseFastStart {
			c.phase = phaseDrain
			c.phaseStartUs = now
			elapsed = 0
			c.flags |= flagRestricted
			c.targetRate = 0
		}
	}
	if c.phase == phaseRefRTT {
		timeout := max(1000*uint64(p.probeRTTDurationMs), 3*uint64(max(in.srttUs, r)))
		abort := in.caState == caCWR || in.caState == caLoss
		done := (c.flags&flagRefRTTDrained) != 0 && (c.flags&flagMeasure) == 0
		if abort || blocked || done || uint64(elapsed) >= timeout {
			if age >= p.probeRTTIntervalMs {
				c.flags |= flagRetry
				c.minRTTStampMs = ms - p.probeRTTIntervalMs
			}
			if in.caState != caCWR {
				c.flags |= flagRestore
			}
			c.flags &^= flagMeasure
			c.nextRTTDelivered = in.delivered
			c.samples = 0
			c.elevated = 0
			c.roundDelivered = 0
			c.roundLosses = 0
			c.roundBWHi = 0
			c.cruise(now, 1)
		} else if (c.flags&flagRefRTTDrained) == 0 && in.packetsInFlight <= minCwndPkts {
			c.flags |= flagRefRTTDrained
			c.armMeasurement(in.delivered)
		}
		return
	}
	if c.phase == phaseFastStart || r == 0 || bw == 0 {
		return
	}
	if c.phase == phaseDrain || (c.flags&flagDraining) != 0 {
		if in.packetsInFlight <= bdp || uint64(elapsed) >= 2*uint64(r) {
			rounds := uint8(4)
			if c.step > 0 {
				rounds = 1
			}
			c.cruise(now, rounds)
			if !severe && in.packetsInFlight <= bdp {
				c.armMeasurement(in.delivered)
			} else if in.packetsInFlight > bdp {
				c.flags |= flagRestricted
				if c.shrinkBW != 0 && d > 0 {
					c.targetRate = min(bw, d)
				} else {
					c.targetRate = bw
				}
			}
		}
		return
	}
	if (c.flags&(flagProbeActive|flagSkim)) == 0 && !blocked && (c.flags&flagIdleRestart) == 0 {
		if age >= p.probeRTTIntervalMs && (c.flags&flagSkimDone) == 0 && (c.flags&flagRestricted) == 0 {
			c.flags &^= flagWait
			c.flags |= flagSkim | flagSkimDone
			c.phaseStartUs = now
			return
		}
		if uint64(age) >= 2*uint64(p.probeRTTIntervalMs) && in.caState != caCWR && in.caState != caLoss {
			c.phase = phaseRefRTT
			c.flags &^= flagCycle | flagMeasure
			c.phaseStartUs = now
			c.savedCwnd = max(in.cwnd, bdp)
			return
		}
	}
	if (c.flags & flagRestricted) != 0 {
		if !severe && (c.flags&flagMeasure) == 0 && c.lowFlightTarget(in, bdp) {
			c.armMeasurement(in.delivered)
		}
		return
	}
	if (c.flags & flagSkim) != 0 {
		if severe || blocked {
			c.cruise(now, 1)
		} else if elapsed >= r {
			c.cruise(now, 1)
			if c.lowFlightTarget(in, bdp) {
				c.armMeasurement(in.delivered)
			}
		}
		return
	}
	if c.recoveryProbe && (c.flags&flagProbeActive) != 0 && (c.flags&flagIdleRestart) == 0 {
		if in.caState == caRecovery && in.rsLosses <= 0 && !severe && !blocked && elapsed < r {
			return
		}
		c.cruise(now, 4)
		return
	}
	if loss || blocked || (c.flags&flagIdleRestart) != 0 {
		c.step = 0
		if (c.flags & flagIdleRestart) != 0 {
			c.cruise(now, 1)
			c.flags &^= flagIdleRestart
			c.armMeasurement(in.delivered)
			return
		}
		if blocked || (c.flags&flagProbeActive) != 0 || in.caState != caRecovery {
			wasProbing := (c.flags & flagProbeActive) != 0
			c.cruise(now, 1)
			if !wasProbing && !severe && (c.flags&flagMeasure) == 0 && c.lowFlightTarget(in, bdp) {
				c.armMeasurement(in.delivered)
			}
			return
		}
		if !severe && (c.flags&flagMeasure) == 0 && c.lowFlightTarget(in, bdp) {
			c.armMeasurement(in.delivered)
		}
	}
	if (c.flags&flagWait) != 0 && (c.flags&flagProbeActive) == 0 &&
		in.caState == caRecovery && !severe && in.rsLosses <= 0 &&
		!c.policer && uint64(elapsed) >= uint64(c.waitRounds)*uint64(r) && d > 0 &&
		c.refillGain(in, bdp) == 0 &&
		(in.cwnd < bdp || (d < bw && (in.srttUs == 0 || in.srttUs <= r+(r>>1)))) {
		c.flags &^= flagWait
		c.flags |= flagProbeActive
		c.recoveryProbe = true
		c.phaseStartUs = now
		c.baseRate = bw
		c.probeDelivered = in.delivered
		return
	}
	if in.caState >= caCWR && (c.flags&flagProbeActive) == 0 {
		return
	}
	if (c.flags & flagProbeActive) != 0 {
		goal := scaleQ8(c.baseRate, c.probeGain(p))
		confirmed := uint64(elapsed) <= 2*uint64(r) &&
			int32(in.priorDelivered-c.probeDelivered) >= 0 &&
			d > c.baseRate && 5*uint64(d-c.baseRate) >= 4*uint64(goal-c.baseRate)
		if confirmed {
			c.flags |= flagProbeOK
		}
		if elapsed < r || (uint64(elapsed) < 2*uint64(r) && (c.flags&flagProbeOK) == 0 &&
			in.packetsInFlight < rateToPkts(goal, r, in.mss)) {
			return
		}
		if (c.flags&flagProbeOK) != 0 && c.queued == 0 {
			c.step = uint8(min(uint32(c.step)+1, 2))
		} else {
			c.step = 0
		}
		if c.step > 0 {
			c.policer = false
		}
		c.flags &^= flagProbeActive | flagProbeOK
		if in.packetsInFlight <= bdp || (c.queued >= 2 && 100*uint64(d) >= 99*uint64(c.baseRate)) {
			rapid := c.step > 0 && confirmed && c.roundLosses == 0 &&
				!c.isShortRTT() && in.caState == caOpen &&
				in.rsRTTUs > 0 && uint32(in.rsRTTUs) <= r+r/20
			var rounds uint8
			switch {
			case rapid:
				rounds = 0
			case c.step > 0:
				rounds = 1
			default:
				rounds = 4
			}
			c.cruise(now, rounds)
			if !rapid && in.packetsInFlight <= bdp {
				c.armMeasurement(in.delivered)
			}
			return
		}
		c.flags |= flagDraining
		c.phaseStartUs = now
		return
	}
	if uint64(elapsed) >= uint64(c.waitRounds)*uint64(r) && d > 0 {
		c.flags &^= flagWait
		c.flags |= flagProbeActive
		c.phaseStartUs = now
		c.baseRate = bw
		c.probeDelivered = in.delivered
	}
}

func (c *coreState) onAck(p *params, in *ackIn, out *ackOut) {
	cwnd := in.cwnd
	pace := in.currentPacingRate
	recovery := in.caState >= caCWR

	c.observeRTT(in, nowMs(in.nowUs))
	d := c.measure(in)
	c.advance(p, in, d)

	bw := c.maxBW.get()
	bdp := c.bdpPkts(in.mss)
	gain := c.pacingGainQ8(p)
	refill := c.refillGain(in, bdp)
	target := scaleQ8(bdp, c.cwndGainQ8(p))
	restored := (c.flags & flagRestore) != 0
	if restored {
		cwnd = min(max(c.savedCwnd, bdp), target)
		c.flags &^= flagRestore
	}
	if c.phase == phaseRefRTT {
		cwnd = minCwndPkts
	} else if recovery {
		flight := uint32(min(uint64(in.packetsInFlight)+uint64(in.ackedSacked), uint64(u32Max)))
		if !restored {
			cwnd = max(flight, min(cwnd, in.ssthresh))
		}
		if (c.flags&flagProbeActive) != 0 && in.caState == caRecovery && !c.severeCongestion(in) {
			cwnd = max(cwnd, min(target, scaleQ8(bdp, 333)))
		}
		if in.caState == caCWR {
			cwnd = min(cwnd, c.ssthresh(p, in.cwnd, in.mss, in.srttUs, in.caState))
		}
		if refill > 0 {
			cwnd = max(cwnd, min(target, scaleQ8(bdp, 384)))
		}
		if c.isShortRTT() && bw > 0 {
			cwnd = min(cwnd, scaleQ8(bdp, 384))
		}
	} else {
		grown := uint32(min(uint64(cwnd)+uint64(in.ackedSacked), uint64(u32Max)))
		if c.phase == phaseFastStart {
			if bw == 0 || c.baseRate == 0 {
				cwnd = grown
			} else {
				cwnd = max(cwnd, min(grown, target))
			}
		} else if bw > 0 {
			cwnd = min(grown, max(target, minCwndPkts+4))
		}
		c.flags &^= flagEpisodeCut
	}
	if bw > 0 {
		base := bw
		if (c.flags & flagProbeActive) != 0 {
			base = c.baseRate
		}
		if (c.flags & flagRestricted) != 0 {
			if c.targetRate == 0 {
				c.targetRate = max(1, uint32((9*uint64(bw))/10))
			}
			base = min(base, c.targetRate)
		}
		if refill > 0 {
			base = bw
			if c.phase == phaseFastStart {
				gain = min(p.startupGain, refill)
			} else {
				gain = refill
			}
		} else if recovery {
			capGain := gainUnit
			if (c.flags & flagProbeActive) != 0 {
				capGain = 294
			}
			gain = min(gain, capGain)
		}
		if (c.flags & flagRestricted) == 0 {
			c.targetRate = scaleQ8(base, gain)
		}
		if c.phase == phaseActiveProbe && (c.flags&flagRestricted) != 0 && base < bw {
			c.rateCapped = 2
		}
		pace = bwToRateBps(base, gain, in.maxPacingRate)
		if (c.flags&flagProbeActive) != 0 && bdp < minCwndPkts+4 && c.minRTTUs > 0 {
			minPace := cwndToRateBps(max(cwnd, minCwndPkts+2), in.mss, c.minRTTUs, gain, in.maxPacingRate)
			pace = max(pace, minPace)
		}
		if c.phase == phaseFastStart && !recovery && !c.startupGuard {
			pace = max(pace, in.currentPacingRate)
		}
	}
	if in.maxPacingRate > 0 && pace > in.maxPacingRate {
		pace = in.maxPacingRate
	}
	out.pacingRate = max(pace, 1)
	if (c.flags&flagProbeActive) != 0 && c.minRTTUs > 50000 {
		cwnd = min(cwnd, bdp+max(64, rateToPkts(bw, 24000, in.mss)))
	}
	if c.policer && c.isShortRTT() {
		cwnd = min(cwnd, scaleQ8(bdp, 384))
	}
	out.cwnd = max(cwnd, minCwndPkts)
	if in.cwndClamp > 0 && out.cwnd > in.cwndClamp {
		out.cwnd = in.cwndClamp
	}
	if c.phase == phaseActiveProbe && bw > 0 && out.cwnd < bdp {
		c.rateCapped = 2
	}
	c.caStatePrev = in.caState
}

func (c *coreState) ssthresh(_ *params, cwnd, mss, srtt uint32, state caState) uint32 {
	if state == caCWR || (c.minRTTUs > 0 && srtt > c.minRTTUs+c.minRTTUs/6) {
		if (c.flags&flagEpisodeCut) == 0 || (c.shrinkBW == 0 && cwnd > c.savedCwnd) {
			c.savedCwnd = cwnd
			c.flags |= flagEpisodeCut
		}
		cut := uint32((9 * uint64(c.savedCwnd)) / 10)
		if state != caCWR && c.shrinkBW == 0 && c.maxBW.get() > 0 {
			floorRTT := c.minRTTUs
			if srtt > c.minRTTUs {
				floorRTT = min(srtt, c.minRTTUs+(c.minRTTUs>>1))
			}
			floor := rateToPkts(c.maxBW.get(), floorRTT, mss)
			cut = max(cut, min(cwnd, floor))
		}
		return max(minCwndPkts, cut)
	}
	if c.shrinkBW == 0 && ((c.flags&flagEpisodeCut) == 0 || cwnd > c.savedCwnd) {
		c.savedCwnd = cwnd
	}
	return max(minCwndPkts, cwnd)
}

func (c *coreState) onStateChange(state caState, cwnd uint32) {
	if state >= caCWR && c.caStatePrev < caCWR {
		c.savedCwnd = cwnd
	}
	if state == caLoss {
		c.flags |= flagRestore
	}
	if state < caCWR {
		c.flags &^= flagEpisodeCut
	}
	c.caStatePrev = state
}

func (c *coreState) onTxStart(limited bool, maxPacingRate, oldPace uint64) uint64 {
	bw := c.maxBW.get()
	if limited && c.phase == phaseActiveProbe && bw > 0 {
		c.flags |= flagIdleRestart
		return bwToRateBps(bw, gainUnit, maxPacingRate)
	}
	return oldPace
}

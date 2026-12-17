// Package cubo implements the Cubo v0.2.2 rate-and-delay congestion control for QUIC.
//
// core.go is a Go port of the fixed-point engine in libcubo v0.2.2 (src/cubo_core.c):
//   - rates are stored in units of 64 bytes/second;
//   - gains are Q8 fixed point (256 == 1.0x);
//   - state transitions, thresholds, knee-seeking cruise lock, timely RTT
//     calibration / iso-throughput micro-skim, and differentiated loss /
//     contesting dynamics match libcubo v0.2.2.
//
// The QUIC specific glue (packet-timed delivery sampling, pacing, loss episodes)
// lives in sender.go, pacer.go, and sampler.go.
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

	fastGain         = uint32(709) // ~2.77x fast pipe opening
	probeGain        = uint32(340) // ~1.33x continuous active probing
	skimDrainGain    = uint32(246) // ~0.961x iso-throughput queue skim & RTT check
	gentleReliefGain = uint32(244) // ~0.953x subtle relief on bloated queue
	refRTTGain       = uint32(192) // 0.75x lightweight min_rtt refresh

	defaultPlateauRounds = uint32(2)
	maxPlateauRounds     = uint32(31)
	bwWinRounds          = uint32(8)
	fastFlatRounds       = uint8(2)
	refRTTIntervalMs     = uint32(15000)
	refRTTDurationMs     = uint32(120)
	timelyRTTCheckMs     = uint32(2500)
	defaultHoldDelayPct  = uint32(225)
	defaultFlatLossPct   = uint32(1)
	defaultCongLossPct   = uint32(10)
	lowQueueFloorUs      = uint32(1500)
	infiniteSsthresh     = uint32(0x7fffffff)

	flatLossCooldownMs = uint32(1000)
	plateauHoldMs      = uint32(1000)
	shortRTTUs         = uint32(2000)
	shortRTTLossCapPct = uint32(103)
	maxProbeStepIndex  = 2
	probeStepsLen      = 3
	fallbackMSS        = uint32(1200)
)

var probeSteps = [probeStepsLen]uint32{2, 4, 8}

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
)

type flatLossState uint8

const (
	flatLossIdle flatLossState = iota
	flatLossSkipPartial
	flatLossMeasure
	flatLossCooldown
	flatLossPlateau
	flatLossReprobe
	flatLossShortHold
)

// params mirrors struct cubo_params.
type params struct {
	startupGain, probeGain   uint32
	flatLossPct, congLossPct uint32
	holdDelayPct             uint32
	probeRTTIntervalMs       uint32
	probeRTTDurationMs       uint32
	plateauRounds            uint32
}

func defaultParams() params {
	return params{
		startupGain:        fastGain,
		probeGain:          probeGain,
		flatLossPct:        defaultFlatLossPct,
		congLossPct:        defaultCongLossPct,
		holdDelayPct:       defaultHoldDelayPct,
		probeRTTIntervalMs: refRTTIntervalMs,
		probeRTTDurationMs: refRTTDurationMs,
		plateauRounds:      defaultPlateauRounds,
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
	m.s[2], m.s[1], m.s[0] = val, val, val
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
	if val.v >= m.s[0].v || t-m.s[2].t > win {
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

// coreState mirrors struct cubo_state in libcubo v0.2.2, keeping union members
// isolated in dedicated fields since userspace Go has no 88-byte icsk_ca_priv cap.
type coreState struct {
	maxBW          minmax
	targetRate     uint32
	roundBWHi      uint32
	fastBaseBW     uint32
	probeDelivered uint32
	preDipRate     uint32

	minRTTUs      uint32
	minRTTStampMs uint32
	lastRTTUs     uint32
	refRTTMinUs   uint32
	prevSRTTUs    uint32

	nextRTTDelivered  uint32
	roundCnt          uint32
	savedCwnd         uint32
	refRTTDoneMs      uint32
	flatLossUntilMs   uint32
	probeDoneMs       uint32
	safeRate          uint32
	flatLossBaseline  uint32
	plateauPacingRate uint32
	plateauRate       uint32

	extraAckedPkts uint32
	roundDelivered uint32
	roundLosses    uint32

	hasRTT, roundStart, idleRestart, episodeCut, recoveringDip bool
	refArmed, refDrained, refAborted, hasFlatLoss, contesting  bool
	rttVerified, probeActive, probeWait, holdProbe             bool
	cruiseLock, skimActive                                     bool

	phase            phase
	caStatePrev      caState
	probeStep        uint32
	probeRounds      uint8
	cleanRounds      uint8
	stallRounds      uint8
	skimRounds       uint8
	flatLoss         flatLossState
	plateauRounds    uint8
	plateauBackoff   uint8
	shortBackoff     uint8
	shortClean       uint8
	routeShiftRounds uint8
}

// ackIn mirrors struct cubo_ack_in.
type ackIn struct {
	nowUs, maxPacingRate, currentPacingRate uint64

	delivered, priorDelivered, rsDelivered uint32
	rsDeliveredBytes                       uint64 // bytes covered by rsDelivered; 0 => rsDelivered*mss
	rsIntervalUs, rsRTTUs, rsLosses        int32
	ackedSacked, srttUs, mss               uint32
	cwnd, cwndClamp, ssthresh              uint32
	packetsInFlight                        uint32

	caState                                    caState
	isAppLimited, isCwndLimited, isRwndLimited bool
}

type ackOut struct {
	pacingRate uint64
	cwnd       uint32
}

func (in *ackIn) deliveredBytes(mss uint32) uint64 {
	if in.rsDeliveredBytes > 0 {
		return in.rsDeliveredBytes
	}
	return uint64(in.rsDelivered) * uint64(mss)
}

func nowMs(nowUs uint64) uint32 {
	ms := uint32(nowUs / usecPerMs)
	if ms == 0 {
		return 1
	}
	return ms
}

func deadlineMs(now, delta uint32) uint32 {
	d := now + delta
	if d == 0 {
		return 1
	}
	return d
}

func safeMSS(mss uint32) uint32 {
	if mss > 0 {
		return mss
	}
	return fallbackMSS
}

func clamp[T uint32 | uint64](v, lo, hi T) T { return min(max(v, lo), hi) }

func satU16(v uint32) uint32 { return min(v, u16Max) }

func scaleGain(v uint64, gain uint64) uint64 {
	if gain > 0 && v > u64Max/gain {
		return (v >> gainShift) * gain
	}
	return (v * gain) >> gainShift
}

func bwToRateBps(bw64, gainQ8 uint32, maxPacingRate uint64) uint64 {
	rate := scaleGain(uint64(bw64)<<bwShift, uint64(gainQ8))
	if maxPacingRate > 0 && rate > maxPacingRate {
		rate = maxPacingRate
	}
	return rate
}

func cwndToRateBps(cwnd, mss, rttUs, gainQ8 uint32, maxPacingRate uint64) uint64 {
	bytes := uint64(cwnd) * uint64(safeMSS(mss))
	denom := usecPerMs
	if rttUs > 0 {
		denom = uint64(rttUs)
	}
	var base uint64
	if bytes <= u64Max/usecPerSec {
		base = bytes * usecPerSec / denom
	} else {
		base = bytes / denom * usecPerSec
	}
	rate := scaleGain(base, uint64(gainQ8))
	if maxPacingRate > 0 && rate > maxPacingRate {
		rate = maxPacingRate
	}
	return rate
}

func rateToPkts(rate64, rttUs, mss uint32) uint32 {
	if rate64 == 0 || rttUs == 0 {
		return minCwndPackets
	}
	sm := uint64(safeMSS(mss))
	bps := uint64(rate64) << bwShift
	var bytes uint64
	if bps <= u64Max/uint64(rttUs) {
		bytes = bps * uint64(rttUs) / usecPerSec
	} else {
		bytes = bps / usecPerSec * uint64(rttUs)
	}
	pkts := (bytes + sm - 1) / sm
	if pkts < 2 {
		return 2
	}
	return uint32(min(pkts, uint64(u32Max)))
}

func (c *coreState) maxSaneBW64(in *ackIn) uint32 {
	rtt := in.srttUs
	if c.hasRTT && c.minRTTUs > 0 {
		rtt = c.minRTTUs
	}
	if rtt == 0 {
		return u32Max
	}
	flight := max(in.cwnd, in.packetsInFlight, minCwndPackets)
	bytes := uint64(flight+4) * uint64(safeMSS(in.mss))
	var base uint64
	if bytes <= u64Max/usecPerSec {
		base = bytes * usecPerSec / uint64(rtt)
	} else {
		base = bytes / uint64(rtt) * usecPerSec
	}
	capBps := scaleGain(base, 384)
	if in.maxPacingRate > 0 && capBps > in.maxPacingRate {
		capBps = in.maxPacingRate
	}
	return uint32(min((capBps>>bwShift)+1, uint64(u32Max)))
}

func (c *coreState) bwBps() uint64 { return uint64(c.maxBW.get()) << bwShift }

func (c *coreState) bdpPkts(mss uint32) uint32 {
	bw := c.maxBW.get()
	if bw == 0 || c.minRTTUs == 0 {
		return minCwndPackets
	}
	return rateToPkts(bw, c.minRTTUs, mss)
}

func (c *coreState) lowQueueThreshUs() uint32 {
	floor := lowQueueFloorUs
	if c.minRTTUs < 2000 {
		floor = max(c.minRTTUs>>1, 350)
	}
	return c.minRTTUs + max(c.minRTTUs>>2, floor)
}

func (c *coreState) isDelayFlat(srttUs uint32) bool {
	if !c.hasRTT || c.minRTTUs == 0 || srttUs == 0 {
		return true
	}
	thresh := c.lowQueueThreshUs()
	if srttUs <= thresh {
		return true
	}
	// EWMA srtt lags after a drained burst; trust the instantaneous RTT.
	return c.phase == phaseActiveProbe && c.lastRTTUs > 0 && c.lastRTTUs <= thresh &&
		c.prevSRTTUs > 0 && srttUs <= c.prevSRTTUs
}

func (c *coreState) isAckQueued(in *ackIn) bool {
	if !c.isDelayFlat(in.srttUs) {
		return true
	}
	return c.hasRTT && c.minRTTUs > 0 && in.rsRTTUs > 0 && uint32(in.rsRTTUs) > c.lowQueueThreshUs()
}

func (c *coreState) isDelayElevated(p *params, srttUs uint32) bool {
	if p.holdDelayPct == 0 || !c.hasRTT || c.minRTTUs == 0 || srttUs <= c.minRTTUs {
		return false
	}
	pct := uint64(c.minRTTUs) * uint64(p.holdDelayPct) / 100
	extra := max(uint32(2000), c.minRTTUs>>1)
	if c.minRTTUs < 2000 {
		extra = max(uint32(600), c.minRTTUs>>1)
	}
	return uint64(srttUs) > max(pct, uint64(c.minRTTUs+extra))
}

func (c *coreState) isShortRTT() bool { return c.minRTTUs > 0 && c.minRTTUs <= shortRTTUs }

func (c *coreState) cancelProbe() {
	if c.probeActive {
		c.targetRate = c.safeRate
		c.probeActive, c.holdProbe, c.probeWait = false, false, false
		if c.phase == phaseActiveProbe && c.flatLoss == flatLossIdle {
			c.probeDoneMs = 0
		}
		c.probeStep = 0
	}
}

func (c *coreState) clearFlatLossTrial() {
	if c.flatLoss != flatLossIdle && c.phase != phaseRefRTT && !c.probeActive {
		c.probeDoneMs = 0
		c.probeWait = false
	}
	c.flatLoss = flatLossIdle
	c.plateauRounds = 0
	c.plateauBackoff = 0
	c.shortBackoff = 0
	c.shortClean = 0
	c.recoveringDip = false
}

func (c *coreState) roundLossBp() uint32 {
	total := c.roundDelivered + c.roundLosses
	if total == 0 {
		return 0
	}
	return c.roundLosses * 10000 / total
}

func (c *coreState) finishFlatLossRound(in *ackIn) {
	if in.caState == caCWR {
		return
	}
	if c.flatLoss == flatLossSkipPartial {
		c.flatLossBaseline = max(c.flatLossBaseline, c.roundLossBp())
		c.flatLoss = flatLossMeasure
		return
	}
	if c.flatLoss != flatLossMeasure || c.roundDelivered == 0 || in.isAppLimited {
		return
	}
	lossBp := c.roundLossBp()
	baseline := c.flatLossBaseline
	c.clearFlatLossTrial()
	if lossBp == 0 {
		// If baseline loss was significant (>= 1.5%) and a 1-2% dip completely
		// eliminated loss, we were hugging a sharp policer/buffer cliff: keep
		// the clean post-dip rate instead of oscillating back into drops.
		if baseline < 150 {
			c.targetRate = c.preDipRate
		}
	} else if uint64(lossBp)*4 > uint64(baseline)*3 {
		// No 25% relative improvement: resume the pre-trial rate.
		c.targetRate = c.preDipRate
		c.flatLoss = flatLossCooldown
		c.flatLossUntilMs = deadlineMs(nowMs(in.nowUs), flatLossCooldownMs)
	}
}

func (c *coreState) calcPlateauPacingRate(pct uint32) uint32 {
	return uint32(min(uint64(u32Max), uint64(c.plateauRate)*uint64(pct)/100))
}

func (c *coreState) holdPlateau(now uint32) {
	c.targetRate = c.calcPlateauPacingRate(101)
	c.flatLoss = flatLossPlateau
	c.flatLossUntilMs = deadlineMs(now, plateauHoldMs<<c.plateauBackoff)
}

func (c *coreState) recheckPlateau(in *ackIn) {
	rate := c.roundBWHi
	now := nowMs(in.nowUs)
	expired := int32(now-c.flatLossUntilMs) >= 0

	if in.caState == caCWR || in.rsRTTUs <= 0 {
		return
	}
	if !in.isAppLimited && rate > 0 && uint64(rate)*100 < uint64(c.plateauRate)*97 {
		c.targetRate = c.calcPlateauPacingRate(101)
		c.clearFlatLossTrial()
		return
	}
	// Even the 1% headroom can reveal that a hard policer has opened up.
	if !in.isAppLimited && c.roundLosses == 0 && uint64(rate)*200 >= uint64(c.plateauRate)*201 {
		c.targetRate = rate
		c.clearFlatLossTrial()
		c.hasFlatLoss = false
		c.probeStep = 0
		return
	}
	if c.flatLoss == flatLossReprobe {
		if expired || c.roundLosses > 0 || in.isAppLimited {
			if !in.isAppLimited && c.plateauBackoff < 3 {
				c.plateauBackoff++
			}
			c.holdPlateau(now)
		}
	} else if expired && !in.isAppLimited && in.caState != caLoss {
		c.targetRate = c.calcPlateauPacingRate(103)
		c.flatLoss = flatLossReprobe
		c.flatLossUntilMs = deadlineMs(now, 2*max(in.srttUs/1000, 1))
	}
}

func (c *coreState) startShortLossHold(in *ackIn, bw uint32) {
	rttMs := max(c.minRTTUs/1000, 1)
	holdMs := max((2*rttMs)<<c.shortBackoff, uint32(20)<<c.shortBackoff)
	anchor := bw
	if c.roundBWHi > 0 && c.roundBWHi < bw {
		anchor = max(c.roundBWHi, uint32(uint64(bw)*97/100))
	}
	c.cancelProbe()
	if c.targetRate > 0 {
		c.targetRate = min(c.targetRate, anchor)
	} else {
		c.targetRate = anchor
	}
	c.flatLoss = flatLossShortHold
	c.plateauRounds = 0
	c.shortClean = 0
	c.cleanRounds = 0
	c.recoveringDip = false
	c.flatLossUntilMs = deadlineMs(nowMs(in.nowUs), holdMs)
	if c.shortBackoff < 3 {
		c.shortBackoff++
	}
	c.probeStep = 0
}

func (c *coreState) finishShortLossRound(in *ackIn) {
	// Let the rate follow a shrinking pipe even during the hold.
	if c.roundLosses > 0 && c.roundBWHi > 0 {
		c.targetRate = min(c.targetRate, c.maxBW.get())
	}
	// Skip the partial round that triggered the hold.
	if c.shortClean == 0 || c.roundLosses > 0 || c.roundDelivered == 0 || in.isAppLimited {
		c.shortClean = 1
		return
	}
	if c.shortClean < 3 {
		c.shortClean++
	}
	if c.shortClean == 3 && in.caState < caCWR && int32(nowMs(in.nowUs)-c.flatLossUntilMs) >= 0 {
		c.flatLoss = flatLossIdle
		if c.phase != phaseRefRTT {
			c.probeDoneMs = 0
			c.probeWait = false
		}
		c.hasFlatLoss = false
	}
}

func (c *coreState) checkDeliveryPlateau(p *params, in *ackIn) {
	rounds := defaultPlateauRounds
	if p.plateauRounds != 0 {
		rounds = clamp(p.plateauRounds, 2, maxPlateauRounds)
	}
	rate := c.roundBWHi
	pacing := in.currentPacingRate >> bwShift

	if c.flatLoss == flatLossShortHold {
		c.finishShortLossRound(in)
		return
	}
	if c.flatLoss >= flatLossPlateau {
		c.recheckPlateau(in)
		return
	}

	// Only count rounds where an upward probe sent materially more than the
	// pipe delivered, with loss and no evidence of queue growth. Allow
	// evaluation during recoveringDip so consecutive flat-loss rounds can
	// accumulate and lock onto a policer plateau.
	if c.probeActive || c.contesting || c.stallRounds > 0 || in.isAppLimited ||
		in.caState == caCWR || in.caState == caLoss || in.rsRTTUs <= 0 ||
		c.isAckQueued(in) || c.roundLosses == 0 || rate == 0 ||
		pacing < uint64(rate)*103/100 {
		c.plateauRounds = 0
		return
	}
	if c.plateauRounds == 0 ||
		uint64(rate)*100 < uint64(c.plateauRate)*99 ||
		uint64(rate)*100 > uint64(c.plateauRate)*101 {
		c.plateauRate = rate
		c.plateauPacingRate = uint32(min(pacing, uint64(u32Max)))
		c.plateauRounds = 1
		return
	}
	if uint32(c.plateauRounds) < rounds {
		c.plateauRounds++
	}
	if uint32(c.plateauRounds) < rounds ||
		(pacing*100 < uint64(c.plateauPacingRate)*103 &&
			!(c.isShortRTT() && pacing >= uint64(rate)*uint64(shortRTTLossCapPct)/100)) {
		return
	}
	rate = max(rate, c.plateauRate)
	c.clearFlatLossTrial()
	c.plateauRate = rate
	c.holdPlateau(nowMs(in.nowUs))
}

func (c *coreState) enterActiveProbe(initRate uint32) {
	bw := c.maxBW.get()
	c.cancelProbe()
	c.clearFlatLossTrial()
	c.phase = phaseActiveProbe
	if initRate > 0 {
		c.targetRate = initRate
	} else {
		c.targetRate = bw
	}
	c.probeDoneMs = 0
	c.probeWait = false
	c.lastRTTUs = 0
	c.prevSRTTUs = 0
	c.roundBWHi = 0
	c.cleanRounds = 0
	c.stallRounds = 0
	c.probeRounds = 0
	c.cruiseLock = false
	c.skimActive = false
	c.skimRounds = 0
	c.routeShiftRounds = 0
	c.contesting = false
}

func (c *coreState) resetContractedBW(newBW64, mss uint32) uint32 {
	cur := c.maxBW.reset(c.roundCnt, newBW64)
	c.cancelProbe()
	c.probeStep = 0
	c.targetRate = cur
	c.clearFlatLossTrial()
	c.cleanRounds = 0
	c.stallRounds = 0
	c.probeRounds = 0
	c.cruiseLock = false
	c.skimActive = false
	c.skimRounds = 0
	c.hasFlatLoss = false
	c.contesting = false

	// Cap savedCwnd so undoCwnd cannot resurrect a pre-collapse giant window.
	newBDP := c.bdpPkts(mss)
	if capSaved := newBDP + max(newBDP>>2, 4); c.savedCwnd > capSaved {
		c.savedCwnd = max(minCwndPackets, capSaved)
	}
	return cur
}

func (c *coreState) updateAckAggregation(in *ackIn) {
	bw := c.maxBW.get()
	short := c.isShortRTT()
	if bw == 0 || in.ackedSacked <= 1 || in.rsIntervalUs <= 0 ||
		in.isAppLimited || in.isRwndLimited || short {
		if c.extraAckedPkts > 0 && (short || c.roundStart) {
			if short {
				c.extraAckedPkts = 0
			} else {
				c.extraAckedPkts = (c.extraAckedPkts * 3) >> 2
			}
		}
		return
	}
	bdp := c.bdpPkts(in.mss)
	expected := max(bdp/8, 2)
	if in.ackedSacked > expected {
		burst := min(in.ackedSacked-expected, bdp>>1, u16Max)
		if burst > c.extraAckedPkts {
			c.extraAckedPkts = burst
		} else {
			c.extraAckedPkts = (c.extraAckedPkts*7 + burst) >> 3
		}
	} else if c.roundStart {
		c.extraAckedPkts = (c.extraAckedPkts * 3) >> 2
	}
}

func (c *coreState) onActiveProbeRound(p *params, in *ackIn, mss uint32, curBW *uint32) bool {
	heavy := c.roundLosses >= 2 && c.roundLosses*100 >= max(c.roundDelivered, 1)*3

	if c.probeRounds < 3 {
		c.probeRounds++
	}
	c.checkDeliveryPlateau(p, in)
	if c.flatLoss == flatLossSkipPartial || c.flatLoss == flatLossMeasure {
		c.finishFlatLossRound(in)
	}
	if c.flatLoss < flatLossCooldown {
		if !heavy {
			if c.cleanRounds < 15 {
				c.cleanRounds++
			}
			if c.cleanRounds >= 8 && !c.isDelayElevated(p, in.srttUs) && c.isDelayFlat(in.srttUs) {
				c.contesting = false
			}
		} else {
			c.cleanRounds = 0
		}
		if c.roundLosses > 0 && c.isDelayFlat(in.srttUs) {
			c.hasFlatLoss = true
		} else if c.roundLosses == 0 && c.cleanRounds >= 2 {
			c.hasFlatLoss = false
		}
	}

	// Detect sustained non-app-limited bottleneck shrink.
	if in.isRwndLimited {
		c.stallRounds = 0
		return false
	}
	if in.isAppLimited || c.roundBWHi == 0 || *curBW == 0 || c.contesting {
		return false
	}
	bdp34 := (c.bdpPkts(mss) * 3) >> 2
	pipeLoaded := in.cwnd >= bdp34 &&
		(in.isCwndLimited || in.packetsInFlight >= bdp34 || c.roundLosses > 0) &&
		(!c.isShortRTT() || c.roundLosses > 0)
	if !pipeLoaded || c.roundBWHi >= (*curBW*3)>>2 {
		c.stallRounds = 0
		return false
	}
	if c.stallRounds < 3 {
		c.stallRounds++
	}
	if c.stallRounds >= 3 || (c.stallRounds >= 2 && c.isAckQueued(in)) {
		*curBW = c.resetContractedBW(c.roundBWHi, mss)
		return true
	}
	return false
}

func (c *coreState) sampleBW64(in *ackIn, mss, curBW uint32) uint32 {
	bytes := in.deliveredBytes(mss)
	eff := uint32(in.rsIntervalUs)

	// Filter sub-RTT ACK compression spikes.
	if c.hasRTT && c.minRTTUs > 0 {
		floor := c.minRTTUs
		if c.isShortRTT() && in.rsRTTUs > int32(floor) {
			floor = min(uint32(in.rsRTTUs), c.minRTTUs+(c.minRTTUs>>1))
		}
		if eff < floor {
			eff = floor
		}
	}
	bytes = min(bytes, u64Max/bwUsecNum)
	sample := bytes * bwUsecNum / uint64(eff)
	if sample == 0 && bytes > 0 {
		sample = 1
	}
	sample = min(sample, uint64(u32Max))

	if c.isShortRTT() {
		sample = min(sample, uint64(c.maxSaneBW64(in)))
		if in.isRwndLimited && curBW > 0 && sample > uint64(curBW) {
			sample = uint64(curBW)
		}
		if c.phase == phaseActiveProbe && in.currentPacingRate > 0 {
			paceCap := (((in.currentPacingRate >> bwShift) + 1) * 276) >> gainShift
			if sample > paceCap && paceCap > 0 {
				sample = paceCap
			}
		}
	}
	return uint32(sample)
}

// updateMeasurements updates packet-timed rounds, delivery rate samples and
// detects sudden bottleneck contraction.
func (c *coreState) updateMeasurements(p *params, in *ackIn) bool {
	mss := safeMSS(in.mss)
	curBW := c.maxBW.get()
	contracted := false

	c.roundStart = false
	if int32(in.priorDelivered-c.nextRTTDelivered) >= 0 {
		c.nextRTTDelivered = in.delivered
		c.roundCnt++
		c.roundStart = true
		if c.phase == phaseActiveProbe {
			contracted = c.onActiveProbeRound(p, in, mss, &curBW)
		}
		if c.phase != phaseFastStart {
			c.roundBWHi, c.roundDelivered, c.roundLosses = 0, 0, 0
		}
	}

	if in.ackedSacked > 0 {
		c.roundDelivered = satU16(c.roundDelivered + min(in.ackedSacked, u16Max))
	}
	if in.rsLosses > 0 {
		c.roundLosses = satU16(c.roundLosses + uint32(in.rsLosses))
	}
	c.updateAckAggregation(in)

	if in.rsDelivered == 0 || in.rsIntervalUs <= 0 {
		return contracted
	}
	sample := c.sampleBW64(in, mss, curBW)
	if !in.isAppLimited && sample > c.roundBWHi {
		c.roundBWHi = sample
	}

	// Immediate contraction reset on genuine sudden link collapse.
	if c.phase >= phaseActiveProbe && c.probeRounds >= 3 && !in.isAppLimited &&
		curBW > 0 && c.isAckQueued(in) && sample < curBW>>1 &&
		((in.rsLosses >= 8 && uint32(in.rsLosses)*2 >= in.rsDelivered) ||
			(c.roundLosses >= 8 && c.roundDelivered >= 20 && c.roundLosses*2 >= c.roundDelivered)) {
		c.resetContractedBW(sample, mss)
		return true
	}

	if !in.isAppLimited || sample >= curBW {
		prev := curBW
		newMax := c.maxBW.runningMax(bwWinRounds, c.roundCnt, sample)
		// Keep the legacy recovery path for lossy and contested flows, and
		// adopt proven lossless unqueued delivery gains immediately.
		if c.phase == phaseActiveProbe && !c.probeActive && c.flatLoss == flatLossIdle &&
			(c.targetRate == 0 || c.contesting || c.hasFlatLoss || (newMax > prev && !c.isAckQueued(in) && in.rsLosses == 0)) &&
			newMax > c.targetRate && in.caState < caCWR {
			c.targetRate = newMax
			if newMax > prev && c.isDelayFlat(in.srttUs) && c.cleanRounds < 15 {
				c.cleanRounds++
			}
		}
	}
	return contracted
}

func (c *coreState) updateMinRTT(p *params, in *ackIn, now uint32) {
	srtt := in.srttUs
	bdp := c.bdpPkts(in.mss)
	watchdogExpired := false
	timelyDue := false

	if c.hasRTT {
		interval := p.probeRTTIntervalMs
		age := int32(now - c.minRTTStampMs)
		// Late-joiner anti-lock-in.
		if !c.rttVerified && (c.hasFlatLoss || c.contesting) {
			interval = min(interval, timelyRTTCheckMs)
		}
		watchdogExpired = age >= int32(interval)
		timelyDue = age >= int32(min(interval, timelyRTTCheckMs))
	}

	if in.rsRTTUs > 0 {
		rtt := uint32(in.rsRTTUs)
		if !c.hasRTT || rtt < c.minRTTUs {
			c.minRTTUs, c.minRTTStampMs = rtt, now
			c.routeShiftRounds, c.skimActive, c.skimRounds = 0, false, 0
			c.hasRTT = true
			return
		}

		// Opportunistic zero-cost piggyback refresh when flight naturally
		// dips below ~87.5% BDP or RTT sits right on the propagation floor.
		if c.phase != phaseRefRTT && c.flatLoss == flatLossIdle &&
			c.roundLosses == 0 && in.rsLosses == 0 && !c.contesting {
			nearFloor := rtt <= c.minRTTUs+max(c.minRTTUs>>4, 1000)
			underloadedPipe := bdp >= minCwndPackets &&
				(in.isAppLimited || c.skimActive) &&
				in.packetsInFlight <= (bdp*7)>>3

			if (nearFloor && (timelyDue || watchdogExpired)) || (underloadedPipe && timelyDue) {
				c.minRTTUs, c.minRTTStampMs = rtt, now
				c.routeShiftRounds, c.skimActive, c.skimRounds = 0, false, 0
				c.rttVerified = true
				return
			}
		}

		// Event-driven upward route-shift detector.
		if c.roundStart && c.phase == phaseActiveProbe &&
			!c.probeActive && !c.contesting &&
			c.roundLosses == 0 && srtt > 0 && !c.isDelayFlat(srtt) {
			var diff uint32
			if rtt > srtt {
				diff = rtt - srtt
			} else {
				diff = srtt - rtt
			}
			if diff <= max(srtt>>4, 500) {
				if c.routeShiftRounds < 3 {
					c.routeShiftRounds++
				}
			} else {
				c.routeShiftRounds = 0
			}
		}
	} else if !c.hasRTT && srtt > 0 {
		c.minRTTUs, c.minRTTStampMs, c.hasRTT = srtt, now, true
		return
	}

	// Timely iso-throughput micro-skim or in-place upward baseline shift calibration.
	if c.phase == phaseActiveProbe && !c.skimActive &&
		!c.contesting && !c.probeActive &&
		c.flatLoss == flatLossIdle && in.caState < caCWR &&
		!c.isDelayFlat(srtt) && !watchdogExpired {
		hasSelfQueue := bdp >= minCwndPackets &&
			in.packetsInFlight > bdp+max(bdp>>2, 4) &&
			uint64(in.packetsInFlight)*uint64(c.minRTTUs) >
				uint64(bdp)*uint64(srtt)+uint64(max(bdp>>3, 2))*uint64(c.minRTTUs)

		if hasSelfQueue && (timelyDue || c.routeShiftRounds >= 3) {
			c.skimActive = true
			c.skimRounds = 0
		} else if !hasSelfQueue && timelyDue && c.routeShiftRounds >= 3 &&
			in.rsRTTUs > 0 && c.roundLosses == 0 && in.rsLosses == 0 {
			c.minRTTUs = uint32(in.rsRTTUs)
			c.minRTTStampMs = now
			c.routeShiftRounds = 0
			c.rttVerified = true
			return
		}
	}

	if c.skimActive {
		hasSelfQueue := bdp >= minCwndPackets && in.packetsInFlight > bdp+max(bdp>>3, 4)
		if c.contesting || in.caState >= caCWR || !hasSelfQueue || c.isDelayFlat(srtt) {
			if (c.isDelayFlat(srtt) || (!hasSelfQueue && c.routeShiftRounds >= 3)) &&
				in.rsRTTUs > 0 && !c.contesting && in.caState < caCWR {
				c.minRTTUs = uint32(in.rsRTTUs)
				c.minRTTStampMs = now
				c.rttVerified = true
			}
			c.skimActive, c.skimRounds, c.routeShiftRounds = false, 0, 0
		} else if c.roundStart {
			if c.skimRounds == 0 {
				c.skimRounds = 1
			} else {
				c.skimActive, c.skimRounds, c.routeShiftRounds = false, 0, 0
			}
		}
	}

	// Watchdog fallback (default 15s).
	if watchdogExpired && c.phase == phaseActiveProbe && c.flatLoss == flatLossIdle &&
		in.caState < caCWR && !c.idleRestart &&
		(!c.isDelayFlat(srtt) || !c.rttVerified) {
		c.savedCwnd = in.cwnd
		c.cancelProbe()
		c.skimActive, c.skimRounds, c.cruiseLock = false, 0, false
		c.phase = phaseRefRTT
		c.refArmed, c.refDrained, c.refAborted = false, false, false
		c.refRTTDoneMs = deadlineMs(now, 1000)
		c.refRTTMinUs = 0
	}
}

func (c *coreState) checkFastStartDone(p *params, in *ackIn) {
	if c.phase != phaseFastStart {
		return
	}
	curBW := c.maxBW.get()

	// Explicit ECN / CWR during FAST_START must exit exponential ramp immediately.
	if in.caState == caCWR && curBW > 0 {
		keep := 100 - min(p.congLossPct, 50)
		initRate := curBW
		if c.isAckQueued(in) {
			initRate = uint32(uint64(curBW) * uint64(keep) / 100)
		}
		c.roundDelivered, c.roundLosses = 0, 0
		c.enterActiveProbe(initRate)
		c.episodeCut = true
		return
	}

	// Immediate mid-round exit on sub-2ms paths on burst overflow / queue.
	if !c.roundStart {
		if c.isShortRTT() && curBW > 0 && c.roundCnt >= 2 &&
			((in.rsLosses > 0 && (c.roundLosses >= 4 || c.isAckQueued(in))) ||
				(c.roundCnt >= 4 && c.isAckQueued(in) && in.rsRTTUs > int32(c.minRTTUs*2))) {
			initRate := curBW
			if in.rsLosses > 0 && c.isAckQueued(in) {
				keep := 100 - min(p.congLossPct, 50)
				initRate = uint32(uint64(curBW) * uint64(keep) / 100)
			}
			c.roundDelivered, c.roundLosses = 0, 0
			c.enterActiveProbe(initRate)
		}
		return
	}

	deliv := max(c.roundDelivered, 1)
	heavyQueuedLoss := (c.roundLosses >= 4 && c.roundLosses*100 >= deliv*5 && !c.isDelayFlat(in.srttUs)) ||
		(c.isAckQueued(in) && c.roundLosses >= 8 && c.roundLosses*100 >= deliv*15) ||
		(c.isShortRTT() && c.roundCnt >= 3 && c.roundLosses >= 8 && c.roundLosses*100 >= deliv*10)

	severeQueue := c.roundCnt >= 4 && c.hasRTT && c.minRTTUs > 0 &&
		uint64(in.srttUs) > (uint64(c.minRTTUs)*9)>>2 &&
		in.srttUs-c.minRTTUs > 35000

	plateau := false
	if curBW > 0 && !in.isAppLimited {
		thresh := (uint64(c.fastBaseBW) * 5) >> 2
		if uint64(curBW) >= thresh {
			c.fastBaseBW = curBW
			c.stallRounds = 0
		} else {
			if c.stallRounds < 3 {
				c.stallRounds++
			}
			if c.stallRounds >= 3 || (c.stallRounds >= fastFlatRounds && !c.isDelayFlat(in.srttUs)) {
				plateau = true
			}
		}
	}
	c.roundDelivered, c.roundLosses = 0, 0

	if plateau || heavyQueuedLoss || severeQueue {
		initRate := curBW
		if heavyQueuedLoss && curBW > 0 && c.isAckQueued(in) {
			keep := 100 - min(p.congLossPct, 50)
			initRate = uint32(uint64(curBW) * uint64(keep) / 100)
		}
		c.enterActiveProbe(initRate)
	}
}

func (c *coreState) resetRefRTTState() {
	c.phase = phaseActiveProbe
	c.refArmed, c.refDrained = false, false
	c.lastRTTUs = 0
	c.prevSRTTUs = 0
	if c.flatLoss == flatLossIdle {
		c.probeDoneMs = 0
		c.probeWait = false
	}
}

func (c *coreState) runRefRTT(p *params, in *ackIn, now uint32, cwnd *uint32) {
	bdp := c.bdpPkts(in.mss)
	target := max(minCwndPackets, bdp>>1)

	if in.packetsInFlight <= target {
		c.refDrained = true
	}
	if c.refDrained && in.rsRTTUs > 0 {
		rtt := uint32(in.rsRTTUs)
		if c.refRTTMinUs == 0 || rtt < c.refRTTMinUs {
			c.refRTTMinUs = rtt
		}
	}
	if !c.refArmed {
		timedOut := int32(now-c.refRTTDoneMs) >= 0
		if c.refDrained || timedOut {
			rttMs := uint32(10)
			if in.srttUs > 0 {
				rttMs = (in.srttUs + 999) / 1000
			}
			c.refRTTDoneMs = deadlineMs(now, max(p.probeRTTDurationMs, rttMs))
			c.refArmed = true
		}
		*cwnd = max(target, min(*cwnd, in.packetsInFlight+in.ackedSacked))
		return
	}
	if int32(now-c.refRTTDoneMs) >= 0 {
		if c.refDrained && c.refRTTMinUs > 0 {
			c.minRTTUs = c.refRTTMinUs
			c.hasRTT = true
		} else if in.rsRTTUs > 0 && uint32(in.rsRTTUs) < c.minRTTUs {
			c.minRTTUs = uint32(in.rsRTTUs)
		}
		c.minRTTStampMs = now
		c.rttVerified = true
		c.resetRefRTTState()
		*cwnd = max(*cwnd, c.savedCwnd)
	} else {
		*cwnd = target
	}
}

// runBandwidthProbe advances targetRate while data is actively flowing.
func (c *coreState) runBandwidthProbe(p *params, in *ackIn, feedbackOK, hold bool) {
	step := c.probeStep
	now := nowMs(in.nowUs)
	rttMs := max(in.srttUs/1000, 1)
	curBW := c.maxBW.get()

	var expired bool
	if c.probeActive {
		expired = int32(now-c.probeDoneMs) >= 0
	} else {
		expired = !c.probeWait || int32(now-c.probeDoneMs) >= 0
	}

	if c.probeActive {
		if !expired && feedbackOK && !in.isAppLimited && in.rsRTTUs > 0 &&
			in.rsDelivered > 0 && in.rsIntervalUs > 0 &&
			int32(in.priorDelivered-c.probeDelivered) >= 0 {
			sample := c.sampleBW64(in, safeMSS(in.mss), curBW)
			validated := min(sample, c.targetRate)
			if validated > c.safeRate && uint64(validated-c.safeRate)*2 >= uint64(c.targetRate-c.safeRate) {
				c.cancelProbe()
				c.targetRate = validated
				c.shortBackoff = 0
				c.cruiseLock = false
				if hold {
					c.probeDoneMs = deadlineMs(now, 2*rttMs)
					c.probeWait = true
				} else {
					c.probeStep = min(step+1, maxProbeStepIndex)
				}
				return
			}
		}

		// Knee-seeking cruise lock: upward probe hit rising queue delay without
		// losses while not squeezed by a competing neighbor.
		if !feedbackOK && in.rsLosses == 0 && !in.isAppLimited &&
			!c.contesting && c.probeRounds >= 2 && curBW > 0 && c.isAckQueued(in) {
			latestBW := c.roundBWHi
			if in.rsDelivered > 0 && in.rsIntervalUs > 0 {
				latestBW = c.sampleBW64(in, safeMSS(in.mss), curBW)
			}
			if latestBW > 0 && uint64(latestBW)*100 < uint64(curBW)*92 &&
				in.srttUs > c.prevSRTTUs && c.prevSRTTUs > 0 {
				c.cancelProbe()
				c.contesting = true
				c.cruiseLock = false
				return
			}
			c.cancelProbe()
			c.targetRate = curBW
			c.cruiseLock = true
			return
		}

		if expired || !feedbackOK || in.isAppLimited {
			c.cancelProbe()
			mult := uint32(1)
			if hold {
				mult = 8
			}
			c.probeDoneMs = deadlineMs(now, mult*rttMs)
			c.probeWait = true
		}
		return
	}

	if feedbackOK && !in.isAppLimited && in.rsRTTUs > 0 && expired {
		g := probeSteps[step]
		if hold {
			g = 2
		}
		pg := max(p.probeGain, gainUnit+1)
		gain := min(g, uint32(((uint64(pg-gainUnit)*100)+255)>>gainShift))
		cand := uint64(c.targetRate) + max(uint64(c.targetRate)*uint64(gain)/100, 1)
		if in.maxPacingRate > 0 {
			cand = min(cand, in.maxPacingRate>>bwShift)
		}
		cand = min(cand, uint64(u32Max))
		if cand <= uint64(c.targetRate) {
			return
		}
		// Keep each probe in flight for at most two RTTs; samples must start
		// at or after the delivery watermark.
		c.safeRate = c.targetRate
		c.targetRate = uint32(cand)
		c.probeDelivered = in.delivered
		c.plateauRounds = 0
		c.probeDoneMs = deadlineMs(now, 2*rttMs)
		c.probeActive = true
		c.probeWait = true
		if hold {
			c.holdProbe = true
		}
	}
}

func (c *coreState) advanceActiveProbe(p *params, in *ackIn) {
	curBW := c.maxBW.get()
	bdp := c.bdpPkts(in.mss)
	acked := in.ackedSacked

	if c.targetRate == 0 && curBW > 0 {
		c.targetRate = curBW
	}
	if c.targetRate == 0 {
		return
	}

	if in.caState == caCWR {
		// Treat an explicit congestion signal as a congestion episode.
		c.cancelProbe()
		c.cruiseLock = false
		c.skimActive = false
		if !c.episodeCut || c.flatLoss != flatLossIdle {
			anchor := c.targetRate
			if c.recoveringDip {
				anchor = c.preDipRate
			}
			keep := 100 - min(p.congLossPct, 70)
			c.targetRate = uint32(max(uint64(1), uint64(anchor)*uint64(keep)/100))
			c.clearFlatLossTrial()
			c.episodeCut = true
			c.probeStep = 0
		}
		return
	}

	delayFlat := !c.isAckQueued(in)

	if c.isShortRTT() && delayFlat && curBW > 0 && c.flatLoss < flatLossPlateau &&
		(in.rsLosses > 0 || in.caState == caRecovery) {
		if c.flatLoss != flatLossShortHold {
			c.startShortLossHold(in, curBW)
		}
		return
	}
	if c.recoveringDip || c.flatLoss >= flatLossPlateau {
		return
	}

	// Pause probing while the link is shrinking or recovering.
	if c.stallRounds > 0 || in.caState >= caRecovery {
		c.cancelProbe()
	}
	if c.stallRounds > 0 {
		return
	}

	activeFlow := !in.isAppLimited || in.isCwndLimited || in.packetsInFlight >= max(bdp>>1, 2)
	delayElevated := c.isDelayElevated(p, in.srttUs)

	// Permit a small measurement while elevated delay has stopped rising.
	stableHold := in.caState == caOpen && c.cleanRounds >= 3 && c.roundLosses == 0 &&
		in.rsLosses == 0 && in.srttUs <= c.prevSRTTUs && in.rsRTTUs > 0 &&
		uint32(in.rsRTTUs) <= in.srttUs

	if c.probeActive {
		hold := c.holdProbe
		fb := delayFlat && in.rsLosses == 0
		if hold {
			fb = stableHold
		}
		c.runBandwidthProbe(p, in, fb, hold)
		return
	}
	if !activeFlow || acked == 0 {
		return
	}

	// Detect competing neighbor flow stuffing the router queue.
	if c.probeRounds >= 2 && c.prevSRTTUs > 0 {
		heavyClimb := delayElevated &&
			in.rsRTTUs > int32(in.srttUs) &&
			in.srttUs > max(c.minRTTUs<<1, c.minRTTUs+1500) &&
			in.srttUs > c.prevSRTTUs+max(c.minRTTUs>>3, 1000)

		externalPush := !delayFlat &&
			(c.cruiseLock || c.skimActive || c.targetRate <= curBW) &&
			((in.rsRTTUs > int32(in.srttUs) &&
				in.srttUs > c.prevSRTTUs+max(c.minRTTUs>>4, 500)) ||
				(in.srttUs > c.prevSRTTUs && c.roundBWHi > 0 && curBW > 0 &&
					uint64(c.roundBWHi)*100 < uint64(curBW)*92))

		if heavyClimb || externalPush {
			c.contesting = true
			c.cruiseLock = false
			c.skimActive = false
			c.skimRounds = 0
		}
	}

	// Buffer-full knee cruise lock & passive sentinels (uncontested).
	if c.cruiseLock && !c.contesting {
		if curBW > 0 {
			c.targetRate = curBW
		}
		if delayFlat || c.roundBWHi > curBW+max(curBW>>6, 1) {
			c.cruiseLock = false
			c.probeStep = 0
			if delayFlat && in.caState < caCWR {
				c.runBandwidthProbe(p, in, in.rsLosses == 0, false)
			}
			return
		}
		if (delayElevated || c.cleanRounds >= 10) && stableHold && c.roundStart {
			c.runBandwidthProbe(p, in, true, true)
		} else if c.cleanRounds >= 12 && c.roundStart && in.rsLosses == 0 {
			c.cruiseLock = false
			c.probeStep = 0
			c.runBandwidthProbe(p, in, true, true)
		}
		return
	}

	// Smart steady-pressure hold (only when uncontested).
	if delayElevated && !c.contesting {
		if curBW > 0 && c.targetRate > curBW {
			c.targetRate = curBW
		}
		c.cruiseLock = true
		if stableHold && c.roundStart {
			c.runBandwidthProbe(p, in, true, true)
		}
		return
	}

	if delayFlat && in.caState < caCWR && c.flatLoss != flatLossCooldown &&
		!c.contesting && !c.hasFlatLoss {
		if !c.skimActive {
			c.runBandwidthProbe(p, in, in.rsLosses == 0, false)
		}
		return
	}

	// Self-inflicted standing queue below hold_delay_pct without throughput scaling.
	if !delayFlat && !c.contesting && !c.hasFlatLoss &&
		in.caState == caOpen && c.probeRounds >= 3 && curBW > 0 &&
		in.packetsInFlight > bdp+max(bdp/5, 6) &&
		c.roundBWHi > 0 && c.roundBWHi <= curBW {
		c.targetRate = curBW
		c.cruiseLock = true
		return
	}

	if in.caState >= caCWR && (!delayFlat || in.caState == caLoss) {
		return
	}

	gainDelta := uint32(16)
	if p.probeGain > gainUnit {
		gainDelta = p.probeGain - gainUnit
	}
	flightRef := max(in.cwnd, bdp, 4)
	var inc uint32

	if c.contesting && !delayFlat {
		// Contested standing queue: aggressive additive probing (+12 MSS/RTT)
		// with a ~4.7% multiplicative floor on fat pipes.
		base := c.minRTTUs
		if base == 0 {
			base = max(in.srttUs, 1000)
		}
		twelve := uint64(safeMSS(in.mss)) * bwUsecNum * 12 * uint64(acked) / uint64(base)
		inc = uint32(twelve / uint64(flightRef))
		num := (uint64(c.targetRate) * 12 * uint64(acked)) >> gainShift
		inc = max(inc, uint32(num/uint64(flightRef)))
	} else {
		if c.flatLoss == flatLossCooldown || (delayFlat && c.hasFlatLoss) {
			gainDelta = 6 // policer-friendly micro-probe (~+2.3% per RTT)
		}
		num := (uint64(c.targetRate) * uint64(gainDelta) * uint64(acked)) >> gainShift
		inc = uint32(num / uint64(flightRef))
	}
	if inc == 0 {
		inc = 1
	}

	next := min(uint64(c.targetRate)+uint64(inc), uint64(u32Max))
	if curBW == 0 {
		c.targetRate = uint32(next)
		return
	}

	var capRate uint64
	switch {
	case c.contesting:
		base := c.minRTTUs
		if base == 0 {
			base = 10000
		}
		room := uint64(safeMSS(in.mss)) * bwUsecNum * 24 / uint64(base)
		capRate = max((uint64(curBW)*346)>>gainShift, uint64(curBW)+room)
	case !delayFlat:
		capRate = (uint64(curBW) * uint64(p.probeGain)) >> gainShift
	case c.isShortRTT() && c.hasFlatLoss:
		capRate = uint64(curBW) * uint64(shortRTTLossCapPct) / 100
	default:
		capRate = max((uint64(curBW)*328)>>gainShift, uint64(c.targetRate))
	}
	c.targetRate = uint32(min(next, capRate, uint64(u32Max)))
}

func (c *coreState) computeTargetCwnd(in *ackIn) uint32 {
	bdp := c.bdpPkts(in.mss)
	rate := max(c.targetRate, c.maxBW.get())
	base := in.srttUs
	if c.hasRTT && c.minRTTUs > 0 {
		base = c.minRTTUs
	}
	eff := base
	if in.srttUs > base && base > 0 {
		mult := uint32(474)
		switch {
		case c.contesting && c.isShortRTT():
			mult = 576
		case c.contesting:
			mult = 1152
		case c.cruiseLock || c.skimActive:
			mult = 294 // ~1.15x base_rtt tight knee cushion
		case c.isShortRTT():
			mult = 358
		}
		eff = min(in.srttUs, uint32((uint64(base)*uint64(mult))>>gainShift))
	}
	pkts := rateToPkts(rate, eff, in.mss)
	head := pkts >> 3
	if c.contesting {
		head = (pkts * 3) >> 3
	}
	head = max(4, head) + c.extraAckedPkts
	return max(minCwndPackets, bdp, pkts+head)
}

func (c *coreState) updatePacingRate(p *params, in *ackIn, newCwnd uint32) uint64 {
	maxBW := c.maxBW.get()
	bdp := c.bdpPkts(in.mss)
	ref := in.srttUs
	if ref == 0 {
		if c.hasRTT {
			ref = c.minRTTUs
		} else {
			ref = uint32(usecPerMs)
		}
	}
	var rate uint64

	switch c.phase {
	case phaseFastStart:
		gain := p.startupGain
		if c.isShortRTT() && maxBW > 0 && (bdp >= 32 || !c.isDelayFlat(in.srttUs)) {
			gain = min(gain, 512)
		}
		bwRate := bwToRateBps(maxBW, gain, in.maxPacingRate)
		cwndRate := cwndToRateBps(newCwnd, in.mss, ref, gain, in.maxPacingRate)
		// Prevent unbacked cwnd growth from pushing pacing 10x past capacity.
		if maxBW > 0 && c.roundCnt >= 2 && bwRate > 0 {
			cwndRate = min(cwndRate, bwRate<<1)
		}
		rate = max(bwRate, cwndRate)
		if in.currentPacingRate > rate && (maxBW == 0 || c.roundCnt < 2) {
			rate = in.currentPacingRate
		}
	case phaseRefRTT:
		if maxBW > 0 {
			rate = bwToRateBps(maxBW, refRTTGain, in.maxPacingRate)
		} else {
			rate = cwndToRateBps(newCwnd, in.mss, ref, refRTTGain, in.maxPacingRate)
		}
	default:
		eff := c.targetRate
		if eff == 0 {
			eff = maxBW
		}
		gain := gainUnit
		switch {
		case c.stallRounds > 0 && !c.isDelayFlat(in.srttUs) && c.roundBWHi > 0:
			eff = c.roundBWHi
		case !c.contesting && !c.probeActive && in.caState == caOpen &&
			(c.skimActive ||
				(c.cruiseLock &&
					(in.srttUs > c.prevSRTTUs || in.rsRTTUs > int32(in.srttUs)) &&
					in.packetsInFlight > bdp+max(bdp>>2, 4) &&
					!c.isDelayFlat(in.srttUs))) &&
			(c.roundBWHi == 0 || uint64(c.roundBWHi) >= (uint64(maxBW)*243)>>8):
			gain = skimDrainGain
		case !c.contesting && !c.probeActive && in.caState == caOpen &&
			c.hasRTT && c.minRTTUs > 0 &&
			in.srttUs > c.minRTTUs<<1 && in.srttUs-c.minRTTUs > 20000 &&
			(c.roundBWHi == 0 || uint64(c.roundBWHi) >= (uint64(maxBW)*236)>>8):
			gain = gentleReliefGain
		case !c.contesting &&
			(c.probeRounds < 3 || in.srttUs > c.prevSRTTUs || in.rsRTTUs > int32(in.srttUs)) &&
			in.packetsInFlight > bdp+(bdp>>2)+4 && !c.isDelayFlat(in.srttUs) &&
			in.caState < caCWR && uint64(c.roundBWHi) >= (uint64(maxBW)*243)>>8:
			gain = 218 // drain residual FAST_START queue overshoot
		}
		if eff > 0 {
			rate = bwToRateBps(eff, gain, in.maxPacingRate)
		} else {
			rate = cwndToRateBps(newCwnd, in.mss, ref, p.probeGain, in.maxPacingRate)
		}
	}
	if in.maxPacingRate > 0 && rate > in.maxPacingRate {
		rate = in.maxPacingRate
	}
	return max(rate, 1)
}

// init resets the state and returns the initial pacing rate. srttUs may be 0
// when no RTT is known yet; rttHintUs is then used to derive the initial rate.
func (c *coreState) init(p *params, nowUs uint64, srttUs, rttHintUs, cwnd, mss uint32, maxPacingRate uint64) uint64 {
	*c = coreState{phase: phaseFastStart, minRTTStampMs: nowMs(nowUs), savedCwnd: cwnd}
	rtt := rttHintUs
	if srttUs > 0 {
		c.minRTTUs, c.hasRTT = srttUs, true
		rtt = srttUs
	}
	if rtt == 0 {
		rtt = uint32(usecPerMs)
	}
	return cwndToRateBps(max(cwnd, 2), mss, rtt, p.startupGain, maxPacingRate)
}

func (c *coreState) updateCwnd(p *params, in *ackIn, now uint32, contracted bool) uint32 {
	cwnd := in.cwnd
	acked := in.ackedSacked
	bdp := c.bdpPkts(in.mss)
	maxBW := c.maxBW.get()

	if in.caState == caLoss {
		if acked > 0 && cwnd < in.ssthresh {
			cwnd = min(cwnd+acked, in.ssthresh)
		}
		return cwnd
	}

	if in.caState == caRecovery || in.caState == caCWR {
		if c.phase == phaseFastStart {
			target := cwnd + acked
			if maxBW != 0 {
				target = uint32((uint64(bdp)*uint64(p.startupGain))>>gainShift) + 4
			}
			if cwnd >= target {
				return cwnd
			}
			if c.isDelayFlat(in.srttUs) {
				return min(cwnd+acked, target)
			}
			return min(target, max(cwnd, in.packetsInFlight+acked))
		}

		target := max(in.ssthresh, minCwndPackets)
		if in.ssthresh >= infiniteSsthresh {
			baseWin := cwnd
			if c.savedCwnd >= minCwndPackets {
				baseWin = c.savedCwnd
			}
			congKeep := 100 - min(p.congLossPct, 70)
			target = max(minCwndPackets, uint32(uint64(baseWin)*uint64(congKeep)/100))
		}
		queuedOrShrunk := contracted || c.isAckQueued(in)
		switch {
		case contracted:
			capW := max(bdp, minCwndPackets)
			target = min(target, capW)
			cwnd = min(cwnd, capW)
		case c.isShortRTT():
			// One BDP of flight plus burst room for retransmissions.
			target = min(target, bdp+max(bdp>>3, 4))
		case !queuedOrShrunk:
			target = max(target, c.computeTargetCwnd(in))
		}
		if cwnd > target && acked > 0 {
			gap := cwnd - target
			flight := max(in.packetsInFlight, 1)
			dec := max(1, uint32(uint64(acked)*uint64(gap)/uint64(flight)))
			if cwnd > target+dec {
				cwnd -= dec
			} else {
				cwnd = target
			}
		} else if !queuedOrShrunk && cwnd < target && acked > 0 {
			cwnd = min(cwnd+acked, target)
		}
		return cwnd
	}

	if c.phase == phaseRefRTT {
		c.runRefRTT(p, in, now, &cwnd)
		return cwnd
	}

	if c.phase == phaseFastStart {
		if acked == 0 {
			return cwnd
		}
		if maxBW > 0 && bdp > minCwndPackets && c.isDelayFlat(in.srttUs) && cwnd < bdp {
			cwnd = bdp
		}
		pipeActive := !in.isAppLimited || in.isCwndLimited || in.packetsInFlight >= cwnd>>1
		var target uint32
		if maxBW == 0 || (in.delivered <= 20 && pipeActive) {
			target = cwnd
			if pipeActive {
				target = cwnd + acked
			}
		} else {
			gain := p.startupGain
			if c.isShortRTT() && (bdp >= 32 || !c.isDelayFlat(in.srttUs)) {
				gain = min(gain, 512)
			}
			target = uint32((uint64(bdp)*uint64(gain))>>gainShift) + 4
		}
		if cwnd < target {
			cwnd = min(cwnd+acked, target)
		}
		return cwnd
	}

	// ACTIVE_PROBE: track targetRate's flight plus ACK aggregation headroom,
	// and self-heal to BDP if a tail-loss RTO reset cwnd on an unqueued pipe.
	target := c.computeTargetCwnd(in)
	if acked > 0 && maxBW > 0 && c.stallRounds == 0 && c.isDelayFlat(in.srttUs) && cwnd < bdp {
		cwnd = max(minCwndPackets, bdp)
	}
	if acked > 0 && (in.isCwndLimited ||
		(!in.isAppLimited && !in.isRwndLimited && in.packetsInFlight >= cwnd>>1)) {
		trimMargin := max(bdp>>1, 8)
		if c.cruiseLock || c.skimActive {
			trimMargin = max(bdp>>3, 4)
		}
		if cwnd < target {
			cwnd = min(cwnd+acked, target)
		} else if cwnd > target+trimMargin {
			cwnd -= min(acked, cwnd-target)
		}
	} else if in.isRwndLimited && cwnd > target {
		cwnd = target
	}
	return cwnd
}

func (c *coreState) onAck(p *params, in *ackIn, out *ackOut) {
	now := nowMs(in.nowUs)

	if c.roundCnt == 0 && c.nextRTTDelivered == 0 {
		c.nextRTTDelivered = in.delivered
	}
	if c.flatLoss != flatLossIdle && in.caState != caCWR &&
		(c.isAckQueued(in) || (c.flatLoss == flatLossCooldown && int32(now-c.flatLossUntilMs) >= 0)) {
		c.clearFlatLossTrial()
	}

	contracted := c.updateMeasurements(p, in)

	if c.refAborted {
		c.minRTTStampMs = now
		c.refAborted = false
	}
	if c.phase == phaseRefRTT && in.caState >= caCWR {
		c.resetRefRTTState()
		c.savedCwnd = in.cwnd
		c.minRTTStampMs = now
	}
	if c.phase == phaseActiveProbe && in.rsRTTUs > 0 {
		c.lastRTTUs = uint32(in.rsRTTUs)
	}

	c.updateMinRTT(p, in, now)

	if c.idleRestart && in.ackedSacked > 0 {
		c.idleRestart = false
	}
	c.checkFastStartDone(p, in)

	if c.phase == phaseActiveProbe {
		if !contracted {
			c.advanceActiveProbe(p, in)
		}
		if in.rsRTTUs > 0 {
			c.lastRTTUs = uint32(in.rsRTTUs)
		}
	}

	cwnd := c.updateCwnd(p, in, now, contracted)
	if in.cwndClamp > 0 {
		cwnd = clamp(cwnd, minCwndPackets, max(in.cwndClamp, minCwndPackets))
	} else {
		cwnd = max(cwnd, minCwndPackets)
	}

	c.caStatePrev = in.caState
	if in.caState < caCWR {
		c.episodeCut = false
	}
	out.cwnd = cwnd
	out.pacingRate = c.updatePacingRate(p, in, cwnd)
	if c.phase == phaseActiveProbe {
		c.prevSRTTUs = in.srttUs
	}
}

// ssthresh is called on entry to a loss/CWR episode. queued forces the
// congestion to be treated as queue-backed (e.g. ECN-CE marks or elevated latest RTT).
func (c *coreState) ssthresh(p *params, cwnd, mss, srttUs uint32, queued bool) uint32 {
	bdp := c.bdpPkts(mss)
	maxBW := c.maxBW.get()
	flatKeep := 100 - clamp(p.flatLossPct, 1, 2)
	congKeep := 100 - min(p.congLossPct, 70)
	delayFlat := !queued && c.hasRTT && c.minRTTUs > 0 && srttUs > 0 &&
		c.stallRounds == 0 && c.isDelayFlat(srttUs)

	if c.phase == phaseRefRTT {
		c.resetRefRTTState()
		c.savedCwnd = cwnd
		c.refAborted = true
	}
	if c.phase == phaseFastStart {
		if !queued && c.isDelayFlat(srttUs) {
			return max(minCwndPackets, cwnd, bdp)
		}
		return max(minCwndPackets, uint32(uint64(cwnd)*uint64(congKeep)/100))
	}
	if delayFlat && c.flatLoss != flatLossIdle {
		return max(minCwndPackets, cwnd)
	}
	if delayFlat && c.phase == phaseActiveProbe && c.isShortRTT() && maxBW > 0 {
		c.cancelProbe()
		if c.targetRate > 0 {
			c.targetRate = min(c.targetRate, maxBW)
		} else {
			c.targetRate = maxBW
		}
		return max(minCwndPackets, cwnd)
	}

	c.cancelProbe()
	if !c.episodeCut || (!delayFlat && c.flatLoss != flatLossIdle) {
		cur := c.targetRate
		if cur == 0 {
			cur = maxBW
		}
		c.probeStep = 0
		if delayFlat && c.phase == phaseActiveProbe {
			c.preDipRate = cur
			c.flatLossBaseline = c.roundLossBp()
			c.plateauRounds = 0
			c.targetRate = uint32(max(uint64(1), uint64(cur)*uint64(flatKeep)/100))
			c.flatLoss = flatLossSkipPartial
			c.recoveringDip, c.hasFlatLoss = true, true
			c.cleanRounds = 0
		} else if !delayFlat {
			anchor := cur
			if maxBW > 0 && maxBW < cur {
				anchor = maxBW
			}
			c.targetRate = uint32(uint64(anchor) * uint64(congKeep) / 100)
			c.clearFlatLossTrial()
			if c.probeRounds >= 2 && !c.isShortRTT() {
				c.contesting = true
			}
			c.cleanRounds = 0
		}
		c.episodeCut = true
	}
	if delayFlat {
		return max(minCwndPackets, cwnd)
	}

	// Avoid double cwnd cut when transitioning from an already-cut CWR episode
	// into Recovery within the same congestion window.
	baseCwnd := cwnd
	if c.episodeCut && c.caStatePrev >= caCWR && c.savedCwnd > cwnd {
		baseCwnd = c.savedCwnd
	}
	c.cruiseLock = false
	c.skimActive = false
	return max(minCwndPackets, uint32(uint64(baseCwnd)*uint64(congKeep)/100))
}

func (c *coreState) onStateChange(state caState, cwnd uint32) {
	if c.phase == phaseRefRTT && state >= caCWR {
		c.resetRefRTTState()
		c.savedCwnd = cwnd
		c.refAborted = true
	}
	switch {
	case state == caLoss:
		if c.caStatePrev < caCWR {
			c.savedCwnd = cwnd
		} else {
			c.savedCwnd = max(c.savedCwnd, cwnd)
		}
	case state == caRecovery || state == caCWR:
		if c.caStatePrev < caCWR {
			c.savedCwnd = cwnd
		}
	case state < caCWR:
		c.episodeCut = false
	}
	c.caStatePrev = state
}

// onTxStart handles transmission restarting after an application-limited
// period and returns the pacing rate to use.
func (c *coreState) onTxStart(p *params, isAppLimited bool, maxPacingRate, currentPacingRate uint64) uint64 {
	if !isAppLimited {
		return currentPacingRate
	}
	c.cancelProbe()
	c.idleRestart = true
	bw := c.maxBW.get()
	if c.phase == phaseFastStart {
		var startup uint64
		if bw > 0 {
			startup = bwToRateBps(bw, p.startupGain, maxPacingRate)
		}
		return max(currentPacingRate, startup)
	}
	rate := c.targetRate
	if rate == 0 {
		rate = bw
	}
	if rate > 0 {
		return bwToRateBps(rate, gainUnit, maxPacingRate)
	}
	return currentPacingRate
}

func (c *coreState) undoCwnd(cwnd, priorCwnd uint32) uint32 {
	c.cancelProbe()
	if c.recoveringDip {
		c.targetRate = max(c.targetRate, c.preDipRate)
		c.clearFlatLossTrial()
	} else if bw := c.maxBW.get(); bw > c.targetRate {
		c.targetRate = bw
	}
	// Only trust savedCwnd up to 2x priorCwnd when priorCwnd is valid,
	// preventing stale ancient savedCwnd resurrection.
	restored := max(cwnd, priorCwnd)
	if c.savedCwnd > restored {
		if priorCwnd == 0 || c.savedCwnd <= priorCwnd<<1 {
			restored = c.savedCwnd
		}
	}
	return restored
}

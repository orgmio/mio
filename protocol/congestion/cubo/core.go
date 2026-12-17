// Package cubo adapts libcubo v0.2.4 (0206ff5) to QUIC.
// Rates use 64 bytes/s units and gains use Q8 fixed point.
// Unlike upstream state 7, loss probing retains the computed window and
// stops when delay rises, ECN arrives or the recovery episode ends.
package cubo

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

// coreState mirrors struct cubo_state in libcubo, keeping union members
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
	ecnInRecovery                           bool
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
	if !contracted && c.canProbeLoss(in) {
		c.cruiseLock, c.skimActive = false, false
		best := c.maxBW.get()
		gain := min(p.probeGain, gainUnit+gainUnit/8)
		out.pacingRate = max(out.pacingRate, bwToRateBps(best, gain, in.maxPacingRate))
	}
	if c.phase == phaseActiveProbe {
		c.prevSRTTUs = in.srttUs
	}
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

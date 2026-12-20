// Package cubo implements the Cubo delivery-rate controller for QUIC.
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
	phaseDrain
)

type coreState struct {
	maxBW                                                           minmax
	targetRate, roundBWHi, fastBaseBW, safeRate                     uint32
	minRTTUs, minRTTStampMs, candidateUs                            uint32
	roundCnt, nextRTTDelivered, savedCwnd                           uint32
	probeDelivered, measureDelivered, shrinkBW                      uint32
	phaseStartUs                                                    uint64
	roundDelivered, roundLosses, samples, elevated                  uint32
	phase                                                           phase
	caStatePrev                                                     caState
	step, stallRounds, queued, candidates, waitRounds, lossy        uint32
	startupGuard, hasRTT, idleRestart, episodeCut, limited, restore bool
	probeActive, probeOK, draining, restricted, policer             bool
	measuring, skim, skimDone, refDrained                           bool
	roundStart, wait, retry, roundSevere, recoveryProbe             bool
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
	c.observeRTT(in)
	d := c.measure(in)
	c.advance(p, in, d)
	out.cwnd = c.updateCwnd(p, in)
	out.pacingRate = c.pace(p, in, out.cwnd)
	c.caStatePrev = in.caState
	if in.caState < caCWR {
		c.episodeCut = false
	}
}

func (c *coreState) onStateChange(state caState, cwnd uint32) {
	if state >= caCWR && c.caStatePrev < caCWR {
		c.savedCwnd = cwnd
	}
	if state == caLoss {
		c.restore = true
	}
	if state < caCWR {
		c.episodeCut = false
	}
	c.caStatePrev = state
}

func (c *coreState) onTxStart(_ *params, limited bool, cap, current uint64) uint64 {
	if limited && c.phase == phaseActiveProbe && c.maxBW.get() != 0 {
		c.idleRestart = true
		return bwToRateBps(c.maxBW.get(), gainUnit, cap)
	}
	return current
}

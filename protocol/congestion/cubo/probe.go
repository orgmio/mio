package cubo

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
		} else if c.minRTTUs < 80000 || in.caState != caOpen || c.roundLosses != 0 || c.isAckQueued(in) {
			g = min(g, 8)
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
			gainDelta = 6
			// A shallow rate dip failed to reduce loss. Scale the retry by RTT
			// to avoid slow WAN recovery, capped at 9.4% per round.
			if c.flatLoss == flatLossCooldown && delayFlat && in.caState < caLoss && !in.ecnInRecovery {
				gainDelta = clamp(c.minRTTUs/5000, 6, 24)
			}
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

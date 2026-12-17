package cubo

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

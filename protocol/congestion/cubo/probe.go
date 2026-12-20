package cubo

func (c *coreState) probeGain(p *params) uint32 {
	if c.policer {
		return min(p.probeGain, 269)
	}
	return min(p.probeGain, [...]uint32{333, 358, 384}[c.step])
}

func (c *coreState) cruise(now uint64, rounds uint32) {
	c.phase = phaseActiveProbe
	c.probeActive, c.probeOK, c.draining, c.skim, c.refDrained = false, false, false, false, false
	c.wait = true
	c.recoveryProbe = false
	c.phaseStartUs, c.waitRounds = now, rounds
	c.targetRate = c.maxBW.get()
}

func (c *coreState) afterDrain(now uint64) {
	rounds := uint32(4)
	if c.step > 0 {
		rounds = 1
	}
	c.cruise(now, rounds)
}

func (c *coreState) advance(p *params, in *ackIn, d uint32) {
	now := in.nowUs
	age := nowMs(now) - c.minRTTStampMs
	elapsed := now - c.phaseStartUs
	r, bw := uint64(c.minRTTUs), c.maxBW.get()
	bdp := c.bdpPkts(in.mss)
	blocked := in.isAppLimited || in.isRwndLimited
	loss := in.caState >= caCWR || in.rsLosses > 0 || in.ecnInRecovery
	severe := c.severeCongestion(in)
	if loss {
		c.step = 0
		if severe && c.phase != phaseRefRTT {
			c.candidates, c.measuring = 0, false
		}
		if in.caState == caCWR && c.phase == phaseFastStart {
			c.phase = phaseDrain
			c.phaseStartUs = now
			elapsed = 0
			c.restricted = true
			c.targetRate = 0
		}
	}
	if c.phase == phaseRefRTT {
		c.runRefRTT(p, in, blocked)
		return
	}
	if r == 0 || bw == 0 || c.phase == phaseFastStart {
		return
	}
	if c.phase == phaseDrain || c.draining {
		if in.packetsInFlight <= bdp || elapsed >= 2*r {
			c.afterDrain(now)
			if !severe && in.packetsInFlight <= bdp {
				c.armMeasurement(in.delivered)
			} else if in.packetsInFlight > bdp {
				c.restricted = true
				if c.shrinkBW > 0 && d > 0 {
					c.targetRate = min(bw, d)
				}
			}
		}
		return
	}
	if !(c.probeActive || c.skim) && !blocked && !c.idleRestart {
		if age >= p.probeRTTIntervalMs && !c.skimDone && !c.restricted {
			c.wait = false
			c.skim, c.skimDone, c.phaseStartUs = true, true, now
			return
		}
		if age >= 2*p.probeRTTIntervalMs && in.caState != caCWR && in.caState != caLoss {
			c.phase = phaseRefRTT
			c.probeActive, c.probeOK, c.draining, c.wait, c.skim, c.refDrained, c.measuring = false, false, false, false, false, false, false
			c.phaseStartUs, c.savedCwnd = now, max(in.cwnd, bdp)
			return
		}
	}
	if c.restricted {
		if !severe && !c.measuring && c.lowFlightTarget(in, bdp) {
			c.armMeasurement(in.delivered)
		}
		return
	}
	if c.skim {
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
	// Recovery spans multiple ACKs. Only the bounded recovery probe
	// may survive ordinary ACKs, and only for one minimum RTT.
	if c.recoveryProbe && c.probeActive && !c.idleRestart {
		if in.caState == caRecovery && in.rsLosses <= 0 && !severe &&
			!blocked && c.queued > 0 && elapsed < r {
			return
		}
		c.cruise(now, 1)
		return
	}
	if loss || blocked || c.idleRestart {
		c.step = 0
		if c.idleRestart {
			c.cruise(now, 1)
			c.idleRestart = false
			c.armMeasurement(in.delivered)
			return
		}
		if blocked || c.probeActive || c.queued == 0 || severe || in.caState != caRecovery {
			c.cruise(now, 1)
			if !severe && !c.measuring && c.roundStart && c.lowFlightTarget(in, bdp) {
				c.armMeasurement(in.delivered)
			}
			return
		}
		if !c.measuring && c.roundStart && c.lowFlightTarget(in, bdp) {
			c.armMeasurement(in.delivered)
		}
	}
	if c.wait && !c.probeActive && in.caState == caRecovery && c.queued > 0 && !severe && in.rsLosses <= 0 &&
		elapsed >= uint64(c.waitRounds)*r && d > 0 &&
		(in.cwnd < bdp || (in.packetsInFlight <= bdp && 100*uint64(d) < 92*uint64(bw))) {
		// Allow cautious 1.15x capacity recovery probe when under-utilizing under sparse loss.
		c.wait = false
		c.recoveryProbe = true
		c.probeActive, c.phaseStartUs, c.safeRate, c.probeDelivered = true, now, bw, in.delivered
		return
	}
	if (in.caState >= caCWR || in.ecnInRecovery) && !c.probeActive {
		return
	}
	if c.probeActive {
		goal := scale(c.safeRate, c.probeGain(p))
		confirmed := elapsed <= 2*r &&
			int32(in.priorDelivered-c.probeDelivered) >= 0 && d > c.safeRate && 5*uint64(d-c.safeRate) >= 4*uint64(goal-c.safeRate)
		if confirmed {
			c.probeOK = true
		}
		if elapsed < r || (elapsed < 2*r && !c.probeOK && in.packetsInFlight < rateToPkts(goal, c.minRTTUs, in.mss)) {
			return
		}
		if c.probeOK && c.queued == 0 {
			c.step = min(c.step+1, 2)
			c.policer = false
		} else {
			c.step = 0
		}
		c.probeActive, c.probeOK = false, false
		if in.packetsInFlight <= bdp || (c.queued >= 2 && 100*uint64(d) >= 99*uint64(c.safeRate)) {
			// Only fresh low-delay feedback may skip the cruise RTT.
			// The next ACK starts a probe with a new delivery watermark.
			if c.step > 0 && confirmed && c.roundLosses == 0 && !c.isShortRTT() &&
				in.caState == caOpen && in.rsRTTUs > 0 && uint64(in.rsRTTUs) <= r+r/20 {
				c.cruise(now, 0)
				return
			}
			c.afterDrain(now)
			if in.packetsInFlight <= bdp {
				c.armMeasurement(in.delivered)
			}
			return
		}
		c.draining, c.phaseStartUs = true, now
		return
	}
	if elapsed >= uint64(c.waitRounds)*r && d > 0 {
		c.wait = false
		c.probeActive, c.phaseStartUs, c.safeRate, c.probeDelivered = true, now, bw, in.delivered
	}
}

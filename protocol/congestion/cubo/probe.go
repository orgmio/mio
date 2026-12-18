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
	loss := in.caState >= caCWR || in.rsLosses > 0 || in.ecnInRecovery
	if loss {
		c.candidates, c.step, c.measuring = 0, 0, false
		if in.caState == caCWR && c.phase == phaseFastStart {
			c.phase = phaseDrain
			c.phaseStartUs = now
			elapsed = 0
		}
	}
	if c.phase == phaseRefRTT {
		c.runRefRTT(p, in, loss)
		return
	}
	if r == 0 || bw == 0 || c.phase == phaseFastStart {
		return
	}
	if c.phase == phaseDrain || c.draining {
		if in.packetsInFlight <= bdp || elapsed >= 2*r {
			c.afterDrain(now)
			if !loss && in.packetsInFlight <= bdp {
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
	if c.restricted {
		return
	}
	if loss || in.isAppLimited || in.isRwndLimited || c.idleRestart {
		c.step = 0
		c.cruise(now, 1)
		if c.idleRestart {
			c.idleRestart = false
			c.armMeasurement(in.delivered)
		}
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
	if c.skim {
		if elapsed >= r {
			c.cruise(now, 1)
			if in.packetsInFlight <= bdp {
				c.armMeasurement(in.delivered)
			}
		}
		return
	}
	switch {
	case age >= p.probeRTTIntervalMs && !c.skimDone:
		c.skim, c.skimDone, c.phaseStartUs = true, true, now
	case age >= 2*p.probeRTTIntervalMs:
		c.phase, c.measuring, c.phaseStartUs, c.savedCwnd = phaseRefRTT, false, now, in.cwnd
	case elapsed >= uint64(c.waitRounds)*r && d > 0:
		c.probeActive, c.phaseStartUs, c.safeRate, c.probeDelivered = true, now, bw, in.delivered
	}
}

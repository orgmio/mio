package cubo

func (c *coreState) isShortRTT() bool       { return c.hasRTT && c.minRTTUs <= shortRTTUs }
func (c *coreState) queueThreshold() uint32 { return c.minRTTUs + max(5000, c.minRTTUs/20*3) }
func (c *coreState) isAckQueued(in *ackIn) bool {
	return c.hasRTT && (in.srttUs > c.queueThreshold() || (in.rsRTTUs > 0 && uint32(in.rsRTTUs) > c.queueThreshold()))
}

func (c *coreState) armMeasurement(delivered uint32) {
	c.measuring = true
	c.measureDelivered = delivered
}

func (c *coreState) setBaseline(rtt, now uint32) {
	c.minRTTUs, c.minRTTStampMs, c.hasRTT = rtt, now, true
	c.measuring, c.skimDone, c.retry = false, false, false
	c.candidates, c.queued = 0, 0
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

// Accept at most one sample from each independent low-flight interval.
func (c *coreState) observeRTT(in *ackIn) {
	if in.rsRTTUs <= 0 {
		return
	}
	rtt, now := uint32(in.rsRTTUs), nowMs(in.nowUs)
	if !c.hasRTT || rtt < c.minRTTUs {
		c.setBaseline(rtt, now)
		return
	}
	ref := c.phase == phaseRefRTT
	if !c.measuring || (ref && (in.caState == caCWR || in.caState == caLoss)) ||
		(!ref && c.severeCongestion(in)) ||
		in.rsLosses > 0 || int32(in.priorDelivered-c.measureDelivered) < 0 {
		return
	}
	c.measuring = false
	if rtt-c.minRTTUs <= max(1000, c.minRTTUs/20) {
		if in.caState == caOpen || ref {
			c.setBaseline(c.minRTTUs, now)
		}
		return
	}
	if ref {
		c.setBaseline(rtt, now)
		return
	}
	low, high := min(rtt, c.candidateUs), max(rtt, c.candidateUs)
	if c.candidates == 0 || high-low > low/20 {
		c.candidateUs, c.candidates = rtt, 1
		return
	}
	c.candidateUs = low
	c.candidates++
	if c.candidates == 3 {
		c.setBaseline(low, now)
	}
}

func (c *coreState) runRefRTT(p *params, in *ackIn, blocked bool) {
	now := nowMs(in.nowUs)
	timeout := max(uint64(p.probeRTTDurationMs)*1000, 3*uint64(max(in.srttUs, c.minRTTUs)))
	abort := in.caState == caCWR || in.caState == caLoss
	done := c.refDrained && !c.measuring
	if abort || blocked || done || in.nowUs-c.phaseStartUs >= timeout {
		if now-c.minRTTStampMs >= p.probeRTTIntervalMs {
			c.retry = true
			c.minRTTStampMs = now - p.probeRTTIntervalMs
		}
		if in.caState != caCWR {
			c.restore = true
		}
		c.measuring = false
		c.nextRTTDelivered = in.delivered
		c.samples, c.elevated = 0, 0
		c.roundDelivered, c.roundLosses = 0, 0
		c.roundBWHi = 0
		c.cruise(in.nowUs, 1)
	} else if !c.refDrained && in.packetsInFlight <= minCwndPackets {
		c.refDrained = true
		c.armMeasurement(in.delivered)
	}
}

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
	c.measuring, c.skimDone = false, false
	c.candidates, c.queued = 0, 0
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
	if !c.measuring || in.caState >= caCWR || in.rsLosses > 0 || int32(in.priorDelivered-c.measureDelivered) < 0 {
		return
	}
	c.measuring = false
	if rtt-c.minRTTUs <= max(1000, c.minRTTUs/20) {
		c.setBaseline(c.minRTTUs, now)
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

func (c *coreState) runRefRTT(p *params, in *ackIn, loss bool) {
	timeout := max(uint64(p.probeRTTDurationMs)*1000, 3*uint64(max(in.srttUs, c.minRTTUs)))
	if loss || (c.refDrained && !c.measuring) || in.nowUs-c.phaseStartUs >= timeout {
		now := nowMs(in.nowUs)
		if now-c.minRTTStampMs >= p.probeRTTIntervalMs {
			c.minRTTStampMs = now - p.probeRTTIntervalMs
		}
		c.restore = !loss
		c.measuring = false
		c.cruise(in.nowUs, 1)
	} else if !c.refDrained && in.packetsInFlight <= minCwndPackets {
		c.refDrained = true
		c.armMeasurement(in.delivered)
	}
}

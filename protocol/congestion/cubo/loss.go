package cubo

func (c *coreState) ssthresh(_ *params, cwnd, _, srtt uint32, queued bool) uint32 {
	if !c.episodeCut {
		c.savedCwnd = cwnd
		c.episodeCut = true
		severeRTT := c.hasRTT && srtt > c.minRTTUs+max(5000, c.minRTTUs/2)
		severeLoss := c.roundCnt == 0 || c.roundSevere
		if queued || (c.hasRTT && srtt > c.queueThreshold() && (severeLoss || severeRTT)) {
			c.targetRate = uint32(uint64(c.maxBW.get()) * 9 / 10)
			c.restricted = true
			c.probeActive, c.draining, c.skim = false, false, false
		}
	}
	if queued || (c.hasRTT && srtt > c.minRTTUs+c.minRTTUs/6) {
		return max(minCwndPackets, uint32(uint64(c.savedCwnd)*9/10))
	}
	return max(minCwndPackets, cwnd)
}
func (c *coreState) undoCwnd(cwnd, prior uint32) uint32 {
	c.episodeCut = false
	return max(cwnd, prior, c.savedCwnd)
}

func (c *coreState) severeCongestion(in *ackIn) bool {
	return in.caState == caCWR || in.caState == caLoss || in.ecnInRecovery ||
		c.shrinkBW > 0 ||
		(c.roundDelivered >= 32 && c.roundLosses > 0 && 49*c.roundLosses >= c.roundDelivered)
}

func (c *coreState) canProbeLoss(in *ackIn) bool {
	if in.caState != caRecovery || in.ecnInRecovery || c.shrinkBW != 0 || c.queued != 0 ||
		in.isAppLimited || in.isRwndLimited || in.ackedSacked == 0 ||
		in.rsRTTUs <= 0 || !c.hasRTT {
		return false
	}
	flat := uint32(in.rsRTTUs) <= c.minRTTUs+c.minRTTUs/20
	if flat && (c.phase == phaseFastStart || c.lossy >= 2) {
		return true
	}
	// A modest RTT shift can persist across recovery rounds. Allow a
	// bounded refill only for sparse loss without a queue or rate cut.
	return c.phase == phaseActiveProbe && c.lossy > 0 && !c.policer &&
		!c.restricted && !c.draining && in.srttUs > 0 &&
		in.srttUs <= c.minRTTUs+c.minRTTUs/10 && !c.isAckQueued(in) &&
		100*c.roundLosses <= c.bdpPkts(in.mss)
}

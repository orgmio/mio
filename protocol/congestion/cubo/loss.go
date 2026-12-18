package cubo

func (c *coreState) ssthresh(_ *params, cwnd, _, srtt uint32, queued bool) uint32 {
	if !c.episodeCut {
		c.savedCwnd = cwnd
		c.episodeCut = true
		if queued || (c.hasRTT && srtt > c.queueThreshold()) {
			c.targetRate = uint32(uint64(c.maxBW.get()) * 9 / 10)
			c.restricted = true
			c.probeActive, c.draining, c.skim = false, false, false
		}
	}
	if queued || (c.hasRTT && srtt > c.queueThreshold()) {
		return max(minCwndPackets, uint32(uint64(c.savedCwnd)*9/10))
	}
	return max(minCwndPackets, cwnd)
}
func (c *coreState) undoCwnd(cwnd, prior uint32) uint32 {
	c.episodeCut = false
	return max(cwnd, prior, c.savedCwnd)
}

// Refill only on a sustained flat-delay recovery. Never compound the gain.
func (c *coreState) canProbeLoss(in *ackIn) bool {
	return in.caState == caRecovery && !in.ecnInRecovery && (c.lossy >= 2 || c.phase == phaseFastStart) && c.shrinkBW == 0 && c.queued == 0 && !in.isAppLimited && !in.isRwndLimited && in.ackedSacked > 0 && in.rsRTTUs > 0 && uint32(in.rsRTTUs) <= c.minRTTUs+c.minRTTUs/20
}

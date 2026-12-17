package cubo

func (c *coreState) calcPlateauPacingRate(pct uint32) uint32 {
	return uint32(min(uint64(u32Max), uint64(c.plateauRate)*uint64(pct)/100))
}

func (c *coreState) holdPlateau(now uint32) {
	c.targetRate = c.calcPlateauPacingRate(101)
	c.flatLoss = flatLossPlateau
	c.flatLossUntilMs = deadlineMs(now, plateauHoldMs<<c.plateauBackoff)
}

func (c *coreState) recheckPlateau(in *ackIn) {
	rate := c.roundBWHi
	now := nowMs(in.nowUs)
	expired := int32(now-c.flatLossUntilMs) >= 0

	if in.caState == caCWR || in.ecnInRecovery || in.rsRTTUs <= 0 {
		return
	}
	if !in.isAppLimited && rate > 0 && uint64(rate)*100 < uint64(c.plateauRate)*97 {
		c.targetRate = c.calcPlateauPacingRate(101)
		c.clearFlatLossTrial()
		return
	}
	// On lossy WANs a full round may never be loss-free. Check the
	// completed round before applying the re-probe timeout.
	unlimited := !in.isAppLimited && !in.isRwndLimited
	cleanGain := c.roundLosses == 0 && uint64(rate)*200 >= uint64(c.plateauRate)*201
	wanGain := !c.isShortRTT() && !c.isAckQueued(in) && uint64(rate)*100 >= uint64(c.plateauRate)*103
	if unlimited && (cleanGain || wanGain) {
		c.targetRate = rate
		c.clearFlatLossTrial()
		c.hasFlatLoss = false
		c.probeStep = 0
		return
	}
	if c.flatLoss == flatLossReprobe {
		if expired || c.roundLosses > 0 || in.isAppLimited {
			if !in.isAppLimited && c.plateauBackoff < 3 {
				c.plateauBackoff++
			}
			c.holdPlateau(now)
		}
	} else if expired && unlimited && in.caState != caLoss && !c.isAckQueued(in) {
		pct := uint32(108)
		if c.isShortRTT() {
			pct = 103
		}
		c.targetRate = c.calcPlateauPacingRate(pct)
		c.flatLoss = flatLossReprobe
		c.flatLossUntilMs = deadlineMs(now, 2*max(in.srttUs/1000, 1))
	}
}

func (c *coreState) checkDeliveryPlateau(p *params, in *ackIn) {
	rounds := defaultPlateauRounds
	if p.plateauRounds != 0 {
		rounds = clamp(p.plateauRounds, 2, maxPlateauRounds)
	}
	rate := c.roundBWHi
	pacing := in.currentPacingRate >> bwShift

	if c.flatLoss == flatLossShortHold {
		c.finishShortLossRound(in)
		return
	}
	if c.flatLoss >= flatLossPlateau {
		c.recheckPlateau(in)
		return
	}

	// Only count rounds where an upward probe sent materially more than the
	// pipe delivered, with loss and no evidence of queue growth. Allow
	// evaluation during recoveringDip so consecutive flat-loss rounds can
	// accumulate and lock onto a policer plateau.
	if c.probeActive || c.contesting || c.stallRounds > 0 || in.isAppLimited ||
		in.caState == caCWR || in.caState == caLoss || in.rsRTTUs <= 0 ||
		c.isAckQueued(in) || c.roundLosses == 0 || rate == 0 ||
		pacing < uint64(rate)*103/100 {
		c.plateauRounds = 0
		return
	}
	if c.plateauRounds == 0 ||
		uint64(rate)*100 < uint64(c.plateauRate)*99 ||
		uint64(rate)*100 > uint64(c.plateauRate)*101 {
		c.plateauRate = rate
		c.plateauPacingRate = uint32(min(pacing, uint64(u32Max)))
		c.plateauRounds = 1
		return
	}
	if uint32(c.plateauRounds) < rounds {
		c.plateauRounds++
	}
	if uint32(c.plateauRounds) < rounds ||
		(pacing*100 < uint64(c.plateauPacingRate)*103 &&
			!(c.isShortRTT() && pacing >= uint64(rate)*uint64(shortRTTLossCapPct)/100)) {
		return
	}
	rate = max(rate, c.plateauRate)
	c.clearFlatLossTrial()
	c.plateauRate = rate
	c.holdPlateau(nowMs(in.nowUs))
}

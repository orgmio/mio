package cubo

func (c *coreState) clearFlatLossTrial() {
	if c.flatLoss != flatLossIdle && c.phase != phaseRefRTT && !c.probeActive {
		c.probeDoneMs = 0
		c.probeWait = false
	}
	c.flatLoss = flatLossIdle
	c.plateauRounds = 0
	c.plateauBackoff = 0
	c.shortBackoff = 0
	c.shortClean = 0
	c.recoveringDip = false
}

func (c *coreState) roundLossBp() uint32 {
	total := c.roundDelivered + c.roundLosses
	if total == 0 {
		return 0
	}
	return c.roundLosses * 10000 / total
}

func (c *coreState) finishFlatLossRound(in *ackIn) {
	if in.caState == caCWR {
		return
	}
	if c.flatLoss == flatLossSkipPartial {
		c.flatLossBaseline = max(c.flatLossBaseline, c.roundLossBp())
		c.flatLoss = flatLossMeasure
		return
	}
	if c.flatLoss != flatLossMeasure || c.roundDelivered == 0 || in.isAppLimited {
		return
	}
	lossBp := c.roundLossBp()
	baseline := c.flatLossBaseline
	c.clearFlatLossTrial()
	if lossBp == 0 {
		// If baseline loss was significant (>= 1.5%) and a 1-2% dip completely
		// eliminated loss, we were hugging a sharp policer/buffer cliff: keep
		// the clean post-dip rate instead of oscillating back into drops.
		if baseline < 150 {
			c.targetRate = c.preDipRate
		}
	} else if uint64(lossBp)*4 > uint64(baseline)*3 {
		// No 25% relative improvement: resume the pre-trial rate.
		c.targetRate = c.preDipRate
		c.flatLoss = flatLossCooldown
		c.flatLossUntilMs = deadlineMs(nowMs(in.nowUs), flatLossCooldownMs)
	}
}

func (c *coreState) startShortLossHold(in *ackIn, bw uint32) {
	rttMs := max(c.minRTTUs/1000, 1)
	holdMs := max((2*rttMs)<<c.shortBackoff, uint32(20)<<c.shortBackoff)
	anchor := bw
	if c.roundBWHi > 0 && c.roundBWHi < bw {
		anchor = max(c.roundBWHi, uint32(uint64(bw)*97/100))
	}
	c.cancelProbe()
	if c.targetRate > 0 {
		c.targetRate = min(c.targetRate, anchor)
	} else {
		c.targetRate = anchor
	}
	c.flatLoss = flatLossShortHold
	c.plateauRounds = 0
	c.shortClean = 0
	c.cleanRounds = 0
	c.recoveringDip = false
	c.flatLossUntilMs = deadlineMs(nowMs(in.nowUs), holdMs)
	if c.shortBackoff < 3 {
		c.shortBackoff++
	}
	c.probeStep = 0
}

func (c *coreState) finishShortLossRound(in *ackIn) {
	// Let the rate follow a shrinking pipe even during the hold.
	if c.roundLosses > 0 && c.roundBWHi > 0 {
		c.targetRate = min(c.targetRate, c.maxBW.get())
	}
	// Skip the partial round that triggered the hold.
	if c.shortClean == 0 || c.roundLosses > 0 || c.roundDelivered == 0 || in.isAppLimited {
		c.shortClean = 1
		return
	}
	if c.shortClean < 3 {
		c.shortClean++
	}
	if c.shortClean == 3 && in.caState < caCWR && int32(nowMs(in.nowUs)-c.flatLossUntilMs) >= 0 {
		c.flatLoss = flatLossIdle
		if c.phase != phaseRefRTT {
			c.probeDoneMs = 0
			c.probeWait = false
		}
		c.hasFlatLoss = false
	}
}

// ssthresh is called on entry to a loss/CWR episode. queued forces the
// congestion to be treated as queue-backed (e.g. ECN-CE marks or elevated latest RTT).
func (c *coreState) ssthresh(p *params, cwnd, mss, srttUs uint32, queued bool) uint32 {
	bdp := c.bdpPkts(mss)
	maxBW := c.maxBW.get()
	flatKeep := 100 - clamp(p.flatLossPct, 1, 2)
	congKeep := 100 - min(p.congLossPct, 70)
	delayFlat := !queued && c.hasRTT && c.minRTTUs > 0 && srttUs > 0 &&
		c.stallRounds == 0 && c.isDelayFlat(srttUs)

	if c.phase == phaseRefRTT {
		c.resetRefRTTState()
		c.savedCwnd = cwnd
		c.refAborted = true
	}
	if c.phase == phaseFastStart {
		if !queued && c.isDelayFlat(srttUs) {
			return max(minCwndPackets, cwnd, bdp)
		}
		return max(minCwndPackets, uint32(uint64(cwnd)*uint64(congKeep)/100))
	}
	if delayFlat && c.flatLoss != flatLossIdle {
		return max(minCwndPackets, cwnd)
	}
	if delayFlat && c.phase == phaseActiveProbe && c.isShortRTT() && maxBW > 0 {
		c.cancelProbe()
		if c.targetRate > 0 {
			c.targetRate = min(c.targetRate, maxBW)
		} else {
			c.targetRate = maxBW
		}
		return max(minCwndPackets, cwnd)
	}

	c.cancelProbe()
	if !c.episodeCut || (!delayFlat && c.flatLoss != flatLossIdle) {
		cur := c.targetRate
		if cur == 0 {
			cur = maxBW
		}
		c.probeStep = 0
		if delayFlat && c.phase == phaseActiveProbe {
			c.preDipRate = cur
			c.flatLossBaseline = c.roundLossBp()
			c.plateauRounds = 0
			c.targetRate = uint32(max(uint64(1), uint64(cur)*uint64(flatKeep)/100))
			c.flatLoss = flatLossSkipPartial
			c.recoveringDip, c.hasFlatLoss = true, true
			c.cleanRounds = 0
		} else if !delayFlat {
			anchor := cur
			if maxBW > 0 && maxBW < cur {
				anchor = maxBW
			}
			c.targetRate = uint32(uint64(anchor) * uint64(congKeep) / 100)
			c.clearFlatLossTrial()
			if c.probeRounds >= 2 && !c.isShortRTT() {
				c.contesting = true
			}
			c.cleanRounds = 0
		}
		c.episodeCut = true
	}
	if delayFlat {
		return max(minCwndPackets, cwnd)
	}

	// Avoid double cwnd cut when transitioning from an already-cut CWR episode
	// into Recovery within the same congestion window.
	baseCwnd := cwnd
	if c.episodeCut && c.caStatePrev >= caCWR && c.savedCwnd > cwnd {
		baseCwnd = c.savedCwnd
	}
	c.cruiseLock = false
	c.skimActive = false
	return max(minCwndPackets, uint32(uint64(baseCwnd)*uint64(congKeep)/100))
}

func (c *coreState) undoCwnd(cwnd, priorCwnd uint32) uint32 {
	c.cancelProbe()
	if c.recoveringDip {
		c.targetRate = max(c.targetRate, c.preDipRate)
		c.clearFlatLossTrial()
	} else if bw := c.maxBW.get(); bw > c.targetRate {
		c.targetRate = bw
	}
	// Only trust savedCwnd up to 2x priorCwnd when priorCwnd is valid,
	// preventing stale ancient savedCwnd resurrection.
	restored := max(cwnd, priorCwnd)
	if c.savedCwnd > restored {
		if priorCwnd == 0 || c.savedCwnd <= priorCwnd<<1 {
			restored = c.savedCwnd
		}
	}
	return restored
}

// Allow a bounded probe on fresh ACKs during flat-delay recovery.
// The pacing boost is never written back to targetRate.
func (c *coreState) canProbeLoss(in *ackIn) bool {
	return c.phase == phaseActiveProbe && in.caState == caRecovery && !in.ecnInRecovery &&
		c.hasRTT && in.rsRTTUs > 0 && in.ackedSacked > 0 && !in.isAppLimited &&
		!in.isRwndLimited && c.stallRounds == 0 && !c.isAckQueued(in) &&
		!c.isShortRTT() && c.flatLoss < flatLossPlateau && c.maxBW.get() > 0
}

package cubo

func (c *coreState) checkFastStartDone(p *params, in *ackIn) {
	if c.phase != phaseFastStart {
		return
	}
	curBW := c.maxBW.get()

	// Explicit ECN / CWR during FAST_START must exit exponential ramp immediately.
	if in.caState == caCWR && curBW > 0 {
		keep := 100 - min(p.congLossPct, 50)
		initRate := curBW
		if c.isAckQueued(in) {
			initRate = uint32(uint64(curBW) * uint64(keep) / 100)
		}
		c.roundDelivered, c.roundLosses = 0, 0
		c.enterActiveProbe(initRate)
		c.episodeCut = true
		return
	}

	// Immediate mid-round exit on sub-2ms paths on burst overflow / queue.
	if !c.roundStart {
		if c.isShortRTT() && curBW > 0 && c.roundCnt >= 2 &&
			((in.rsLosses > 0 && (c.roundLosses >= 4 || c.isAckQueued(in))) ||
				(c.roundCnt >= 4 && c.isAckQueued(in) && in.rsRTTUs > int32(c.minRTTUs*2))) {
			initRate := curBW
			if in.rsLosses > 0 && c.isAckQueued(in) {
				keep := 100 - min(p.congLossPct, 50)
				initRate = uint32(uint64(curBW) * uint64(keep) / 100)
			}
			c.roundDelivered, c.roundLosses = 0, 0
			c.enterActiveProbe(initRate)
		}
		return
	}

	deliv := max(c.roundDelivered, 1)
	heavyQueuedLoss := (c.roundLosses >= 4 && c.roundLosses*100 >= deliv*5 && !c.isDelayFlat(in.srttUs)) ||
		(c.isAckQueued(in) && c.roundLosses >= 8 && c.roundLosses*100 >= deliv*15) ||
		(c.isShortRTT() && c.roundCnt >= 3 && c.roundLosses >= 8 && c.roundLosses*100 >= deliv*10)

	severeQueue := c.roundCnt >= 4 && c.hasRTT && c.minRTTUs > 0 &&
		uint64(in.srttUs) > (uint64(c.minRTTUs)*9)>>2 &&
		in.srttUs-c.minRTTUs > 35000

	plateau := false
	// Sparse control exchanges do not establish a bandwidth plateau.
	loaded := in.isCwndLimited || uint64(in.packetsInFlight)+uint64(c.roundDelivered) >= minCwndPackets
	if curBW > 0 && !in.isAppLimited && (loaded || c.isAckQueued(in) || c.roundLosses > 0) {
		thresh := (uint64(c.fastBaseBW) * 5) >> 2
		if uint64(curBW) >= thresh {
			c.fastBaseBW = curBW
			c.stallRounds = 0
		} else {
			if c.stallRounds < 3 {
				c.stallRounds++
			}
			if c.stallRounds >= 3 || (c.stallRounds >= fastFlatRounds && !c.isDelayFlat(in.srttUs)) {
				plateau = true
			}
		}
	}
	c.roundDelivered, c.roundLosses = 0, 0

	if plateau || heavyQueuedLoss || severeQueue {
		initRate := curBW
		if heavyQueuedLoss && curBW > 0 && c.isAckQueued(in) {
			keep := 100 - min(p.congLossPct, 50)
			initRate = uint32(uint64(curBW) * uint64(keep) / 100)
		}
		c.enterActiveProbe(initRate)
	}
}

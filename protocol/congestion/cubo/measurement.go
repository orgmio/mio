package cubo

func (c *coreState) resetContractedBW(newBW64, mss uint32) uint32 {
	cur := c.maxBW.reset(c.roundCnt, newBW64)
	c.cancelProbe()
	c.probeStep = 0
	c.targetRate = cur
	c.clearFlatLossTrial()
	c.cleanRounds = 0
	c.stallRounds = 0
	c.probeRounds = 0
	c.cruiseLock = false
	c.skimActive = false
	c.skimRounds = 0
	c.hasFlatLoss = false
	c.contesting = false

	// Cap savedCwnd so undoCwnd cannot resurrect a pre-collapse giant window.
	newBDP := c.bdpPkts(mss)
	if capSaved := newBDP + max(newBDP>>2, 4); c.savedCwnd > capSaved {
		c.savedCwnd = max(minCwndPackets, capSaved)
	}
	return cur
}

func (c *coreState) updateAckAggregation(in *ackIn) {
	bw := c.maxBW.get()
	short := c.isShortRTT()
	if bw == 0 || in.ackedSacked <= 1 || in.rsIntervalUs <= 0 ||
		in.isAppLimited || in.isRwndLimited || short {
		if c.extraAckedPkts > 0 && (short || c.roundStart) {
			if short {
				c.extraAckedPkts = 0
			} else {
				c.extraAckedPkts = (c.extraAckedPkts * 3) >> 2
			}
		}
		return
	}
	bdp := c.bdpPkts(in.mss)
	expected := max(bdp/8, 2)
	if in.ackedSacked > expected {
		burst := min(in.ackedSacked-expected, bdp>>1, u16Max)
		if burst > c.extraAckedPkts {
			c.extraAckedPkts = burst
		} else {
			c.extraAckedPkts = (c.extraAckedPkts*7 + burst) >> 3
		}
	} else if c.roundStart {
		c.extraAckedPkts = (c.extraAckedPkts * 3) >> 2
	}
}

func (c *coreState) sampleBW64(in *ackIn, mss, curBW uint32) uint32 {
	bytes := in.deliveredBytes(mss)
	eff := uint32(in.rsIntervalUs)

	// Filter sub-RTT ACK compression spikes.
	if c.hasRTT && c.minRTTUs > 0 {
		floor := c.minRTTUs
		if c.isShortRTT() && in.rsRTTUs > int32(floor) {
			floor = min(uint32(in.rsRTTUs), c.minRTTUs+(c.minRTTUs>>1))
		}
		if eff < floor {
			eff = floor
		}
	}
	bytes = min(bytes, u64Max/bwUsecNum)
	sample := bytes * bwUsecNum / uint64(eff)
	if sample == 0 && bytes > 0 {
		sample = 1
	}
	sample = min(sample, uint64(u32Max))

	if c.isShortRTT() {
		sample = min(sample, uint64(c.maxSaneBW64(in)))
		if in.isRwndLimited && curBW > 0 && sample > uint64(curBW) {
			sample = uint64(curBW)
		}
		if c.phase == phaseActiveProbe && in.currentPacingRate > 0 {
			paceCap := (((in.currentPacingRate >> bwShift) + 1) * 276) >> gainShift
			if sample > paceCap && paceCap > 0 {
				sample = paceCap
			}
		}
	}
	return uint32(sample)
}

// updateMeasurements updates packet-timed rounds, delivery rate samples and
// detects sudden bottleneck contraction.
func (c *coreState) updateMeasurements(p *params, in *ackIn) bool {
	mss := safeMSS(in.mss)
	curBW := c.maxBW.get()
	contracted := false

	c.roundStart = false
	if int32(in.priorDelivered-c.nextRTTDelivered) >= 0 {
		c.nextRTTDelivered = in.delivered
		c.roundCnt++
		c.roundStart = true
		if c.phase == phaseActiveProbe {
			contracted = c.onActiveProbeRound(p, in, mss, &curBW)
		}
		if c.phase != phaseFastStart {
			c.roundBWHi, c.roundDelivered, c.roundLosses = 0, 0, 0
		}
	}

	if in.ackedSacked > 0 {
		c.roundDelivered = satU16(c.roundDelivered + min(in.ackedSacked, u16Max))
	}
	if in.rsLosses > 0 {
		c.roundLosses = satU16(c.roundLosses + uint32(in.rsLosses))
	}
	c.updateAckAggregation(in)

	if in.rsDelivered == 0 || in.rsIntervalUs <= 0 {
		return contracted
	}
	sample := c.sampleBW64(in, mss, curBW)
	if !in.isAppLimited && sample > c.roundBWHi {
		c.roundBWHi = sample
	}

	// Immediate contraction reset on genuine sudden link collapse.
	if c.phase >= phaseActiveProbe && c.probeRounds >= 3 && !in.isAppLimited &&
		curBW > 0 && c.isAckQueued(in) && sample < curBW>>1 &&
		((in.rsLosses >= 8 && uint32(in.rsLosses)*2 >= in.rsDelivered) ||
			(c.roundLosses >= 8 && c.roundDelivered >= 20 && c.roundLosses*2 >= c.roundDelivered)) {
		c.resetContractedBW(sample, mss)
		return true
	}

	if !in.isAppLimited || sample >= curBW {
		prev := curBW
		newMax := c.maxBW.runningMax(bwWinRounds, c.roundCnt, sample)
		// Keep the legacy recovery path for lossy and contested flows, and
		// adopt proven lossless unqueued delivery gains immediately.
		if c.phase == phaseActiveProbe && !c.probeActive && c.flatLoss == flatLossIdle &&
			(c.targetRate == 0 || c.contesting || c.hasFlatLoss || (newMax > prev && !c.isAckQueued(in) && in.rsLosses == 0)) &&
			newMax > c.targetRate && in.caState < caCWR {
			c.targetRate = newMax
			if newMax > prev && c.isDelayFlat(in.srttUs) && c.cleanRounds < 15 {
				c.cleanRounds++
			}
		}
	}
	return contracted
}

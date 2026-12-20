package cubo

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
// Round accounting uses newly ACKed packets, not overlapping rate samples.
func (c *coreState) measure(in *ackIn) uint32 {
	c.roundStart = false
	if in.ackedSacked > 0 && int32(in.priorDelivered-c.nextRTTDelivered) >= 0 {
		c.finishRound(in)
		c.roundStart = true
		c.nextRTTDelivered = in.delivered
	}
	limited := in.isAppLimited || in.isRwndLimited
	if !limited && (c.phase == phaseRefRTT || c.restore ||
		(!in.isCwndLimited && c.phase == phaseFastStart && uint64(in.packetsInFlight)+uint64(in.ackedSacked) < uint64(in.cwnd/4))) {
		limited = true
	}
	c.limited = c.limited || limited
	if in.rsRTTUs > 0 && c.hasRTT {
		if c.samples == 255 {
			c.samples >>= 1
			c.elevated >>= 1
		}
		c.samples++
		if uint32(in.rsRTTUs) > c.queueThreshold() {
			c.elevated++
		}
	}
	c.roundDelivered += min(in.ackedSacked, u16Max-c.roundDelivered)
	if in.rsLosses > 0 {
		c.roundLosses += min(uint32(in.rsLosses), u16Max-c.roundLosses)
	}
	if in.rsIntervalUs <= 0 || in.rsDelivered == 0 {
		return 0
	}
	bw := c.maxBW.get()
	d := c.sampleBW64(in, safeMSS(in.mss), bw)
	c.roundBWHi = max(c.roundBWHi, d)
	if !limited && c.phase == phaseFastStart && c.fastBaseBW == 0 {
		c.fastBaseBW = d
	}
	if (!limited && c.phase != phaseRefRTT) || d > bw {
		c.maxBW.runningMax(bwWinRounds, c.roundCnt, d)
	}
	return d
}

func (c *coreState) finishRound(in *ackIn) {
	d, bw := c.roundBWHi, c.maxBW.get()
	high := 10*c.elevated > 9*c.samples
	loss := c.roundDelivered >= 32 && c.roundLosses*49 >= c.roundDelivered
	defer func() {
		c.samples, c.elevated, c.roundDelivered, c.roundLosses, c.roundBWHi = 0, 0, 0, 0, 0
		c.limited = false
	}()
	if d == 0 || c.limited || c.phase == phaseRefRTT {
		return
	}
	c.roundCnt++
	c.roundSevere = loss
	if c.roundLosses > 0 && !high && !c.isShortRTT() {
		c.lossy = min(c.lossy+1, 3)
	} else if high || c.isShortRTT() {
		c.lossy = 0
	} else if c.lossy > 0 {
		c.lossy--
	}
	if !high && c.roundLosses*8 > c.roundDelivered && c.roundDelivered >= 32 && (c.isShortRTT() || c.phase == phaseActiveProbe) {
		c.policer = true
	}
	if high {
		c.queued = min(c.queued+1, 2)
	} else {
		c.queued = 0
	}
	if c.phase == phaseFastStart {
		if c.fastBaseBW == 0 || 4*uint64(bw) >= 5*uint64(c.fastBaseBW) {
			c.fastBaseBW = bw
			c.stallRounds = 0
		} else {
			c.stallRounds++
		}
		// A small, growing flight can cross 2% loss with just one or two packets.
		// Allow one round at reduced gain to confirm continued growth.
		guarded := c.startupGuard
		c.startupGuard = loss && !guarded && c.stallRounds == 0 &&
			c.roundLosses <= 2 && c.samples > 0 && c.elevated == 0 &&
			!c.isShortRTT() && in.srttUs > 0 && in.srttUs <= c.minRTTUs+c.minRTTUs/10 &&
			in.caState != caLoss && !in.ecnInRecovery
		if (loss && !c.startupGuard) || c.stallRounds >= 4 || ((guarded || c.queued >= 2) && c.stallRounds > 0) {
			c.phase = phaseDrain
			c.phaseStartUs = in.nowUs
			c.startupGuard = false
		}
	}
	// Leave room for packet rounding in the 0.75x drain phase.
	shrank := 100*uint64(d) < 74*uint64(bw)
	if (high || c.roundLosses > 0) && shrank {
		if c.shrinkBW > 0 {
			bw = c.maxBW.reset(c.roundCnt, max(c.shrinkBW, d))
			c.savedCwnd = c.bdpPkts(in.mss)
			c.shrinkBW = 0
		} else {
			c.shrinkBW = d
			c.savedCwnd = min(c.savedCwnd, scale(rateToPkts(d, c.minRTTUs, in.mss), 640))
		}
	} else {
		c.shrinkBW = 0
	}
	if c.phase == phaseActiveProbe && (loss || c.shrinkBW > 0 || (c.queued >= 2 && shrank)) {
		c.cruise(in.nowUs, 4)
		c.restricted = true
		if (high && c.shrinkBW > 0) || (c.queued >= 2 && c.roundLosses == 0) {
			c.targetRate = min(bw, d)
		} else {
			c.targetRate = bw
		}
		c.step = 0
	} else if c.shrinkBW == 0 {
		c.restricted = false
	}
}

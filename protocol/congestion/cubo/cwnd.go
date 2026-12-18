package cubo

func (c *coreState) computeTargetCwnd(in *ackIn) uint32 {
	bdp := c.bdpPkts(in.mss)
	rate := max(c.targetRate, c.maxBW.get())
	base := in.srttUs
	if c.hasRTT && c.minRTTUs > 0 {
		base = c.minRTTUs
	}
	eff := base
	if in.srttUs > base && base > 0 {
		mult := uint32(474)
		switch {
		case c.contesting && c.isShortRTT():
			mult = 576
		case c.contesting:
			mult = 1152
		case c.cruiseLock || c.skimActive:
			mult = 294 // ~1.15x base_rtt tight knee cushion
		case c.isShortRTT():
			mult = 358
		}
		eff = min(in.srttUs, uint32((uint64(base)*uint64(mult))>>gainShift))
	}
	pkts := rateToPkts(rate, eff, in.mss)
	head := pkts >> 3
	if c.contesting {
		head = (pkts * 3) >> 3
	}
	head = max(4, head) + c.extraAckedPkts
	return max(minCwndPackets, bdp, pkts+head)
}

func (c *coreState) updatePacingRate(p *params, in *ackIn, newCwnd uint32) uint64 {
	maxBW := c.maxBW.get()
	bdp := c.bdpPkts(in.mss)
	ref := in.srttUs
	if ref == 0 {
		if c.hasRTT {
			ref = c.minRTTUs
		} else {
			ref = uint32(usecPerMs)
		}
	}
	var rate uint64

	switch c.phase {
	case phaseFastStart:
		gain := p.startupGain
		if c.isShortRTT() && maxBW > 0 && (bdp >= 32 || !c.isDelayFlat(in.srttUs)) {
			gain = min(gain, 512)
		}
		bwRate := bwToRateBps(maxBW, gain, in.maxPacingRate)
		cwndRate := cwndToRateBps(newCwnd, in.mss, ref, gain, in.maxPacingRate)
		// Prevent unbacked cwnd growth from pushing pacing 10x past capacity.
		if maxBW > 0 && c.roundCnt >= 2 && bwRate > 0 {
			limit := bwRate << 1
			if c.fastBaseBW == 0 && !c.isAckQueued(in) && in.caState < caCWR {
				limit = max(limit, cwndToRateBps(min(newCwnd, c.savedCwnd), in.mss, ref, gain, in.maxPacingRate))
			}
			cwndRate = min(cwndRate, limit)
		}
		rate = max(bwRate, cwndRate)
		if in.currentPacingRate > rate && (maxBW == 0 || c.roundCnt < 2) {
			rate = in.currentPacingRate
		}
	case phaseRefRTT:
		if maxBW > 0 {
			rate = bwToRateBps(maxBW, refRTTGain, in.maxPacingRate)
		} else {
			rate = cwndToRateBps(newCwnd, in.mss, ref, refRTTGain, in.maxPacingRate)
		}
	default:
		eff := c.targetRate
		if eff == 0 {
			eff = maxBW
		}
		gain := gainUnit
		switch {
		case c.stallRounds > 0 && !c.isDelayFlat(in.srttUs) && c.roundBWHi > 0:
			eff = c.roundBWHi
		case !c.contesting && !c.probeActive && in.caState == caOpen &&
			(c.skimActive ||
				(c.cruiseLock &&
					(in.srttUs > c.prevSRTTUs || in.rsRTTUs > int32(in.srttUs)) &&
					in.packetsInFlight > bdp+max(bdp>>2, 4) &&
					!c.isDelayFlat(in.srttUs))) &&
			(c.roundBWHi == 0 || uint64(c.roundBWHi) >= (uint64(maxBW)*243)>>8):
			gain = skimDrainGain
		case !c.contesting && !c.probeActive && in.caState == caOpen &&
			c.hasRTT && c.minRTTUs > 0 &&
			in.srttUs > c.minRTTUs<<1 && in.srttUs-c.minRTTUs > 20000 &&
			(c.roundBWHi == 0 || uint64(c.roundBWHi) >= (uint64(maxBW)*236)>>8):
			gain = gentleReliefGain
		case !c.contesting &&
			(c.probeRounds < 3 || in.srttUs > c.prevSRTTUs || in.rsRTTUs > int32(in.srttUs)) &&
			in.packetsInFlight > bdp+(bdp>>2)+4 && !c.isDelayFlat(in.srttUs) &&
			in.caState < caCWR && uint64(c.roundBWHi) >= (uint64(maxBW)*243)>>8:
			gain = 218 // drain residual FAST_START queue overshoot
		}
		if eff > 0 {
			rate = bwToRateBps(eff, gain, in.maxPacingRate)
		} else {
			rate = cwndToRateBps(newCwnd, in.mss, ref, p.probeGain, in.maxPacingRate)
		}
	}
	if in.maxPacingRate > 0 && rate > in.maxPacingRate {
		rate = in.maxPacingRate
	}
	return max(rate, 1)
}

func (c *coreState) updateCwnd(p *params, in *ackIn, now uint32, contracted bool) uint32 {
	cwnd := in.cwnd
	acked := in.ackedSacked
	bdp := c.bdpPkts(in.mss)
	maxBW := c.maxBW.get()

	if in.caState == caLoss {
		if acked > 0 && cwnd < in.ssthresh {
			cwnd = min(cwnd+acked, in.ssthresh)
		}
		return cwnd
	}

	if in.caState == caRecovery || in.caState == caCWR {
		if c.phase == phaseFastStart {
			target := cwnd + acked
			if maxBW != 0 {
				target = uint32((uint64(bdp)*uint64(p.startupGain))>>gainShift) + 4
			}
			if cwnd >= target {
				return cwnd
			}
			if c.isDelayFlat(in.srttUs) {
				return min(cwnd+acked, target)
			}
			return min(target, max(cwnd, in.packetsInFlight+acked))
		}

		target := max(in.ssthresh, minCwndPackets)
		if in.ssthresh >= infiniteSsthresh {
			baseWin := cwnd
			if c.savedCwnd >= minCwndPackets {
				baseWin = c.savedCwnd
			}
			congKeep := 100 - min(p.congLossPct, 70)
			target = max(minCwndPackets, uint32(uint64(baseWin)*uint64(congKeep)/100))
		}
		queuedOrShrunk := contracted || c.isAckQueued(in)
		switch {
		case contracted:
			capW := max(bdp, minCwndPackets)
			target = min(target, capW)
			cwnd = min(cwnd, capW)
		case c.isShortRTT():
			// One BDP of flight plus burst room for retransmissions.
			target = min(target, bdp+max(bdp>>3, 4))
		case !queuedOrShrunk:
			target = max(target, c.computeTargetCwnd(in))
		}
		if cwnd > target && acked > 0 {
			gap := cwnd - target
			flight := max(in.packetsInFlight, 1)
			dec := max(1, uint32(uint64(acked)*uint64(gap)/uint64(flight)))
			if cwnd > target+dec {
				cwnd -= dec
			} else {
				cwnd = target
			}
		} else if !queuedOrShrunk && cwnd < target && acked > 0 {
			cwnd = min(cwnd+acked, target)
		}
		return cwnd
	}

	if c.phase == phaseRefRTT {
		c.runRefRTT(p, in, now, &cwnd)
		return cwnd
	}

	if c.phase == phaseFastStart {
		if acked == 0 {
			return cwnd
		}
		if maxBW > 0 && bdp > minCwndPackets && c.isDelayFlat(in.srttUs) && cwnd < bdp {
			cwnd = bdp
		}
		pipeActive := !in.isAppLimited || in.isCwndLimited || in.packetsInFlight >= cwnd>>1
		var target uint32
		if maxBW == 0 || (in.delivered <= 20 && pipeActive) {
			target = cwnd
			if pipeActive {
				target = cwnd + acked
			}
		} else {
			gain := p.startupGain
			if c.isShortRTT() && (bdp >= 32 || !c.isDelayFlat(in.srttUs)) {
				gain = min(gain, 512)
			}
			target = uint32((uint64(bdp)*uint64(gain))>>gainShift) + 4
		}
		// Grow up to 1.5 packets per ACKed packet while the pipe is busy
		// and delay stays flat. Keep the measured BDP target as the ceiling.
		if c.hasRTT && !c.isShortRTT() && maxBW > 0 && in.caState == caOpen &&
			!in.isAppLimited && in.packetsInFlight >= cwnd/2 &&
			in.rsRTTUs > 0 && !c.isAckQueued(in) &&
			c.roundLosses == 0 && in.rsLosses == 0 && c.stallRounds == 0 {
			acked += acked / 2
		}
		if cwnd < target {
			cwnd = min(cwnd+acked, target)
		}
		return cwnd
	}

	// ACTIVE_PROBE: track targetRate's flight plus ACK aggregation headroom,
	// and self-heal to BDP if a tail-loss RTO reset cwnd on an unqueued pipe.
	target := c.computeTargetCwnd(in)
	if acked > 0 && maxBW > 0 && c.stallRounds == 0 && c.isDelayFlat(in.srttUs) && cwnd < bdp {
		cwnd = max(minCwndPackets, bdp)
	}
	if acked > 0 && (in.isCwndLimited ||
		(!in.isAppLimited && !in.isRwndLimited && in.packetsInFlight >= cwnd>>1)) {
		trimMargin := max(bdp>>1, 8)
		if c.cruiseLock || c.skimActive {
			trimMargin = max(bdp>>3, 4)
		}
		if cwnd < target {
			cwnd = min(cwnd+acked, target)
		} else if cwnd > target+trimMargin {
			cwnd -= min(acked, cwnd-target)
		}
	} else if in.isRwndLimited && cwnd > target {
		cwnd = target
	}
	return cwnd
}

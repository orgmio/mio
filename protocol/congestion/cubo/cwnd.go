package cubo

func scale(v, gain uint32) uint32 {
	return uint32(min(uint64(u32Max), uint64(v)*uint64(gain)>>gainShift))
}
func (c *coreState) pace(p *params, in *ackIn, cwnd uint32) uint64 {
	base, gain := c.maxBW.get(), gainUnit
	if base == 0 {
		return in.currentPacingRate
	}
	switch {
	case c.phase == phaseFastStart:
		gain = p.startupGain
		if c.startupGuard {
			gain = min(gain, startupRefillGain)
		}
	case c.phase == phaseDrain:
		gain = 65536 / max(p.startupGain, 256)
	case c.probeActive:
		base, gain = c.safeRate, c.probeGain(p)
	case c.draining:
		gain = 192
	case c.skim:
		gain = 230
	}
	if c.restricted {
		// 首个 ACK 就携带 CE 时，退避前还没有带宽样本。
		if c.targetRate == 0 {
			c.targetRate = max(1, uint32(uint64(base)*9/10))
		}
		base = min(base, c.targetRate)
	}
	if c.canProbeLoss(in) {
		base, gain = c.maxBW.get(), 320
		if c.phase == phaseFastStart {
			gain = min(p.startupGain, startupRefillGain)
		} else if uint32(in.rsRTTUs) > c.minRTTUs+c.minRTTUs/20 {
			gain = 282 // 1.10x while delay is elevated
		}
	} else if in.caState >= caCWR {
		if c.probeActive {
			gain = min(gain, 294)
		} else {
			gain = min(gain, 256)
		}
	}
	// 受限期间保留退避上限，避免每次 ACK 都把排空增益乘回上限。
	if !c.restricted {
		c.targetRate = scale(base, gain)
	}
	rate := bwToRateBps(base, gain, in.maxPacingRate)
	if c.probeActive && c.bdpPkts(in.mss) < minCwndPackets+4 && c.minRTTUs > 0 {
		minPace := cwndToRateBps(max(cwnd, minCwndPackets+2), in.mss, c.minRTTUs, gain, in.maxPacingRate)
		rate = max(rate, minPace)
	}
	if c.phase == phaseFastStart && !c.startupGuard && in.caState < caCWR {
		rate = max(rate, in.currentPacingRate)
	}
	if in.maxPacingRate > 0 {
		rate = min(rate, in.maxPacingRate)
	}
	return max(rate, 1)
}

func (c *coreState) updateCwnd(p *params, in *ackIn) uint32 {
	bw, bdp, cwnd := c.maxBW.get(), c.bdpPkts(in.mss), in.cwnd
	target := scale(bdp, 640)
	if c.phase == phaseFastStart {
		target = scale(bdp, min(p.startupGain, startCwndMax))
	}
	restored := c.restore
	if restored {
		cwnd = min(max(c.savedCwnd, bdp), target)
		c.restore = false
	}
	switch {
	case c.phase == phaseRefRTT:
		cwnd = minCwndPackets
	case in.caState >= caCWR:
		flight := in.packetsInFlight + min(in.ackedSacked, u32Max-in.packetsInFlight)
		if !restored {
			cwnd = min(cwnd, in.ssthresh)
			if in.ackedSacked > 0 && in.caState != caCWR {
				cwnd = max(flight, cwnd)
			}
		}
		if c.probeActive && in.caState == caRecovery && !c.severeCongestion(in) {
			cwnd = max(cwnd, min(target, scale(bdp, 333)))
		}
		if in.caState == caCWR {
			if !c.episodeCut {
				c.savedCwnd = cwnd
				c.episodeCut = true
			}
			cwnd = min(cwnd, uint32(uint64(c.savedCwnd)*9/10))
		}
		if c.canProbeLoss(in) {
			cwnd = max(cwnd, min(target, scale(bdp, 384)))
		}
		if c.isShortRTT() && bw > 0 {
			cwnd = min(cwnd, scale(bdp, 384))
		}
	default:
		acked := in.ackedSacked
		if c.phase == phaseFastStart && !c.startupGuard && !c.isShortRTT() && bw > 0 && !in.isAppLimited && in.packetsInFlight >= cwnd/2 && !c.isAckQueued(in) && c.roundLosses == 0 && in.rsLosses == 0 && c.stallRounds == 0 {
			acked += min(acked/2, u32Max-acked)
		}
		grown := cwnd + min(acked, u32Max-cwnd)
		if c.phase == phaseFastStart {
			if bw == 0 || c.fastBaseBW == 0 {
				cwnd = grown
			} else {
				cwnd = max(cwnd, min(grown, target))
			}
		} else if bw > 0 {
			cwnd = min(grown, max(target, minCwndPackets+4))
		}
	}
	if c.probeActive && c.minRTTUs > 50000 {
		cwnd = min(cwnd, bdp+min(u32Max-bdp, max(64, rateToPkts(bw, 24000, in.mss))))
	}
	if c.policer && c.isShortRTT() {
		cwnd = min(cwnd, scale(bdp, 384))
	}
	cwnd = max(cwnd, minCwndPackets)
	if in.cwndClamp > 0 {
		cwnd = min(cwnd, in.cwndClamp)
	}
	return cwnd
}

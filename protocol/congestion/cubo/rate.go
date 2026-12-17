package cubo

func nowMs(nowUs uint64) uint32 {
	ms := uint32(nowUs / usecPerMs)
	if ms == 0 {
		return 1
	}
	return ms
}

func deadlineMs(now, delta uint32) uint32 {
	d := now + delta
	if d == 0 {
		return 1
	}
	return d
}

func safeMSS(mss uint32) uint32 {
	if mss > 0 {
		return mss
	}
	return fallbackMSS
}

func clamp[T uint32 | uint64](v, lo, hi T) T { return min(max(v, lo), hi) }

func satU16(v uint32) uint32 { return min(v, u16Max) }

func scaleGain(v uint64, gain uint64) uint64 {
	if gain > 0 && v > u64Max/gain {
		return (v >> gainShift) * gain
	}
	return (v * gain) >> gainShift
}

func bwToRateBps(bw64, gainQ8 uint32, maxPacingRate uint64) uint64 {
	rate := scaleGain(uint64(bw64)<<bwShift, uint64(gainQ8))
	if maxPacingRate > 0 && rate > maxPacingRate {
		rate = maxPacingRate
	}
	return rate
}

func cwndToRateBps(cwnd, mss, rttUs, gainQ8 uint32, maxPacingRate uint64) uint64 {
	bytes := uint64(cwnd) * uint64(safeMSS(mss))
	denom := usecPerMs
	if rttUs > 0 {
		denom = uint64(rttUs)
	}
	var base uint64
	if bytes <= u64Max/usecPerSec {
		base = bytes * usecPerSec / denom
	} else {
		base = bytes / denom * usecPerSec
	}
	rate := scaleGain(base, uint64(gainQ8))
	if maxPacingRate > 0 && rate > maxPacingRate {
		rate = maxPacingRate
	}
	return rate
}

func rateToPkts(rate64, rttUs, mss uint32) uint32 {
	if rate64 == 0 || rttUs == 0 {
		return minCwndPackets
	}
	sm := uint64(safeMSS(mss))
	bps := uint64(rate64) << bwShift
	var bytes uint64
	if bps <= u64Max/uint64(rttUs) {
		bytes = bps * uint64(rttUs) / usecPerSec
	} else {
		bytes = bps / usecPerSec * uint64(rttUs)
	}
	pkts := (bytes + sm - 1) / sm
	if pkts < 2 {
		return 2
	}
	return uint32(min(pkts, uint64(u32Max)))
}

func (c *coreState) maxSaneBW64(in *ackIn) uint32 {
	rtt := in.srttUs
	if c.hasRTT && c.minRTTUs > 0 {
		rtt = c.minRTTUs
	}
	if rtt == 0 {
		return u32Max
	}
	flight := max(in.cwnd, in.packetsInFlight, minCwndPackets)
	bytes := uint64(flight+4) * uint64(safeMSS(in.mss))
	var base uint64
	if bytes <= u64Max/usecPerSec {
		base = bytes * usecPerSec / uint64(rtt)
	} else {
		base = bytes / uint64(rtt) * usecPerSec
	}
	capBps := scaleGain(base, 384)
	if in.maxPacingRate > 0 && capBps > in.maxPacingRate {
		capBps = in.maxPacingRate
	}
	return uint32(min((capBps>>bwShift)+1, uint64(u32Max)))
}

func (c *coreState) bwBps() uint64 { return uint64(c.maxBW.get()) << bwShift }

func (c *coreState) bdpPkts(mss uint32) uint32 {
	bw := c.maxBW.get()
	if bw == 0 || c.minRTTUs == 0 {
		return minCwndPackets
	}
	return rateToPkts(bw, c.minRTTUs, mss)
}

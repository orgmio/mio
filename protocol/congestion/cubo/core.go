// Package cubo implements Cubo v0.1.3 rate-and-delay congestion control for QUIC.
package cubo

const (
	holdDelayPercent = 175
	gainShift        = 8
	bwShift          = 6
	bwUsecNum        = uint64(15625)
	steadyGain       = uint32(256)
	startupGain      = uint32(739)
	probeRTTGain     = uint32(192)
	infiniteSsthresh = uint32(0x7fffffff)
	usecPerMsec      = uint64(1000)
	usecPerSec       = uint64(1000000)
	u32Max           = ^uint32(0)
	u64Max           = ^uint64(0)
)

type caState uint8

const (
	caOpen caState = iota
	caDisorder
	caCWR
	caRecovery
	caLoss
)

type mode uint8

const (
	modeStartup mode = iota
	modeProbe
	modeProbeRTT
)

type minmaxSample struct {
	t uint32
	v uint32
}

type minmax struct {
	s [3]minmaxSample
}

func (m *minmax) get() uint32 {
	return m.s[0].v
}

func (m *minmax) reset(t, meas uint32) uint32 {
	val := minmaxSample{t: t, v: meas}
	m.s[2] = val
	m.s[1] = val
	m.s[0] = val
	return m.s[0].v
}

func (m *minmax) subwinUpdate(win uint32, val minmaxSample) uint32 {
	dt := val.t - m.s[0].t
	if dt > win {
		m.s[0] = m.s[1]
		m.s[1] = m.s[2]
		m.s[2] = val
		if val.t-m.s[0].t > win {
			m.s[0] = m.s[1]
			m.s[1] = m.s[2]
			m.s[2] = val
		}
	} else if m.s[1].t == m.s[0].t && dt > win/4 {
		m.s[2] = val
		m.s[1] = val
	} else if m.s[2].t == m.s[1].t && dt > win/2 {
		m.s[2] = val
	}
	return m.s[0].v
}

func (m *minmax) runningMax(win, t, meas uint32) uint32 {
	val := minmaxSample{t: t, v: meas}
	if val.v >= m.s[0].v || (t-m.s[2].t) > win {
		return m.reset(t, meas)
	}
	if val.v >= m.s[1].v {
		m.s[2] = val
		m.s[1] = val
	} else if val.v >= m.s[2].v {
		m.s[2] = val
	}
	return m.subwinUpdate(win, val)
}

func nowMs(nowUs uint64) uint32 {
	ms := uint32(nowUs / usecPerMsec)
	if ms == 0 {
		return 1
	}
	return ms
}

func safeMSS(mss uint32) uint32 {
	if mss > 0 {
		return mss
	}
	return 1200
}

func bwToRateBps(bw64, gainQ8 uint32, maxPacingRate uint64) uint64 {
	bps := uint64(bw64) << bwShift
	var rate uint64
	if gainQ8 > 0 && bps > u64Max/uint64(gainQ8) {
		rate = (bps >> gainShift) * uint64(gainQ8)
	} else {
		rate = (bps * uint64(gainQ8)) >> gainShift
	}
	if maxPacingRate > 0 && rate > maxPacingRate {
		rate = maxPacingRate
	}
	return rate
}

func cwndToRateBps(cwnd, mss, rttUs, gainQ8 uint32, maxPacingRate uint64) uint64 {
	bytes := uint64(cwnd) * uint64(safeMSS(mss))
	denom := usecPerMsec
	if rttUs > 0 {
		denom = uint64(rttUs)
	}
	var baseBps uint64
	if bytes <= u64Max/usecPerSec {
		baseBps = (bytes * usecPerSec) / denom
	} else {
		baseBps = (bytes / denom) * usecPerSec
	}
	var rate uint64
	if gainQ8 > 0 && baseBps > u64Max/uint64(gainQ8) {
		rate = (baseBps >> gainShift) * uint64(gainQ8)
	} else {
		rate = (baseBps * uint64(gainQ8)) >> gainShift
	}
	if maxPacingRate > 0 && rate > maxPacingRate {
		rate = maxPacingRate
	}
	return rate
}

type coreState struct {
	mode                                 mode
	bw                                   minmax
	minRTTUs, minRTTStampMs              uint32
	round, nextDelivered                 uint32
	roundDelivered, roundLosses          uint32
	roundPeak, startupBaseline           uint32
	stalledRounds                        uint8
	probeRounds, cleanRounds, lossStreak uint8
	contesting, sawFlatLoss              bool
	prevSRTTUs, extraAcked               uint32

	targetRate, safeRate                  uint32 // units of 64 bytes per second
	probeDelivered, probeDeadline         uint32
	probeStep                             int
	probeActive, probeCooldown, holdProbe bool
	preLossRate                           uint32
	episodeCut                            bool

	savedCwnd, refreshMinRTT, refreshDeadline uint32
	refreshDrained, refreshArmed              bool
}

type ackIn struct {
	nowUs, currentPacingRate                   uint64
	delivered, priorDelivered                  uint32
	rsDeliveredBytes                           uint64
	rsIntervalUs, rsRTTUs, rsLosses            int32
	ackedPackets, srttUs, mss                  uint32
	cwnd, cwndClamp, ssthresh, packetsInFlight uint32
	caState                                    caState
	isAppLimited, isCwndLimited                bool
	ecn                                        bool
}

type ackOut struct {
	pacingRate uint64
	cwnd       uint32
}

func (c *coreState) init(nowUs uint64, srttUs, cwnd, mss uint32) uint64 {
	*c = coreState{minRTTStampMs: nowMs(nowUs), probeStep: 1}
	return cwndToRateBps(cwnd, mss, srttUs, startupGain, 0)
}

func rateToPackets(rate, rttUs, mss uint32) uint32 {
	denominator := bwUsecNum * uint64(safeMSS(mss))
	numerator := uint64(rate) * uint64(rttUs)
	packets := numerator / denominator
	if numerator%denominator != 0 {
		packets++
	}
	return uint32(min(packets, uint64(u32Max)))
}

func (c *coreState) bdpPkts(mss uint32) uint32 {
	return max(minCwndPackets, rateToPackets(c.bw.get(), c.minRTTUs, mss))
}

func (c *coreState) isQueueLow(rttUs uint32) bool {
	if c.minRTTUs == 0 || rttUs == 0 {
		return true
	}
	return uint64(rttUs) <= uint64(c.minRTTUs)+max(uint64(c.minRTTUs)/4, 1500)
}

func (c *coreState) measure(in *ackIn) (uint32, bool) {
	newRound := in.ackedPackets > 0 && int32(in.priorDelivered-c.nextDelivered) >= 0
	if newRound {
		c.nextDelivered = in.delivered
		c.round++
	}
	var sample uint32
	if in.rsIntervalUs > 0 && in.rsDeliveredBytes > 0 {
		bytes := min(in.rsDeliveredBytes, u64Max/bwUsecNum)
		sample = uint32(min(bytes*bwUsecNum/uint64(in.rsIntervalUs), uint64(u32Max)))
		if !in.isAppLimited || sample >= c.bw.get() {
			c.bw.runningMax(8, c.round, sample)
		}
	}
	return sample, newRound
}

func (c *coreState) finishRound(in *ackIn) {
	measured := c.bw.get()
	if c.mode == modeStartup {
		queued := !c.isQueueLow(in.srttUs)
		heavyLoss := (queued && c.roundLosses >= 4 && uint64(c.roundLosses)*100 >= uint64(c.roundDelivered)*5) ||
			(c.roundLosses >= 8 && uint64(c.roundLosses)*100 >= uint64(c.roundDelivered)*15)
		if measured != 0 && !in.isAppLimited {
			if uint64(measured)*4 >= uint64(c.startupBaseline)*5 {
				c.startupBaseline = measured
				c.stalledRounds = 0
			} else {
				c.stalledRounds++
			}
		}
		severeQueue := c.round >= 4 && c.minRTTUs > 0 && uint64(in.srttUs)*4 > uint64(c.minRTTUs)*9 &&
			uint64(in.srttUs) > uint64(c.minRTTUs)+35000
		if in.ecn || heavyLoss || severeQueue || c.stalledRounds >= 3 || (queued && c.stalledRounds >= 2) {
			c.mode = modeProbe
			c.targetRate = measured
			if heavyLoss || in.ecn {
				c.targetRate = scaleRate(measured, 88)
			}
			c.stalledRounds = 0
		}
	} else if c.mode == modeProbe && !in.isAppLimited && c.roundPeak > 0 {
		if c.probeRounds < 255 {
			c.probeRounds++
		}
		if c.roundLosses == 0 {
			if c.cleanRounds < 255 {
				c.cleanRounds++
			}
			if c.cleanRounds >= 3 {
				c.lossStreak = 0
			}
		} else {
			c.cleanRounds = 0
		}
		// Consecutive delivery shortfalls under queue pressure indicate a smaller pipe.
		if !c.isQueueLow(in.srttUs) && uint64(c.roundPeak)*100 < uint64(measured)*85 {
			c.stalledRounds++
			if c.stalledRounds >= 2 {
				c.cancelProbe()
				c.targetRate = min(c.targetRate, c.roundPeak)
				c.bw.reset(c.round, c.roundPeak)
				c.preLossRate = 0
				c.stalledRounds = 0
			}
		} else {
			c.stalledRounds = 0
		}
	}
	c.roundPeak, c.roundDelivered, c.roundLosses = 0, 0, 0
}

func (c *coreState) cancelProbe() {
	if c.probeActive {
		c.targetRate = c.safeRate
		c.probeActive, c.holdProbe = false, false
	}
}

func (c *coreState) advanceProbe(in *ackIn, sample uint32, newRound bool) {
	if in.caState >= caCWR || c.stalledRounds > 0 {
		c.cancelProbe()
		return
	}
	now := nowMs(in.nowUs)
	rttMs := max(in.srttUs/1000, 1)
	flat := c.isQueueLow(in.srttUs) && (in.rsRTTUs <= 0 || c.isQueueLow(uint32(in.rsRTTUs)))
	expired := int32(now-c.probeDeadline) >= 0
	stableHold := in.caState == caOpen && c.cleanRounds >= 3 && c.roundLosses == 0 &&
		in.rsLosses == 0 && c.preLossRate <= c.targetRate && in.srttUs <= c.prevSRTTUs &&
		in.rsRTTUs > 0 && uint32(in.rsRTTUs) <= in.srttUs
	if c.probeActive {
		feedbackOK := flat && in.rsLosses == 0
		if c.holdProbe {
			feedbackOK = stableHold
		}
		if int32(now-c.probeDeadline) <= 0 && feedbackOK && !in.isAppLimited && in.rsRTTUs > 0 &&
			int32(in.priorDelivered-c.probeDelivered) >= 0 &&
			uint64(sample) > uint64(c.safeRate)+uint64(c.safeRate>>8) {
			c.targetRate = min(sample, c.targetRate)
			if c.holdProbe {
				c.probeDeadline = now + 2*rttMs
				c.probeCooldown = true
			} else {
				c.probeStep = min(c.probeStep+1, 5)
			}
			c.probeActive, c.holdProbe = false, false
		} else if expired || !feedbackOK || in.isAppLimited {
			cooldown := rttMs
			if c.holdProbe {
				cooldown *= 8
			}
			c.cancelProbe()
			c.probeStep = max(c.probeStep-1, 0)
			c.probeDeadline = now + cooldown
			c.probeCooldown = true
		}
		return
	}
	if in.rsLosses > 0 || in.isAppLimited || in.ackedPackets == 0 || in.rsRTTUs <= 0 {
		return
	}
	if !flat && c.probeRounds >= 3 && c.prevSRTTUs > 0 &&
		uint64(in.srttUs) > uint64(c.minRTTUs)*2 &&
		uint64(in.srttUs) > uint64(c.prevSRTTUs)+max(uint64(c.minRTTUs)/16, 1000) &&
		uint32(in.rsRTTUs) > in.srttUs {
		c.contesting = true
	}
	hold := !c.contesting && uint64(in.srttUs)*100 > uint64(c.minRTTUs)*holdDelayPercent && c.minRTTUs > 0
	if hold {
		if measured := c.bw.get(); measured > 0 {
			c.targetRate = min(c.targetRate, measured)
		}
		if !stableHold || !newRound {
			return
		}
	}
	if c.probeCooldown && !expired {
		return
	}
	c.probeCooldown = false
	if c.targetRate == 0 {
		c.targetRate = c.bw.get()
	}
	if c.targetRate == 0 {
		return
	}
	if flat && c.preLossRate > c.targetRate && c.lossStreak < 2 {
		gap := uint64(c.preLossRate - c.targetRate)
		flight := uint64(max(in.cwnd, c.bdpPkts(in.mss)))
		increase := min(gap, max(1, gap*uint64(in.ackedPackets)*2/flight))
		c.targetRate += uint32(increase)
		return
	}
	if !hold && (!flat || c.contesting || c.sawFlatLoss) {
		c.advanceContinuousProbe(in, flat)
		return
	}
	steps := [...]uint32{6, 12, 24, 48, 56, 64}
	gain := steps[c.probeStep]
	if hold {
		gain = 8
	}
	increase := max(uint64(c.targetRate)*uint64(gain)>>gainShift, 1)
	candidate := uint32(min(uint64(c.targetRate)+increase, uint64(u32Max)))
	if candidate > c.targetRate {
		c.safeRate, c.targetRate = c.targetRate, candidate
		c.probeDelivered = in.delivered
		c.probeDeadline = now + 2*rttMs
		c.probeActive, c.holdProbe = true, hold
	}
}

// Once a flow sees persistent loss or competes for a standing queue, spread
// probe traffic across ACKs instead of sending a short burst above target.
func (c *coreState) advanceContinuousProbe(in *ackIn, flat bool) {
	flight := uint64(max(in.cwnd, c.bdpPkts(in.mss)))
	measured := uint64(c.bw.get())
	gain := uint64(64)
	capRate := measured * 320 >> gainShift
	if flat && c.lossStreak >= 2 {
		gain = 6
	} else if flat && c.cleanRounds >= 3 {
		gain = 128
	}
	if c.contesting {
		rtt := uint64(max(c.minRTTUs, 1000))
		packetRate := uint64(safeMSS(in.mss)) * bwUsecNum / rtt
		capRate = max(measured*312>>gainShift, measured+16*packetRate)
		if !flat {
			gain = 8
			increase := 8 * packetRate * uint64(in.ackedPackets) / flight
			rate := uint64(c.targetRate)
			next := rate + max(1, increase, (rate*gain>>gainShift)*uint64(in.ackedPackets)/flight)
			c.targetRate = uint32(min(next, capRate, uint64(u32Max)))
			return
		}
	}
	rate := uint64(c.targetRate)
	increase := max(1, (rate*gain>>gainShift)*uint64(in.ackedPackets)/flight)
	c.targetRate = uint32(min(rate+increase, max(rate, capRate), uint64(u32Max)))
}

func (c *coreState) updateRTT(in *ackIn) {
	if in.rsRTTUs <= 0 || c.mode == modeProbeRTT {
		return
	}
	now, rtt := nowMs(in.nowUs), uint32(in.rsRTTUs)
	if c.minRTTUs == 0 || rtt <= c.minRTTUs {
		c.minRTTUs, c.minRTTStampMs = rtt, now
		return
	}
	if c.mode != modeProbe || in.caState >= caCWR || now-c.minRTTStampMs < 10000 {
		return
	}
	if c.isQueueLow(rtt) && c.isQueueLow(in.srttUs) {
		c.minRTTStampMs = now
		return
	}
	if in.isAppLimited {
		return
	}
	c.cancelProbe()
	c.mode = modeProbeRTT
	c.savedCwnd = in.cwnd
	c.refreshMinRTT = 0
	c.refreshDrained, c.refreshArmed = false, false
	c.refreshDeadline = now + max(160, 2*(in.srttUs/1000))
}

func (c *coreState) refreshRTT(in *ackIn) uint32 {
	now := nowMs(in.nowUs)
	target := max(minCwndPackets, c.bdpPkts(in.mss)/2)
	if in.packetsInFlight <= target {
		c.refreshDrained = true
	}
	if c.refreshDrained && in.rsRTTUs > 0 {
		rtt := uint32(in.rsRTTUs)
		if c.refreshMinRTT == 0 || rtt < c.refreshMinRTT {
			c.refreshMinRTT = rtt
		}
	}
	expired := int32(now-c.refreshDeadline) >= 0
	if !c.refreshArmed {
		if c.refreshDrained || expired {
			c.refreshArmed = true
			c.refreshDeadline = now + max(160, (in.srttUs+999)/1000)
		}
		return max(target, min(in.cwnd, in.packetsInFlight+in.ackedPackets))
	}
	if expired {
		if c.refreshMinRTT > 0 {
			c.minRTTUs = c.refreshMinRTT
		}
		c.minRTTStampMs = now
		c.mode = modeProbe
		return max(in.cwnd, c.savedCwnd)
	}
	return target
}

func scaleRate(value, percent uint32) uint32 {
	return uint32(uint64(value) * uint64(percent) / 100)
}

func (c *coreState) ssthresh(cwnd, mss, srttUs uint32, queued bool) uint32 {
	bdp := c.bdpPkts(mss)
	flat := !queued && c.isQueueLow(srttUs)
	if c.mode == modeStartup && flat {
		return max(cwnd, bdp)
	}
	if c.mode != modeStartup && !c.episodeCut {
		c.cancelProbe()
		c.probeStep = 0
		measured := c.bw.get()
		current := c.targetRate
		if current == 0 {
			current = measured
		}
		if flat {
			c.preLossRate = max(c.preLossRate, current)
			c.sawFlatLoss = true
			c.cleanRounds = 0
			c.lossStreak = min(c.lossStreak+1, 15)
			c.targetRate = max(scaleRate(current, 95), scaleRate(measured, 95))
		} else {
			if measured > 0 {
				current = min(current, measured)
			}
			c.targetRate = scaleRate(current, 88)
			c.preLossRate = 0
			c.lossStreak = 0
			c.cleanRounds = 0
			c.contesting = c.contesting || c.probeRounds >= 2
		}
		c.episodeCut = true
	}
	if flat {
		floor := min(uint64(cwnd), uint64(bdp)+uint64(bdp)/8+4)
		return max(minCwndPackets, scaleRate(cwnd, 95), uint32(floor))
	}
	return max(minCwndPackets, scaleRate(cwnd, 88))
}

func (c *coreState) onStateChange(state caState, nowUs uint64) {
	if state < caCWR {
		c.episodeCut = false
	} else if c.mode == modeProbeRTT {
		c.mode = modeProbe
		c.minRTTStampMs = nowMs(nowUs)
	}
}

func (c *coreState) onIdle() {
	c.cancelProbe()
	c.probeCooldown = false
}

func (c *coreState) updatePacingRate(in *ackIn, cwnd uint32) uint64 {
	rtt := in.srttUs
	if rtt == 0 {
		rtt = defaultInitRTTUs
	}
	measured := c.bw.get()
	switch c.mode {
	case modeStartup:
		rate := max(bwToRateBps(measured, startupGain, 0), cwndToRateBps(cwnd, in.mss, rtt, startupGain, 0))
		if in.caState < caCWR || c.isQueueLow(in.srttUs) && !in.ecn {
			return max(rate, in.currentPacingRate)
		}
		return cwndToRateBps(cwnd, in.mss, rtt, steadyGain, 0)
	case modeProbeRTT:
		if measured > 0 {
			return bwToRateBps(measured, probeRTTGain, 0)
		}
		return cwndToRateBps(cwnd, in.mss, rtt, probeRTTGain, 0)
	default:
		rate := c.targetRate
		if rate == 0 {
			return cwndToRateBps(cwnd, in.mss, rtt, steadyGain, 0)
		}
		gain := steadyGain
		bdp := uint64(c.bdpPkts(in.mss))
		if c.stalledRounds > 0 && !c.isQueueLow(rtt) && c.roundPeak > 0 {
			rate = c.roundPeak
		} else if !c.contesting && in.caState == caOpen && c.minRTTUs != 0 &&
			uint64(rtt) > uint64(c.minRTTUs)*2 && uint64(rtt) > uint64(c.minRTTUs)+20000 &&
			(c.roundPeak == 0 || uint64(c.roundPeak) >= uint64(measured)*236>>8) {
			gain = 244
		} else if !c.contesting && in.caState < caCWR && !c.isQueueLow(rtt) &&
			(c.probeRounds < 3 || rtt > c.prevSRTTUs || in.rsRTTUs > 0 && uint32(in.rsRTTUs) > rtt) &&
			uint64(in.packetsInFlight) > bdp+bdp/4+4 && uint64(c.roundPeak) >= uint64(measured)*243>>8 {
			gain = 218
		}
		return bwToRateBps(rate, gain, 0)
	}
}

func (c *coreState) targetWindow(in *ackIn, bdp uint32) uint64 {
	rtt := c.minRTTUs
	if rtt == 0 {
		rtt = in.srttUs
	}
	if in.srttUs > rtt {
		gain := uint64(474)
		if c.contesting {
			gain = 1024
		}
		rtt = uint32(min(uint64(in.srttUs), uint64(rtt)*gain/256))
	}
	flight := uint64(rateToPackets(max(c.targetRate, c.bw.get()), rtt, in.mss))
	headroom := flight / 8
	if c.contesting {
		headroom = flight / 4
	}
	return max(uint64(bdp), flight+max(4, headroom)+uint64(c.extraAcked))
}

func (c *coreState) onAck(in *ackIn, out *ackOut) {
	sample, newRound := c.measure(in)
	c.updateRTT(in)
	c.roundDelivered += in.ackedPackets
	c.roundLosses += uint32(max(0, in.rsLosses))
	if !in.isAppLimited {
		c.roundPeak = max(c.roundPeak, sample)
	}
	if newRound {
		c.finishRound(in)
		c.extraAcked /= 2
	}
	if sample > 0 && !in.isAppLimited {
		expected := rateToPackets(c.bw.get(), uint32(in.rsIntervalUs), in.mss)
		if in.ackedPackets > expected {
			c.extraAcked = max(c.extraAcked, min(in.ackedPackets-expected, c.bdpPkts(in.mss)/4))
		}
	}
	if c.mode == modeProbe {
		c.advanceProbe(in, sample, newRound)
	}
	cwnd := uint64(in.cwnd)
	acked := uint64(in.ackedPackets)
	bdp := c.bdpPkts(in.mss)
	active := !in.isAppLimited || in.isCwndLimited || in.packetsInFlight >= in.cwnd/2
	switch {
	case in.caState == caLoss:
		if cwnd < uint64(in.ssthresh) {
			cwnd = min(cwnd+acked, uint64(in.ssthresh))
		}
	case c.mode == modeProbeRTT:
		cwnd = uint64(c.refreshRTT(in))
	case c.mode == modeStartup:
		if active && acked > 0 {
			target := cwnd + acked
			if c.bw.get() > 0 && in.delivered > 20 {
				target = (uint64(bdp) * uint64(startupGain) >> gainShift) + 4
			}
			if in.caState >= caCWR && (!c.isQueueLow(in.srttUs) || in.ecn) {
				target = uint64(in.ssthresh)
			}
			if cwnd < target {
				cwnd = min(cwnd+acked, target)
			}
		}
	case in.caState >= caCWR && (!c.isQueueLow(in.srttUs) || in.ecn):
		target := uint64(in.ssthresh)
		if cwnd > target {
			decrease := max(1, acked*(cwnd-target)/uint64(max(in.packetsInFlight, 1)))
			cwnd -= min(cwnd-target, decrease)
		}
	case active && acked > 0:
		target := c.targetWindow(in, bdp)
		if c.isQueueLow(in.srttUs) && c.stalledRounds == 0 {
			cwnd = max(cwnd, uint64(bdp))
		}
		if cwnd < target {
			cwnd = min(cwnd+acked, target)
		} else if cwnd > target+max(uint64(bdp)/2, 8) {
			cwnd -= min(acked, cwnd-target)
		}
	}
	out.cwnd = uint32(min(max(cwnd, minCwndPackets), uint64(max(in.cwndClamp, minCwndPackets))))
	out.pacingRate = c.updatePacingRate(in, out.cwnd)
	if c.mode == modeProbe {
		c.prevSRTTUs = in.srttUs
	}
}

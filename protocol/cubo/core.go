package cubo

import "math/bits"

const (
	u32Max           = ^uint32(0)
	u64Max           = ^uint64(0)
	usecPerSec       = uint64(1_000_000)
	minCwndPkts      = uint32(4)
	startupGain      = 896
	probeLossPercent = 8
)

type caState uint8

const (
	caOpen caState = iota
	caRecovery
	caCWR
	caLoss
)

type phase uint8

const (
	phaseFastStart phase = iota
	phaseDrain
	phaseCruise
	phaseActiveProbe
	phaseRefRTT
)

type ackIn struct {
	now                                               uint64
	rtt, srtt, sendSpan, ackSpan, interval, mss       uint32
	delivered, prior, acked, lost, sample, sampleLost uint32
	bytes, pace, limit                                uint64
	totalBytes                                        uint64
	flight, cwnd, clamp                               uint32
	state                                             caState
	limited, idle                                     bool
	pressure                                          uint8
}

type ackOut struct {
	pace           uint64
	cwnd, ssthresh uint32
}

type round struct {
	delivered, lost, high, measured          uint32
	raw, peak                                uint32
	limited, echo, refEcho, aboveLow, noLift bool
	pressure                                 uint8
}

type feedback struct {
	high, moderate, severe, random, persist, down, shallow bool
}

// 按 libcubo v2 的交付轮次更新，带宽单位为 64 字节/秒，时间单位为微秒。
type coreState struct {
	history                                          [16]uint32
	index                                            uint8
	bw, rtt, next                                    uint32
	refreshed, since                                 uint64
	baseline, rawBase, suspect, savedCwnd, candidate uint32
	phase                                            phase
	step, streak, stall, samples, backoff, jitter    uint8
	low, soft, slow, refresh, tried, cut             bool
	round
	prev    feedback
	restart bool
	start   startup
}

func sat(v uint64) uint32 { return uint32(min(v, uint64(u32Max))) }

func quantize(v uint32) uint32 {
	shift := max(0, bits.Len32(v)-20)
	return v >> shift << shift
}

func (c *coreState) remember(v uint32) {
	v = quantize(v)
	old := c.history[c.index]
	c.history[c.index] = v
	c.index = (c.index + 1) & 15
	if v >= c.bw {
		c.bw = v
	} else if old == c.bw {
		c.bw = 0
		for _, b := range c.history {
			c.bw = max(b, c.bw)
		}
	}
}

func (c *coreState) measure(a *ackIn) bool {
	bw := max(c.bw, c.peak)
	var bdp uint32
	if bw > 0 && c.rtt > 0 && a.mss > 0 {
		bdp = packets(bw, c.rtt, a.mss)
	}
	thresh := max(4, a.cwnd/4)
	if bdp > 0 {
		thresh = max(4, bdp/4)
	}
	low := a.flight <= thresh || c.phase == phaseRefRTT && a.flight <= max(16, a.cwnd)
	r := a.rtt
	if r > 0 && a.srtt > 0 && c.rtt > 0 && !a.idle && c.phase != phaseDrain && c.phase != phaseRefRTT {
		j := uint64(c.jitter) * 500
		if r < a.srtt {
			dev := uint64(a.srtt - r)
			if dev > j {
				j = (j + dev) / 2
			} else {
				j = (15*j + dev) / 16
			}
		} else if uint64(r) <= uint64(c.rtt)+max(2000, uint64(c.rtt)/40) {
			j = 15 * j / 16
		}
		c.jitter = uint8(min(255, (j+250)/500))
	}
	if !low {
		c.low = false
	}
	if a.lost != 0 {
		c.samples, c.low = 0, true
	}
	if r == 0 || a.idle {
		return false
	}
	if r > c.rtt && c.rtt != 0 {
		if !low || c.low {
			return false
		}
		c.low = true
		lo := min(r, c.candidate)
		upper := uint64(c.candidate) * (1000 + uint64(max(2, c.samples)-2))
		if c.samples == 0 || max(upper, 1000*uint64(r)) > 1050*uint64(lo) {
			c.candidate, c.samples = r, 1
			return false
		}
		if c.samples == 1 {
			c.samples = 2 + uint8((1000*uint64(max(r, c.candidate)-lo)+uint64(lo)-1)/uint64(lo))
			c.candidate = lo
			return false
		}
		r, c.candidate = lo, lo
	}
	c.rtt, c.refreshed, c.samples, c.tried = r, a.now, 0, false
	return true
}

func (c *coreState) lowLoss() bool {
	return !c.prev.shallow && c.lost > 0 && c.delivered > 0 && c.measured > 0 &&
		(c.delivered < 8 || 4*c.measured >= c.delivered) && !c.aboveLow
}

// 随机丢包时只凭未补偿的交付率判断增长，避免探测溢出反复抬高峰值。
func (c *coreState) capCompensation(raw uint32) bool {
	if c.phase != phaseFastStart && c.phase != phaseActiveProbe {
		return false
	}
	if c.prev.random && c.rawBase != 0 {
		return uint64(raw)*50 <= uint64(c.rawBase)*51
	}
	return raw <= c.bw
}

func (c *coreState) finish(a *ackIn) bool {
	d, l := c.delivered, c.lost
	n, b, p := d+l, uint64(c.bw), uint64(c.peak)
	valid := p > 0 && d > 0 && !c.limited && !c.echo
	f := feedback{high: 100*c.high > 85*c.measured}
	f.persist = f.high && c.prev.high && p*100 <= b*105
	raw := uint64(c.raw)
	offered := !c.echo || raw*uint64(n)*100 >= b*uint64(d)*74
	f.shallow = raw > 0 && !c.limited && offered && !f.high && d >= 32 && l >= d && c.measured == d && !c.noLift && raw*100 < b*74
	rtt := a.rtt
	if rtt == 0 {
		rtt = c.rtt
	}
	flat := !c.aboveLow && c.noLift && (a.rtt == 0 || !liftedRTT(uint64(a.rtt), uint64(c.rtt)))
	overflow := (c.phase == phaseFastStart || c.phase == phaseActiveProbe) &&
		b > 0 && raw > 0 && rtt > 0 && flat && !c.limited &&
		!c.prev.random && !f.high && !f.shallow && d >= 32 &&
		100*raw >= 98*b && 100*raw < 105*b &&
		100*uint64(l) > probeLossPercent*uint64(n) &&
		10*uint64(a.flight) > 11*uint64(packets(uint32(raw), rtt, a.mss))
	switch {
	case overflow:
		p = raw
	case f.shallow:
		p, f.moderate = raw, true
	case c.lowLoss() ||
		c.prev.random && !f.high && l > 0 && d > 0 && c.measured > 0 &&
			(d < 8 || 4*c.measured >= d) &&
			(a.srtt == 0 || c.rtt == 0 || 100*uint64(a.srtt) <= 125*uint64(c.rtt)):
		f.random = true
		// 区间缺少丢包数时，按完整交付轮补偿；轻排空不再重算溢出丢包。
		burst := c.phase == phaseFastStart && b > 0 && raw > b && !c.noLift &&
			!c.prev.random && !c.prev.moderate && !c.prev.severe && d >= 32 && l*4 >= d
		if a.sampleLost == 0 && !burst && raw > 0 && a.pace > 0 &&
			!(c.phase == phaseDrain && c.start.delivery > 0) &&
			a.state < caCWR && !c.limited {
			comp := min(raw*uint64(n)/uint64(d), a.pace/64, uint64(u32Max))
			if (c.phase == phaseCruise && raw <= b) || c.capCompensation(c.raw) {
				comp = min(comp, b)
			}
			p = max(p, comp)
		}
	case d >= 32 && (17*l >= 3*d || f.high && 24*l >= d):
		f.severe = true
	default:
		f.moderate = f.persist
	}
	if !f.high && 5*l > n && p > 0 && d > 0 && !c.limited {
		c.streak = min(c.streak+1, 3)
		c.soft = c.soft || c.streak == 3
	} else {
		c.streak = 0
	}
	drop := d > 0 && p > 0 && !c.limited && !c.refEcho && c.phase != phaseRefRTT && !c.refresh && f.high && p*10 < b*7
	if (c.phase != phaseFastStart && f.shallow) || drop {
		if c.suspect > 0 {
			clear(c.history[:])
			c.bw = 0
			c.remember(sat(max(p, uint64(c.suspect)) * 105 / 100))
			c.suspect, f.down = 0, true
			c.rawBase, c.backoff = c.raw, 0
		} else {
			c.suspect = quantize(uint32(p))
		}
	} else {
		c.suspect = 0
	}
	if !f.down {
		if valid && !(f.random && p < b) {
			c.remember(uint32(p))
		} else if !valid && p > b {
			c.index = (c.index - 1) & 15
			c.remember(uint32(p))
		}
	}
	if c.raw != 0 && !f.down && c.phase == phaseCruise {
		c.rawBase = c.raw
	}
	if uint64(c.bw) > b && uint64(c.bw)*20 >= b*21 {
		c.backoff = 0
	}
	// QUIC 多流复用长连接：整轮发送都有余量才允许重新起速，排空和拥塞降速不算应用空闲。
	if d > 0 && c.pressure == 0 && l == 0 && !f.high && !c.echo && a.state == caOpen &&
		c.canRestart() {
		c.restart = true
	}
	if c.phase == phaseFastStart && valid && raw > 0 {
		if raw*10 >= uint64(c.baseline)*11 {
			c.baseline, c.stall = c.raw, 0
		} else {
			c.stall = min(3, c.stall+1)
		}
	}
	c.prev, c.round = f, round{}
	return overflow
}

func deliveryRate(bytes uint64, span uint32) uint32 {
	if bytes > uint64(u32Max)*uint64(span)/15625 {
		return u32Max
	}
	return uint32(bytes * 15625 / uint64(span))
}

func liftedRTT(r, base uint64) bool {
	return r >= base+max(5000, (base+19)/20)
}

func (c *coreState) probeOverflow(a *ackIn, raw uint32) bool {
	ackSpan := a.ackSpan
	if ackSpan == 0 {
		ackSpan = a.interval
	}
	if (c.phase != phaseFastStart && c.phase != phaseActiveProbe) ||
		raw == 0 || a.rtt == 0 || liftedRTT(uint64(a.rtt), uint64(c.rtt)) || c.limited ||
		a.sample < 32 || a.sample != a.acked || a.sample != c.delivered ||
		ackSpan < c.rtt || 100*uint64(raw) < 98*uint64(c.bw) || 100*uint64(raw) >= 105*uint64(c.bw) {
		return false
	}
	lost := uint64(a.sampleLost)
	if lost == 0 {
		lost = uint64(c.lost)
	}
	return 100*lost > probeLossPercent*(uint64(a.sample)+lost) &&
		10*uint64(a.flight) > 11*uint64(packets(raw, a.rtt, a.mss))
}

func (c *coreState) sampleRate(a *ackIn, overflowed *bool) uint32 {
	c.pressure = min(2, c.pressure+a.pressure)
	c.limited = c.limited || a.limited || a.idle
	c.echo = c.echo || c.phase == phaseDrain || c.phase == phaseRefRTT || c.refresh
	if c.phase == phaseRefRTT || c.refresh {
		c.refEcho = true
	}
	d, l := a.acked, a.lost
	for uint64(c.delivered)+uint64(d) > 65535 || uint64(c.lost)+uint64(l) > 65535 {
		c.delivered >>= 1
		c.lost >>= 1
		c.measured >>= 1
		c.high >>= 1
		d >>= 1
		l >>= 1
	}
	c.delivered += d
	c.lost += l
	r, base := uint64(a.rtt), uint64(c.rtt)
	lifted := liftedRTT(r, base)
	highThresh := base + max(8000, base/4)
	if r > 0 && a.acked > 0 && !a.idle {
		c.measured += d
		c.noLift = c.noLift || !lifted
		if 10*r > 11*base && (a.acked >= 16 && 8*d >= c.delivered ||
			a.srtt > 0 && 10*uint64(a.srtt) > 11*base || r > highThresh) {
			c.aboveLow = true
		}
		if r > highThresh {
			c.high += d
		}
	}
	span := max(a.sendSpan, a.ackSpan, a.interval)
	if a.acked == 0 || span == 0 || base == 0 || a.sample == 0 || a.mss == 0 || a.idle {
		return 0
	}
	span = max(span, c.rtt)
	v := deliveryRate(a.bytes, span)
	if v > c.raw {
		c.raw = quantize(v)
	}
	if overflowed != nil && !*overflowed {
		*overflowed = c.probeOverflow(a, v)
	}
	slost := uint64(a.sampleLost)
	if slost == 0 && c.lost > 0 && c.delivered >= 16 && !c.echo &&
		!(lifted && 2*c.lost >= c.delivered) &&
		(c.lowLoss() || c.prev.random && !c.prev.shallow) {
		slost = uint64(a.sample) * uint64(c.lost) / uint64(c.delivered)
	}
	lowRTT := 10*r <= 11*base
	if c.prev.random {
		lowRTT = r <= highThresh
	}
	if (overflowed == nil || !*overflowed) && slost > 0 && r > 0 && lowRTT && a.pace > 0 && a.state < caCWR && !c.limited && !c.prev.shallow {
		burst := c.phase == phaseFastStart && c.bw > 0 && v > c.bw && r > base && !c.prev.random && !c.prev.moderate && !c.prev.severe && a.sample >= 32 && slost*4 >= uint64(a.sample)
		overflow := lifted && slost >= uint64(a.sample) && uint64(v)*100 < uint64(c.bw)*74
		if !burst && !overflow {
			capRate := sat(a.pace / 64)
			if (c.phase == phaseCruise && v <= c.bw) || c.capCompensation(v) {
				capRate = min(capRate, c.bw)
			}
			extra := slost * uint64(a.mss)
			v = min(capRate, deliveryRate(a.bytes+min(extra, u64Max-a.bytes), span))
		}
	}
	if v > c.peak {
		c.peak = quantize(v)
	}
	return v
}

func (c *coreState) baseProbeGain() uint32 {
	if c.soft {
		return 307
	}
	return [4]uint32{320, 410, 512, 614}[c.step-1]
}

func (c *coreState) probeGain() uint32 {
	g := c.baseProbeGain()
	if c.lowLoss() && c.delivered >= 8 && !c.limited {
		if c.phase == phaseActiveProbe && c.baseline > 0 && uint64(c.raw)*100 >= uint64(c.baseline)*98 {
			return g
		}
		den := 100 * c.delivered
		dyn := (256*112*uint64(c.delivered+c.lost) + uint64(den) - 1) / uint64(den)
		g = max(g, uint32(min(dyn, startupGain)))
	}
	return g
}

func (c *coreState) enter(now uint64, p phase, slow bool) {
	c.phase, c.since, c.slow, c.refresh = p, now, slow, false
	c.start = startup{}
	if p == phaseFastStart {
		c.restart = false
		c.baseline, c.stall, c.backoff, c.step = 0, 0, 0, 1
	}
	if p == phaseActiveProbe {
		c.baseline = max(c.bw, c.peak)
		c.rawBase = max(c.rawBase, c.raw)
	}
}

func (c *coreState) lightDrain(now uint64) {
	delivery := c.start.delivery
	c.enter(now, phaseDrain, false)
	c.start.delivery = delivery
}

// 恢复期仅在存在真实排队拥塞时限制加速，避免随机丢包锁死起步与探测。
func (c *coreState) recoveryCongested(a *ackIn) bool {
	return c.prev.persist || c.prev.severe || c.prev.shallow ||
		c.rtt > 0 && a.srtt > 0 && 100*uint64(a.srtt) > 125*uint64(c.rtt)
}

func (c *coreState) decide(a *ackIn, bdp uint32, boundary, fresh bool, v, b uint32, probe, overflowed bool) {
	now, f := a.now, c.prev
	var t uint64
	if now > c.since {
		t = now - c.since
	}
	r := uint64(c.rtt)
	switch {
	case a.state >= caCWR:
		if c.phase != phaseDrain || !c.slow {
			c.step = 1
			c.enter(now, phaseDrain, true)
		}
		return
	case overflowed:
		c.step = 1
		c.backoff = min(3, c.backoff+1)
		c.enter(now, phaseDrain, false)
		c.start.delivery = v
		return
	case c.phase == phaseFastStart:
		if c.start.brake(a, c.rtt, c.phase, c.jitter) {
			c.lightDrain(now)
		} else if c.stall >= 3 || (boundary && (f.persist || f.severe)) {
			drain := a.flight > bdp || f.persist || f.severe
			if drain {
				c.enter(now, phaseDrain, true)
			} else {
				c.enter(now, phaseCruise, false)
			}
		}
		return
	case boundary && c.phase != phaseDrain && (f.down || f.shallow):
		if f.down {
			c.step = 1
		}
		c.enter(now, phaseCruise, false)
		return
	case boundary && f.severe && c.phase != phaseDrain && (c.phase != phaseCruise || f.high):
		c.step = 1
		c.enter(now, phaseDrain, true)
		return
	case r == 0 || b == 0:
		return
	}
	switch c.phase {
	case phaseDrain:
		// 接收窗口耗尽也会压低在途量，提前结束排空还需确认延迟已回落。
		drained := a.acked > 0 && a.rtt > 0 && uint64(a.flight)*20 <= uint64(bdp)*21 &&
			!liftedRTT(uint64(max(a.rtt, a.srtt)), r)
		if drained || c.slow && t*2 >= r*3 || !c.slow && t >= r || (boundary && f.down) {
			c.enter(now, phaseCruise, c.slow)
		}
	case phaseCruise:
		if fresh {
			c.refresh = false
		}
		if a.limited || a.idle {
			c.backoff = 0
			return
		}
		if boundary && f.persist && t >= 2*r {
			c.enter(now, phaseDrain, false)
			return
		}
		if a.state != caOpen && !probe {
			return
		}
		wait := 1 + uint64(c.backoff)
		if c.slow {
			wait = max(wait, 2)
		}
		var age uint64
		if now > c.refreshed {
			age = now - c.refreshed
		}
		switch {
		case age >= 45_000_000 && uint64(a.srtt)*10 > r*13:
			c.enter(now, phaseRefRTT, false)
		case age >= 20_000_000 && !c.tried:
			c.tried, c.refresh, c.since = true, true, now
		case t >= r && c.refresh:
			c.refresh = false
		case t >= wait*r && !f.moderate:
			c.enter(now, phaseActiveProbe, false)
		}
	case phaseActiveProbe:
		severeQueue := a.rtt > 0 && uint64(a.rtt) > r+max(30000, r/2) &&
			c.measured > 0 && 2*c.high > c.measured
		if boundary && f.persist || severeQueue {
			c.backoff = min(3, c.backoff+1)
			c.step = 1
			c.enter(now, phaseDrain, true)
			return
		}
		if 4*t >= 3*r && c.start.brake(a, c.rtt, c.phase, c.jitter) {
			c.step = max(1, c.step-1)
			c.lightDrain(now)
			return
		}
		if a.state == caRecovery && !probe {
			if t >= 2*r {
				c.enter(now, phaseCruise, false)
			}
			return
		}
		if a.limited || a.idle {
			if 2*t >= 3*r {
				c.enter(now, phaseCruise, false)
			}
			return
		}
		if f.moderate {
			return
		}
		targetG := c.baseProbeGain()
		probeLimit := uint64(3)
		if c.soft {
			probeLimit = 4
		}
		if c.soft && t <= 2*r && uint64(v)*10 >= 11*uint64(c.baseline) {
			c.soft = false
			c.backoff = 0
			c.enter(now, phaseActiveProbe, false)
		} else if t >= r {
			if 5120*uint64(b) >= uint64(c.baseline)*(5120+13*uint64(targetG-256)) {
				c.backoff = 0
				c.step = min(4, c.step+1)
				c.enter(now, phaseActiveProbe, false)
			} else if 2*t >= probeLimit*r {
				c.backoff = min(3, c.backoff+1)
				c.step = max(1, c.step-1)
				lossQueue := c.lost > 0 && !c.lowLoss() && !f.random
				queued := uint64(a.flight)*20 > uint64(bdp)*21 || lossQueue ||
					a.rtt > 0 && liftedRTT(uint64(a.rtt), r)
				if queued {
					c.enter(now, phaseDrain, false)
				} else {
					c.enter(now, phaseCruise, false)
				}
			}
		}
	case phaseRefRTT:
		if fresh || (c.samples > 0 && c.low) || (t >= 150000 && 2*t >= 5*r) {
			if !fresh {
				if c.samples > 0 {
					if now > 35_000_000 {
						c.refreshed = now - 35_000_000
					} else {
						c.refreshed = 0
					}
				} else {
					c.refreshed = now
					c.tried = false
				}
			}
			c.enter(now, phaseCruise, false)
		}
	}
}

func packets(bw, us, mss uint32) uint32 {
	div := 15625 * uint64(max(1, mss))
	product := uint64(bw) * uint64(us)
	if product == 0 {
		return 0
	}
	return sat((product-1)/div + 1)
}

func (c *coreState) onAck(a *ackIn) ackOut {
	if a.idle {
		a.rtt = 0
	}
	fresh := c.measure(a)
	boundary := a.acked > 0 && int32(a.prior-c.next) >= 0
	prevRaw := c.raw
	roundOverflow := false
	if boundary {
		roundOverflow = c.finish(a)
		c.next = a.delivered
	}
	overflowed := roundOverflow
	v := c.sampleRate(a, &overflowed)
	drainRate := v
	if roundOverflow {
		drainRate = prevRaw
	}
	if c.restart && c.canRestart() && c.pressure >= 2 && a.acked > 0 && !a.idle && !a.limited &&
		a.state < caCWR &&
		(c.rtt == 0 || uint64(a.srtt)*2 <= uint64(c.rtt)*3) {
		c.enter(a.now, phaseFastStart, false)
	}
	b := max(c.bw, c.peak, v)
	bdp := packets(b, c.rtt, a.mss)
	probe := a.state == caRecovery && !c.recoveryCongested(a) && !c.limited && !c.refresh
	vDecide := v
	if overflowed {
		vDecide = drainRate
	}
	c.decide(a, bdp, boundary, fresh, vDecide, b, probe, overflowed)
	return c.output(a, bdp, b, probe)
}

func (c *coreState) output(a *ackIn, bdp, b uint32, probe bool) ackOut {
	r := uint64(c.rtt)
	severe := a.state >= caCWR || r > 0 && 2*uint64(a.srtt) > 3*r
	protect := a.state == caRecovery && r > 0 && 100*uint64(a.srtt) <= 135*r && !c.prev.severe
	g, w := uint32(256), sat(uint64(bdp)*4)
	switch c.phase {
	case phaseFastStart:
		g, w = startupGain, sat(uint64(bdp)*9/2)
	case phaseDrain:
		g, w = 210, sat(uint64(bdp)*3/2)
		if c.slow {
			g = 166
		} else if c.start.delivery > 0 {
			// 轻排空只略低于近期交付量，不让历史峰值继续推高发送速率。
			g = 240
			b = min(b, c.start.delivery)
		}
	case phaseCruise:
		if c.refresh {
			g = 218
		}
	case phaseActiveProbe:
		g = c.probeGain()
		w = max(sat(uint64(bdp)*uint64(max(1024, g*2))>>8),
			sat(uint64(bdp)+uint64(max(128, packets(b, 32000, a.mss)))))
	case phaseRefRTT:
		g, w = 218, max(16, bdp/4)
	}
	if a.idle || (a.state == caRecovery && !probe) || c.prev.moderate || severe {
		g = min(g, 256)
	}
	if !severe && a.state == caOpen {
		c.savedCwnd, c.cut = 0, false
	} else if c.savedCwnd == 0 {
		c.savedCwnd = a.cwnd
	}
	if severe && !c.cut {
		outSsthresh := max(16, bdp, uint32(uint64(c.savedCwnd)*85/100))
		c.cut = true
		return c.finishOutput(a, bdp, b, g, w, r, severe, protect, outSsthresh)
	}
	return c.finishOutput(a, bdp, b, g, w, r, severe, protect, 0)
}

func (c *coreState) finishOutput(a *ackIn, bdp, b, g, w uint32, r uint64, severe, protect bool, ssthresh uint32) ackOut {
	if b == 0 && r > 0 {
		b = deliveryRate(uint64(a.cwnd)*uint64(min(65535, a.mss)), c.rtt)
	}
	out := ackOut{pace: uint64(b) * uint64(g) / 4, cwnd: max(4, w), ssthresh: ssthresh}
	if c.phase == phaseFastStart && a.state == caOpen && !severe && (a.idle || a.limited) && !liftedRTT(uint64(a.srtt), r) {
		// QUIC /auth 等小请求的交付速率不能代表链路容量，保留初始窗口对应的启动节奏。
		out.pace = max(out.pace, min(a.pace, initialRate(a.mss, c.rtt)))
	}
	if bdp == 0 {
		out.cwnd = max(4, a.cwnd)
	}
	if a.idle {
		out.cwnd = min(out.cwnd, a.cwnd)
	}
	if (c.phase != phaseDrain && protect) ||
		(c.lowLoss() && !severe && !a.idle && c.phase != phaseRefRTT &&
			(c.phase != phaseDrain || (!c.slow && c.start.delivery == 0))) {
		out.cwnd = max(out.cwnd, a.cwnd)
	}
	if c.phase == phaseFastStart || c.phase == phaseActiveProbe {
		if c.start.ceiling > 0 {
			out.pace = min(out.pace, c.start.ceiling)
			if c.phase == phaseFastStart {
				budget := max(b, c.start.delivery, sat(out.pace/64))
				span := sat(r + min(40000, r/4))
				out.cwnd = min(out.cwnd, max(initialCwndPackets, packets(budget, span, a.mss)))
			}
		}
	}
	if a.clamp > 0 {
		out.cwnd = min(out.cwnd, a.clamp)
	}
	if a.limit > 0 {
		out.pace = min(out.pace, a.limit)
	}
	return out
}

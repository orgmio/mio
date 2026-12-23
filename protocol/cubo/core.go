package cubo

import "math/bits"

const (
	u32Max      = ^uint32(0)
	u64Max      = ^uint64(0)
	usecPerSec  = uint64(1_000_000)
	minCwndPkts = uint32(4)
	startupGain = 896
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
	now, rtt, srtt, interval, mss                     uint32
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
	delivered, lost, high, measured uint32
	raw, peak                       uint32
	limited, echo, aboveLow, noLift bool
	pressure                        uint8
}

type feedback struct {
	high, moderate, severe, random, persist, down, shallow bool
}

// 按 libcubo v2 的交付轮次更新，带宽单位为 64 字节/秒，时间单位为微秒。
type coreState struct {
	history                                          [16]uint32
	index                                            uint8
	bw, rtt, refreshed, since, next                  uint32
	baseline, rawBase, suspect, savedCwnd, candidate uint32
	phase                                            phase
	step, streak, stall, samples, backoff            uint8
	low, soft, slow, refresh, tried, cut             bool
	round
	prev    feedback
	restart bool
	queued  uint8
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
	low := a.flight <= max(4, a.cwnd/4) || c.phase == phaseRefRTT && a.flight <= max(16, a.cwnd)
	if !low {
		c.low = false
	}
	if a.lost != 0 {
		c.samples, c.low = 0, true
	}
	r := a.rtt
	if r == 0 {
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

func (c *coreState) finish(a *ackIn) {
	d, l := c.delivered, c.lost
	n, b, p := d+l, uint64(c.bw), uint64(c.peak)
	valid := p > 0 && d > 0 && !c.limited && !c.echo
	f := feedback{high: 100*c.high > 85*c.measured}
	f.persist = f.high && c.prev.high && p*100 <= b*105
	raw := uint64(c.raw)
	offered := !c.echo || raw*uint64(n)*100 >= b*uint64(d)*74
	f.shallow = raw > 0 && !c.limited && offered && !f.high && d >= 32 && l >= d && c.measured == d && !c.noLift && raw*100 < b*74
	switch {
	case f.shallow:
		p, f.moderate = raw, true
	case c.lowLoss() ||
		c.prev.random && !f.high && l > 0 && d > 0 && c.measured > 0 &&
			(d < 8 || 4*c.measured >= d) &&
			(a.srtt == 0 || c.rtt == 0 || 100*uint64(a.srtt) <= 125*uint64(c.rtt)):
		f.random = true
		// 区间缺少丢包数且峰值尚未补偿时，按完整交付轮补偿。
		burst := c.phase == phaseFastStart && b > 0 && raw > b &&
			!c.prev.random && !c.prev.moderate && !c.prev.severe && d >= 32 && l*4 >= d
		if a.sampleLost == 0 && !burst && raw > 0 && p == raw && a.pace > 0 && a.state < caCWR && !c.limited {
			comp := min(raw*uint64(n)/uint64(d), a.pace/64, uint64(u32Max))
			if c.capCompensation(c.raw) {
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
	if c.phase != phaseFastStart && (f.shallow || valid && f.high && p*10 < b*7) {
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
	// 整轮发送都有余量才允许重新起速，排空和拥塞降速不算应用空闲。
	if d > 0 && c.pressure == 0 && l == 0 && !f.high && !c.echo && a.state == caOpen &&
		c.canRestart() {
		c.restart = true
	}
	if c.phase == phaseFastStart && d > 0 {
		if c.rtt > 0 && uint64(a.srtt)*2 > uint64(c.rtt)*3 {
			c.queued = min(2, c.queued+1)
		} else {
			c.queued = 0
		}
		if valid && raw > 0 {
			if raw*10 >= uint64(c.baseline)*11 {
				c.baseline, c.stall = c.raw, 0
			} else {
				c.stall = min(3, c.stall+1)
			}
		}
	}
	c.prev, c.round = f, round{}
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

func (c *coreState) sampleRate(a *ackIn) uint32 {
	c.pressure = min(2, c.pressure+a.pressure)
	c.limited = c.limited || a.limited || a.idle
	c.echo = c.echo || c.phase == phaseDrain || c.phase == phaseRefRTT || c.refresh
	if a.acked > 65535-c.delivered || a.lost > 65535-c.lost {
		c.delivered /= 2
		c.lost /= 2
		c.measured /= 2
		c.high /= 2
	}
	d := min(a.acked, 65535-c.delivered)
	c.delivered += d
	c.lost += min(a.lost, 65535-c.lost)
	r, base := uint64(a.rtt), uint64(c.rtt)
	lifted := liftedRTT(r, base)
	highThresh := base + max(15000, base*7/20)
	if r > 0 && d > 0 {
		c.measured += d
		c.noLift = c.noLift || !lifted
		if 10*r > 11*base && (d >= 16 && 8*d >= c.delivered ||
			a.srtt > 0 && 10*uint64(a.srtt) > 11*base || r > highThresh) {
			c.aboveLow = true
		}
		if r > highThresh {
			c.high += d
		}
	}
	if a.acked == 0 || a.interval == 0 || base == 0 || a.sample == 0 || a.mss == 0 || a.idle {
		return 0
	}
	span := max(a.interval, c.rtt)
	v := deliveryRate(a.bytes, span)
	if v > c.raw {
		c.raw = quantize(v)
	}
	slost := uint64(a.sampleLost)
	if slost == 0 && c.lost > 0 && c.delivered > 0 && !c.echo &&
		!(lifted && 2*c.lost >= c.delivered) &&
		(c.lowLoss() || c.prev.random && !c.prev.shallow) {
		slost = uint64(a.sample) * uint64(c.lost) / uint64(c.delivered)
	}
	lowRTT := 10*r <= 11*base
	if c.prev.random {
		lowRTT = r <= highThresh
	}
	if slost > 0 && r > 0 && lowRTT && a.pace > 0 && a.state < caCWR && !c.limited && !c.prev.shallow {
		burst := c.phase == phaseFastStart && c.bw > 0 && v > c.bw && r > base && !c.prev.random && !c.prev.moderate && !c.prev.severe && a.sample >= 32 && slost*4 >= uint64(a.sample)
		overflow := lifted && slost >= uint64(a.sample) && uint64(v)*100 < uint64(c.bw)*74
		if !burst && !overflow {
			capRate := sat(a.pace / 64)
			if c.phase == phaseCruise && v <= c.bw {
				capRate = min(capRate, c.bw)
			} else if (a.state == caOpen || c.prev.random) && c.capCompensation(v) {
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

func (c *coreState) probeGain() uint32 {
	g := [4]uint32{320, 410, 512, 614}[c.step-1]
	if c.soft {
		g = 307
	}
	if c.lowLoss() && !c.limited {
		if c.phase == phaseActiveProbe && c.baseline > 0 && uint64(c.raw)*100 >= uint64(c.baseline)*98 {
			return g
		}
		den := 100 * c.delivered
		g = max(g, (256*112*(c.delivered+c.lost)+den-1)/den)
	}
	return g
}

func (c *coreState) enter(now uint32, p phase, slow bool) {
	c.phase, c.since, c.slow, c.refresh = p, now, slow, false
	if p != phaseDrain || slow {
		c.start = startup{}
	}
	if p == phaseFastStart {
		c.restart = false
		c.baseline, c.stall, c.queued, c.backoff, c.step = 0, 0, 0, 0, 1
	}
	if p == phaseActiveProbe {
		c.baseline = max(c.bw, c.peak)
		c.rawBase = max(c.rawBase, c.raw)
	}
}

// 恢复期仅在存在真实排队拥塞时限制加速，避免随机丢包或跨境常态抖动锁死起步与探测。
func (c *coreState) recoveryCongested(a *ackIn) bool {
	return c.prev.persist || c.prev.severe || c.prev.shallow ||
		c.rtt > 0 && a.srtt > 0 && 100*uint64(a.srtt) > 135*uint64(c.rtt)
}

func (c *coreState) decide(a *ackIn, bdp uint32, boundary, fresh bool, v, b uint32, probe bool) {
	now, f := a.now, c.prev
	t, r := uint64(now-c.since), uint64(c.rtt)
	switch {
	case a.state >= caCWR:
		if c.phase != phaseDrain {
			c.step = 1
			c.enter(now, phaseDrain, true)
		}
		return
	case c.phase == phaseFastStart:
		if c.start.observe(a, c.rtt) {
			c.enter(now, phaseDrain, false)
		} else if c.stall >= 3 || c.queued >= 2 {
			if a.flight <= bdp {
				c.enter(now, phaseCruise, false)
			} else {
				c.enter(now, phaseDrain, true)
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
		if drained || c.slow && t*2 >= r*3 || !c.slow && t >= r {
			c.enter(now, phaseCruise, c.slow)
		}
	case phaseCruise:
		if fresh {
			c.refresh = false
		}
		if a.limited || a.idle {
			c.backoff = 0
		}
		if (a.state != caOpen && !probe) || a.limited {
			return
		}
		wait := 1 + uint64(c.backoff)
		if c.slow {
			wait = max(wait, 2)
		}
		age := now - c.refreshed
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
		if c.start.observe(a, c.rtt) {
			c.step = 1
			c.enter(now, phaseDrain, false)
			return
		}
		severeQueue := a.rtt > 0 && uint64(a.rtt) > r+max(30000, r/2) &&
			c.measured > 0 && 2*c.high > c.measured
		if boundary && f.persist || severeQueue {
			c.backoff = min(3, c.backoff+1)
			c.step = 1
			c.enter(now, phaseDrain, true)
			return
		}
		if a.state == caRecovery && !probe {
			if t >= 2*r {
				c.enter(now, phaseCruise, false)
			}
			return
		}
		if a.limited || f.moderate {
			return
		}
		if c.soft && t <= 2*r && uint64(v)*10 >= 11*uint64(c.baseline) {
			c.soft = false
			c.backoff = 0
			c.enter(now, phaseActiveProbe, false)
		} else if t >= r {
			if 5120*uint64(b) >= uint64(c.baseline)*(5120+13*uint64(c.probeGain()-256)) {
				c.backoff = 0
				c.step = min(4, c.step+1)
				c.enter(now, phaseActiveProbe, false)
			} else if 2*t >= 3*r {
				c.backoff = min(3, c.backoff+1)
				c.step = max(1, c.step-1)
				queued := uint64(a.flight)*20 > uint64(bdp)*21 || c.lost > 0 ||
					a.rtt > 0 && liftedRTT(uint64(a.rtt), r)
				if queued {
					c.enter(now, phaseDrain, false)
				} else {
					c.enter(now, phaseCruise, false)
				}
			}
		}
	case phaseRefRTT:
		if fresh || c.low || t >= 150000 && 2*t >= 5*r {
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
	if boundary {
		c.finish(a)
		c.next = a.delivered
	}
	v := c.sampleRate(a)
	if c.restart && c.canRestart() && c.pressure >= 2 && a.acked > 0 && !a.idle && !a.limited &&
		a.state < caCWR &&
		(c.rtt == 0 || uint64(a.srtt)*2 <= uint64(c.rtt)*3) {
		c.enter(a.now, phaseFastStart, false)
	}
	b := max(c.bw, c.peak, v)
	bdp := packets(b, c.rtt, a.mss)
	probe := a.state == caRecovery && !c.recoveryCongested(a) && !c.limited && !c.refresh
	c.decide(a, bdp, boundary, fresh, v, b, probe)
	return c.output(a, bdp, b, probe)
}

func (c *coreState) output(a *ackIn, bdp, b uint32, probe bool) ackOut {
	r := uint64(c.rtt)
	severe := a.state >= caCWR || r > 0 && 2*uint64(a.srtt) > 3*r
	protect := a.state == caRecovery && r > 0 && 100*uint64(a.srtt) <= 135*r && !c.prev.severe
	g, w := uint32(256), sat(uint64(bdp)*4)
	switch c.phase {
	case phaseFastStart:
		g, w = c.start.gain(a.flight, bdp), sat(uint64(bdp)*9/2)
		if g < startupGain {
			w = sat(uint64(bdp) * uint64(g) >> 8)
		}
	case phaseDrain:
		g, w = 210, sat(uint64(bdp)*3/2)
		if c.slow {
			g = 166
		} else if c.start.excess == excessWindows {
			// 轻排空只略低于近期交付量，不让历史峰值继续推高发送速率。
			g = 240
			b = min(b, c.start.rate)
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
	fast := c.phase == phaseFastStart
	braking := fast && (g < startupGain || severe)
	if a.idle && g > 256 {
		g = 256
	}
	if fast {
		if severe {
			g = 256
		} else if !braking {
			w = max(w, a.cwnd)
		}
	} else if a.state == caRecovery && !probe {
		g = min(g, 256)
	} else if c.prev.moderate && g > 256 {
		g = 256
	}
	if b == 0 && r > 0 {
		b = deliveryRate(uint64(a.cwnd)*uint64(min(65535, a.mss)), c.rtt)
	}
	out := ackOut{pace: uint64(b) * uint64(g) / 4, cwnd: max(4, w)}
	if fast && !braking {
		if !a.idle && !a.limited {
			out.pace = max(out.pace, a.pace)
		} else if a.state == caOpen && !liftedRTT(uint64(a.srtt), r) {
			// 小请求的交付速率不能代表链路容量，最多保留初始窗口对应的启动节奏。
			out.pace = max(out.pace, min(a.pace, initialRate(a.mss, c.rtt)))
		}
	}
	if !severe && a.state == caOpen {
		c.savedCwnd, c.cut = 0, false
	} else if c.savedCwnd == 0 {
		c.savedCwnd = a.cwnd
	}
	if severe && !c.cut {
		out.ssthresh = max(16, bdp, uint32(uint64(c.savedCwnd)*85/100))
		c.cut = true
	}
	if bdp == 0 {
		out.cwnd = max(4, a.cwnd)
	}
	if a.idle {
		out.cwnd = min(out.cwnd, a.cwnd)
	}
	if !braking && c.phase != phaseDrain && (protect || c.lowLoss() && !severe && !a.idle && c.phase != phaseRefRTT) {
		out.cwnd = max(out.cwnd, a.cwnd)
	}
	if fast {
		c.start.budget(&out, b, c.rtt, a.mss)
	} else if c.phase == phaseActiveProbe && c.start.ceiling > 0 {
		out.pace = min(out.pace, c.start.ceiling)
	}
	if a.clamp > 0 {
		out.cwnd = min(out.cwnd, a.clamp)
	}
	if a.limit > 0 {
		out.pace = min(out.pace, a.limit)
	}
	return out
}

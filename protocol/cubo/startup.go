package cubo

const (
	samplesPerRTT = 4
	excessPercent = 15
	excessWindows = 2
	rampFlight    = 64 * initialCwndPackets
)

type startup struct {
	since, low      uint32
	limit           uint32
	sampled, rate   uint32
	bytes, ceiling  uint64
	windows, excess uint8
	growing         bool
}

func (c *coreState) canRestart() bool {
	return c.phase == phaseCruise || c.phase == phaseActiveProbe
}

func initialRate(mss, rtt uint32) uint64 {
	if rtt == 0 {
		rtt = defaultInitRTTUs
	}
	return initialCwndPackets * uint64(mss) * usecPerSec * startupGain / (256 * uint64(rtt))
}

// 每个有效 ACK 检查严重排队。较小的延迟增长必须持续至少一个短窗口。
func (s *startup) observe(a *ackIn, base uint32) bool {
	if a.idle || a.limited {
		*s = startup{}
		return false
	}
	if base == 0 || a.acked == 0 || a.rtt == 0 {
		return false
	}
	r := uint64(base)
	if uint64(a.rtt)*5 >= 7*r && uint64(a.srtt)*5 >= 7*r {
		return true
	}
	span := max(1, base/16)
	if s.rate == 0 {
		span = max(1, base/8)
	}
	elapsed := a.now - s.since
	if s.low == 0 || elapsed > 2*span {
		*s = startup{since: a.now, low: a.rtt, sampled: a.now, bytes: a.totalBytes}
		return false
	}
	s.measure(a, base)
	s.low = min(s.low, a.rtt)
	if elapsed < span {
		return false
	}
	low := uint64(s.low)
	s.since, s.low = a.now, a.rtt
	// 反馈滞后也会产生速率差，须由整个短窗口的排队确认。
	if a.flight >= initialCwndPackets && s.excess == excessWindows && low >= r+max(2000, r/40) {
		return true
	}
	if s.rate > 0 && low >= r+max(1000, r/20) {
		switch {
		case !s.growing && low >= r+min(40000, r/4):
			return true
		case !s.growing:
			s.limit = 282
		case low*10 >= 11*r:
			s.limit = 384
		default:
			s.limit = 640
		}
		return false
	}
	switch {
	case low*10 >= 13*r:
		s.limit = 256
	case low*5 >= 6*r:
		s.limit = 320
	case low*10 >= 11*r:
		s.limit = 512
	default:
		s.limit = 0
	}
	return false
}

func (s *startup) gain(flight, bdp uint32) uint32 {
	g := uint32(startupGain)
	if s.limit != 0 {
		g = s.limit
	}
	// 缺少连续回馈时才用在途比例兜底，避免过早限制快速增长。
	if s.rate == 0 && bdp >= initialCwndPackets && uint64(flight)*2 >= uint64(bdp)*3 {
		g = min(g, 512)
	}
	return g
}

// 每四分之一基准 RTT 取一次独立交付增量，避免重复累计重叠的带宽样本。
func (s *startup) measure(a *ackIn, base uint32) {
	span := a.now - s.sampled
	if span < max(1, base/samplesPerRTT) {
		return
	}
	rate := deliveryRate(a.totalBytes-s.bytes, span)
	s.sampled, s.bytes = a.now, a.totalBytes
	if rate == 0 {
		return
	}
	s.growing = uint64(rate)*100 >= uint64(s.rate)*105
	s.rate = rate
	if a.pace > uint64(rate)*64*(100+excessPercent)/100 {
		s.excess = min(excessWindows, s.excess+1)
	} else {
		s.excess = 0
	}
	s.windows = min(8, s.windows+1)
	// 保留前段加速。超发持续后，随在途量增加逐步缩小增量，直至反馈返回。
	if s.windows < 8 && s.ceiling == 0 && (s.excess < excessWindows || a.flight < rampFlight) {
		return
	}
	divisor := uint64(8)
	if a.flight >= rampFlight {
		divisor = min(32, 12*uint64(a.flight)/rampFlight)
	}
	step := a.pace / divisor
	if !s.growing && (a.flight < rampFlight || s.excess == excessWindows) {
		step /= 2
	}
	s.ceiling = a.pace + min(step, u64Max-a.pace)
}

func (s *startup) budget(out *ackOut, bw, base, mss uint32) {
	if s.rate == 0 || mss == 0 {
		return
	}
	if s.ceiling > 0 {
		out.pace = min(out.pace, s.ceiling)
	}
	if s.limit == 0 && s.ceiling == 0 {
		return
	}
	// 未排队时给增长留出空间，出现排队后只按实际交付量计算窗口。
	rate := max(bw, s.rate)
	if s.limit == 0 {
		rate = max(rate, sat(out.pace/64))
	}
	window := sat(uint64(base) + min(40000, uint64(base)/4))
	out.cwnd = min(out.cwnd, max(initialCwndPackets, packets(rate, window, mss)))
}

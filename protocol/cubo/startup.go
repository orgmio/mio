package cubo

const (
	samplesPerRTT = 4
	excessPercent = 15
	excessWindows = 2
	rampFlight    = 64 * initialCwndPackets
)

// startup 对应 libcubo 的短窗制动与轻排空交付采样状态。
type startup struct {
	sampling  bool
	queued    bool
	windows   uint8
	excess    uint8
	queueTick uint8
	sampled   uint64
	bytes     uint64
	delivery  uint32 // 64 字节/秒
	ceiling   uint64 // 字节/秒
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

// 短窗只累计新交付，避免重复累计重叠的速率样本；对齐 libcubo brake()。
func (s *startup) brake(a *ackIn, base uint32, ph phase, jitter uint8) bool {
	if a.idle || a.limited {
		*s = startup{}
		return false
	}
	if a.acked == 0 || base == 0 || a.rtt == 0 {
		return false
	}
	if !s.sampling || a.now < s.sampled {
		*s = startup{sampling: true, sampled: a.now, bytes: a.totalBytes}
		return false
	}
	span := a.now - s.sampled
	if span > uint64(base)/2 || a.totalBytes < s.bytes {
		*s = startup{sampling: true, sampled: a.now, bytes: a.totalBytes}
		return false
	}
	// 将排队起点编码为本采样窗内的 1/16 RTT 刻度，向上取整。
	unit := uint64(max(1, base/16))
	jPad := min(3*uint64(jitter)*500, max(40000, uint64(base)/2))
	rising := uint64(a.rtt) >= uint64(base)+max(2000, uint64(base)/40)+jPad
	sustained := rising && s.queued && span >= uint64(uint32(s.queueTick)+1)*unit
	signal := rising && s.queued
	if rising && !s.queued {
		s.queueTick = uint8(min((span+unit-1)/unit, 255))
	}
	s.queued = rising
	if span >= uint64(max(1, base/samplesPerRTT)) {
		v := deliveryRate(a.totalBytes-s.bytes, sat(span))
		prev := s.delivery
		s.sampled = a.now
		s.bytes = a.totalBytes
		s.queueTick = 0
		if v == 0 {
			*s = startup{}
			return false
		}
		s.delivery = v
		stagnant := jitter == 0 || prev == 0 || 100*uint64(v) < 105*uint64(prev)
		if stagnant && a.pace > uint64(v)*64*(100+excessPercent)/100 {
			s.excess = min(excessWindows, s.excess+1)
		} else {
			s.excess = 0
		}
		s.windows = min(8, s.windows+1)
		if a.pace > 0 && (s.ceiling > 0 ||
			((ph != phaseFastStart || signal) &&
				(s.windows == 8 ||
					(s.excess == excessWindows && a.flight >= rampFlight)))) {
			divisor := uint64(8)
			if a.flight >= rampFlight {
				divisor = min(32, 12*uint64(a.flight)/rampFlight)
			}
			step := a.pace / divisor
			if uint64(v)*100 < uint64(prev)*105 &&
				(a.flight < rampFlight || s.excess == excessWindows) {
				step /= 2
			}
			s.ceiling = a.pace + min(max(64, step), u64Max-a.pace)
		}
	}
	return sustained && a.flight >= initialCwndPackets && s.excess == excessWindows
}

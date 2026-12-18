package cubo

const (
	gainShift  = 8
	gainUnit   = uint32(1) << gainShift
	bwShift    = 6
	bwUsecNum  = uint64(15625)
	usecPerMs  = uint64(1000)
	usecPerSec = uint64(1_000_000)
	u32Max     = ^uint32(0)
	u64Max     = ^uint64(0)
	u16Max     = uint32(^uint16(0))

	startCwndMax      = uint32(709) // Limit startup flight to about 2.77 BDP.
	startupRefillGain = uint32(384) // 1.5x during bounded startup recovery
	fastGain          = uint32(768) // 3x fast pipe opening
	probeGain         = uint32(384)
	bwWinRounds       = uint32(10)
	infiniteSsthresh  = uint32(0x7fffffff)
	shortRTTUs        = uint32(2000)
	fallbackMSS       = uint32(1200)
)

type params struct {
	startupGain, probeGain                 uint32
	probeRTTIntervalMs, probeRTTDurationMs uint32
}

func defaultParams() params {
	return params{startupGain: fastGain, probeGain: probeGain, probeRTTIntervalMs: 15000, probeRTTDurationMs: 200}
}

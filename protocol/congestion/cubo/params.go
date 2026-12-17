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

	fastGain         = uint32(709) // ~2.77x fast pipe opening
	probeGain        = uint32(340) // ~1.33x continuous active probing
	skimDrainGain    = uint32(246) // ~0.961x iso-throughput queue skim & RTT check
	gentleReliefGain = uint32(244) // ~0.953x subtle relief on bloated queue
	refRTTGain       = uint32(192) // 0.75x lightweight min_rtt refresh

	defaultPlateauRounds = uint32(2)
	maxPlateauRounds     = uint32(31)
	bwWinRounds          = uint32(8)
	fastFlatRounds       = uint8(2)
	refRTTIntervalMs     = uint32(15000)
	refRTTDurationMs     = uint32(120)
	timelyRTTCheckMs     = uint32(2500)
	defaultHoldDelayPct  = uint32(225)
	defaultFlatLossPct   = uint32(1)
	defaultCongLossPct   = uint32(10)
	lowQueueFloorUs      = uint32(1500)
	infiniteSsthresh     = uint32(0x7fffffff)

	flatLossCooldownMs = uint32(1000)
	plateauHoldMs      = uint32(1000)
	shortRTTUs         = uint32(2000)
	shortRTTLossCapPct = uint32(103)
	maxProbeStepIndex  = 2
	probeStepsLen      = 3
	fallbackMSS        = uint32(1200)
)

var probeSteps = [probeStepsLen]uint32{2, 4, 8}

// params mirrors struct cubo_params.
type params struct {
	startupGain, probeGain   uint32
	flatLossPct, congLossPct uint32
	holdDelayPct             uint32
	probeRTTIntervalMs       uint32
	probeRTTDurationMs       uint32
	plateauRounds            uint32
}

func defaultParams() params {
	return params{
		startupGain:        fastGain,
		probeGain:          probeGain,
		flatLossPct:        defaultFlatLossPct,
		congLossPct:        defaultCongLossPct,
		holdDelayPct:       defaultHoldDelayPct,
		probeRTTIntervalMs: refRTTIntervalMs,
		probeRTTDurationMs: refRTTDurationMs,
		plateauRounds:      defaultPlateauRounds,
	}
}

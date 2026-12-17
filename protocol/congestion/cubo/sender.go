package cubo

import (
	"fmt"
	"time"

	"github.com/apernet/quic-go/congestion"
	"github.com/apernet/quic-go/monotime"
)

const (
	minPacingBps uint64 = 65536 // 64 KB/s 保底发送速率，避免 quic-go 发送定时器边界卡死

	initialCwndPackets = 32
	minCwndPackets     = 4
	defaultInitRTTUs   = 100_000 // 尚未获得实测 RTT 前按 100ms 估算初始发送节奏
	Version            = "v0.2.3"
)

// Sender 实现 quic-go 的 CongestionControlEx 接口，在用户态 QUIC 连接上驱动 cubo 状态机。
type Sender struct {
	rttStats congestion.RTTStatsProvider
	pacer    tokenPacer
	sampler  *rateSampler

	core   coreState
	params params

	epochBase       monotime.Time
	maxDatagramSize congestion.ByteCount

	cwnd           uint32
	cwndClamp      uint32
	ssthresh       uint32
	pacingRate     uint64
	fallbackSRTTUs uint32

	caState          caState
	lastSent         congestion.PacketNumber
	endRecoveryAt    congestion.PacketNumber
	ecnPending       bool
	wasCwndLim       bool
	lossObserveUntil monotime.Time
	ignoreLoss       bool
}

var _ congestion.CongestionControlEx = (*Sender)(nil)

// NewSender 为指定初始最大数据报大小创建 cubo QUIC 拥塞控制器。
func NewSender(initialMaxDatagramSize congestion.ByteCount) *Sender {
	if initialMaxDatagramSize <= 0 {
		initialMaxDatagramSize = congestion.InitialPacketSize
	}
	s := &Sender{
		params:          defaultParams(),
		sampler:         newRateSampler(),
		maxDatagramSize: initialMaxDatagramSize,
		cwnd:            initialCwndPackets,
		cwndClamp:       uint32(congestion.MaxCongestionWindowPackets),
		ssthresh:        infiniteSsthresh,
		caState:         caOpen,
		lastSent:        invalidPacketNumber,
		endRecoveryAt:   invalidPacketNumber,
	}
	s.pacingRate = s.core.init(&s.params, usecPerSec, 0, defaultInitRTTUs, s.cwnd, uint32(initialMaxDatagramSize), 0)

	s.pacer = newTokenPacer(initialMaxDatagramSize)
	return s
}

func (s *Sender) pacerRateBps() uint64 {
	return max(s.pacingRate, minPacingBps)
}

func (s *Sender) nowUs(t monotime.Time) uint64 {
	if t.IsZero() {
		return usecPerSec
	}
	if s.epochBase.IsZero() {
		s.epochBase = t
		return usecPerSec
	}
	delta := t.Sub(s.epochBase)
	if delta <= 0 {
		return usecPerSec
	}
	return usecPerSec + uint64(delta.Microseconds())
}

func (s *Sender) currentSRTTUs(sampleRTTUs int32) uint32 {
	if s.rttStats != nil {
		if srtt := s.rttStats.SmoothedRTT(); srtt > 0 {
			us := srtt.Microseconds()
			if us <= 0 {
				return 1
			}
			if us > int64(u32Max) {
				return u32Max
			}
			return uint32(us)
		}
	}
	if sampleRTTUs > 0 {
		r := uint32(sampleRTTUs)
		if s.fallbackSRTTUs == 0 {
			s.fallbackSRTTUs = r
		} else {
			s.fallbackSRTTUs = uint32((uint64(s.fallbackSRTTUs)*7 + uint64(r)) / 8)
		}
	}
	return s.fallbackSRTTUs
}

func (s *Sender) sampleRTTUs(rawRTTUs int32, hasAck bool) int32 {
	if hasAck && s.rttStats != nil {
		if latest := s.rttStats.LatestRTT(); latest > 0 {
			us := latest.Microseconds()
			if us <= 0 {
				us = 1
			}
			if us > 0x7fffffff {
				us = 0x7fffffff
			}
			lat := int32(us)
			if rawRTTUs > 0 && rawRTTUs < lat {
				return rawRTTUs
			}
			return lat
		}
	}
	return rawRTTUs
}

func (s *Sender) bytesToPacketsCeil(b congestion.ByteCount) uint32 {
	if b <= 0 {
		return 0
	}
	mss := uint64(max(s.maxDatagramSize, 1))
	pkts := (uint64(b) + mss - 1) / mss
	if pkts > uint64(u32Max) {
		return u32Max
	}
	return uint32(pkts)
}

func (s *Sender) SetRTTStatsProvider(provider congestion.RTTStatsProvider) {
	s.rttStats = provider
	if provider != nil && s.lastSent == invalidPacketNumber && !s.core.hasRTT {
		if srtt := s.currentSRTTUs(0); srtt > 0 {
			s.pacingRate = s.core.init(&s.params, usecPerSec, srtt, defaultInitRTTUs, s.cwnd, uint32(max(s.maxDatagramSize, 1)), 0)
		}
	}
}

func (s *Sender) TimeUntilSend(_ congestion.ByteCount) monotime.Time {
	return s.pacer.timeUntilSend(s.pacerRateBps())
}

func (s *Sender) HasPacingBudget(now monotime.Time) bool {
	return s.pacer.budget(now, s.pacerRateBps()) >= s.maxDatagramSize
}

func (s *Sender) OnPacketSent(
	sentTime monotime.Time,
	bytesInFlight congestion.ByteCount,
	packetNumber congestion.PacketNumber,
	bytes congestion.ByteCount,
	isRetransmittable bool,
) {
	if s.epochBase.IsZero() && !sentTime.IsZero() {
		s.epochBase = sentTime
	}
	// quic-go 在调用 OnPacketSent 前已将可重传包的 bytes 计入 bytesInFlight，
	// 此处还原发送前的真实在途字节数，以便正确重置空闲后的采样起点并判断应用受限。
	priorInFlight := bytesInFlight
	if isRetransmittable {
		if priorInFlight >= bytes {
			priorInFlight -= bytes
		} else {
			priorInFlight = 0
		}
		if priorInFlight == 0 && s.sampler.isAppLimited {
			s.pacingRate = s.core.onTxStart(&s.params, true, 0, s.pacingRate)
		}

		rate := s.pacerRateBps()
		capBytes := s.pacer.maxBurst(rate)
		avail := s.pacer.budget(sentTime, rate)
		if !s.pacer.lastSent.IsZero() && priorInFlight > 0 && avail >= capBytes {
			cwndBytes := s.GetCongestionWindow()
			rttUs := uint64(s.currentSRTTUs(0))
			if rttUs == 0 && s.core.hasRTT {
				rttUs = uint64(s.core.minRTTUs)
			}
			if rttUs == 0 {
				rttUs = defaultInitRTTUs
			}
			pacedBDP := congestion.ByteCount(mulDivU64(rate, rttUs, usecPerSec))
			if pacedBDP > capBytes && priorInFlight+capBytes < min(cwndBytes, pacedBDP) {
				s.sampler.markAppLimited()
			}
		}

		s.pacer.onPacketSent(sentTime, bytes, rate)
		if bytesInFlight+s.maxDatagramSize >= s.GetCongestionWindow() {
			s.wasCwndLim = true
		}
	}

	s.lastSent = packetNumber
	s.sampler.onPacketSent(sentTime, priorInFlight, packetNumber, bytes, isRetransmittable)
}

func (s *Sender) CanSend(bytesInFlight congestion.ByteCount) bool {
	return bytesInFlight < s.GetCongestionWindow()
}

func (s *Sender) MaybeExitSlowStart() {}

func (s *Sender) OnPacketAcked(_ congestion.PacketNumber, _ congestion.ByteCount, _ congestion.ByteCount, _ monotime.Time) {
}

func (s *Sender) OnCongestionEvent(number congestion.PacketNumber, lostBytes congestion.ByteCount, _ congestion.ByteCount) {
	// lostBytes == 0 由 quic-go 的 ECN 追踪器在检测到新 ECN-CE 拥塞标记时触发。
	if lostBytes == 0 && (s.endRecoveryAt == invalidPacketNumber || number > s.endRecoveryAt) {
		s.ecnPending = true
	}
}

func (s *Sender) OnCongestionEventEx(
	priorInFlight congestion.ByteCount,
	eventTime monotime.Time,
	ackedPackets []congestion.AckedPacketInfo,
	lostPackets []congestion.LostPacketInfo,
) {
	nowUs := s.nowUs(eventTime)
	mss := uint32(max(s.maxDatagramSize, 1))
	cwndBytes := s.GetCongestionWindow()

	if s.core.phase == phaseRefRTT {
		s.sampler.markAppLimited()
	}

	inFlight := priorInFlight
	for _, p := range ackedPackets {
		inFlight -= p.BytesAcked
	}
	for _, p := range lostPackets {
		inFlight -= p.BytesLost
	}
	if inFlight < 0 {
		inFlight = 0
	}

	// 必须将原始 lostPackets 传入 sampler，及时回收丢包槽位，防止环形队列头部被永久钉死。
	rs := s.sampler.onCongestionEvent(eventTime, ackedPackets, lostPackets)
	rttUs := s.sampleRTTUs(rs.rttUs, len(ackedPackets) > 0)
	srttUs := s.currentSRTTUs(rttUs)

	// v0.2.3 两段式丢包策略：
	// 1. 首次丢包：速率与窗口仅试降 2%，开启 3 秒观察期；
	// 2. 3 秒观察期内：不再叠加退避；
	// 3. 观察期满后若仍出现丢包：后续整个连接忽略丢包与 ECN，直接顶满窗口并积极推进发送节奏。
	hasCongestion := len(lostPackets) > 0 || s.ecnPending
	s.ecnPending = false
	if s.ignoreLoss {
		lostPackets = nil
		rs.losses = 0
		s.caState = caOpen
	} else if hasCongestion {
		if s.lossObserveUntil.IsZero() {
			s.lossObserveUntil = eventTime.Add(3 * time.Second)
			s.core.cancelProbe()
			baseRate := s.core.targetRate
			if baseRate == 0 {
				baseRate = s.core.maxBW.get()
			}
			if baseRate > 0 {
				s.core.targetRate = uint32(max(uint64(1), uint64(baseRate)*98/100))
			}
			s.pacingRate = max(s.pacingRate*98/100, minPacingBps)
			s.cwnd = max(s.cwnd*98/100, minCwndPackets)
			s.ssthresh = infiniteSsthresh
		} else if !eventTime.Before(s.lossObserveUntil) && len(lostPackets) > 0 {
			s.ignoreLoss = true
			s.caState = caOpen
			s.ssthresh = infiniteSsthresh
			s.cwnd = s.cwndClamp
		}
		lostPackets = nil
		rs.losses = 0
	}

	if rs.ackedPkts > 0 && s.caState >= caCWR {
		largestAcked := ackedPackets[len(ackedPackets)-1].PacketNumber
		if s.endRecoveryAt == invalidPacketNumber || largestAcked > s.endRecoveryAt {
			if s.caState != caLoss || s.cwnd >= s.ssthresh {
				s.core.onStateChange(caOpen, s.cwnd)
				s.caState = caOpen
			}
		}
	}

	isCwndLim := s.wasCwndLim || priorInFlight+s.maxDatagramSize >= cwndBytes
	if rs.ackedPkts > 0 {
		s.wasCwndLim = false
	}
	if rs.ackedPkts == 0 {
		return
	}

	in := ackIn{
		nowUs:             nowUs,
		currentPacingRate: s.pacingRate,
		delivered:         s.sampler.deliveredPkts,
		priorDelivered:    rs.priorDelivered,
		rsDelivered:       rs.deliveredPkts,
		rsDeliveredBytes:  rs.deliveredBytes,
		rsIntervalUs:      rs.intervalUs,
		rsRTTUs:           rttUs,
		rsLosses:          rs.losses,
		ackedSacked:       rs.ackedPkts,
		srttUs:            srttUs,
		mss:               mss,
		cwnd:              s.cwnd,
		cwndClamp:         s.cwndClamp,
		ssthresh:          s.ssthresh,
		packetsInFlight:   s.bytesToPacketsCeil(inFlight),
		caState:           s.caState,
		isAppLimited:      rs.isAppLimited,
		isCwndLimited:     isCwndLim,
		isRwndLimited:     false,
	}

	var out ackOut
	s.core.onAck(&s.params, &in, &out)
	if s.ignoreLoss {
		s.core.cruiseLock = false
		s.core.skimActive = false
		s.core.stallRounds = 0
		s.cwnd = s.cwndClamp
		bestBW := max(s.core.maxBW.get(), s.core.targetRate)
		if bestBW > 0 {
			s.core.targetRate = bestBW
		}
		probeRate := bwToRateBps(bestBW, s.params.probeGain, 0)
		s.pacingRate = max(out.pacingRate, probeRate, minPacingBps)
	} else {
		s.cwnd = max(out.cwnd, minCwndPackets)
		s.pacingRate = out.pacingRate
	}
}

func (s *Sender) OnRetransmissionTimeout(packetsRetransmitted bool) {
	if !packetsRetransmitted {
		return
	}
	mss := uint32(max(s.maxDatagramSize, 1))
	srttUs := s.currentSRTTUs(-1)
	s.ssthresh = s.core.ssthresh(&s.params, s.cwnd, mss, srttUs, false)
	s.core.onStateChange(caLoss, s.cwnd)
	s.caState = caLoss
	s.cwnd = minCwndPackets
	if s.lastSent != invalidPacketNumber {
		s.endRecoveryAt = s.lastSent
	}
	refRTT := srttUs
	if refRTT == 0 {
		refRTT = defaultInitRTTUs
	}
	s.pacingRate = cwndToRateBps(s.cwnd, mss, refRTT, gainUnit, 0)
}

func (s *Sender) SetMaxDatagramSize(size congestion.ByteCount) {
	if size < s.maxDatagramSize {
		panic(fmt.Sprintf("congestion BUG: decreased max datagram size from %d to %d", s.maxDatagramSize, size))
	}
	if size == s.maxDatagramSize {
		return
	}
	oldSize := uint64(s.maxDatagramSize)
	newSize := uint64(size)
	s.maxDatagramSize = size

	scalePkts := func(pkts uint32) uint32 {
		if pkts == 0 || pkts >= infiniteSsthresh {
			return pkts
		}
		scaled := (uint64(pkts)*oldSize + newSize - 1) / newSize
		return uint32(min(max(scaled, minCwndPackets), uint64(s.cwndClamp)))
	}
	if s.cwnd != initialCwndPackets && s.cwnd != minCwndPackets {
		s.cwnd = scalePkts(s.cwnd)
	}
	s.ssthresh = scalePkts(s.ssthresh)
	s.core.savedCwnd = scalePkts(s.core.savedCwnd)
	s.pacer.setMaxDatagramSize(size)
}

func (s *Sender) InSlowStart() bool {
	return s.core.phase == phaseFastStart
}

func (s *Sender) InRecovery() bool {
	return s.caState >= caCWR
}

func (s *Sender) GetCongestionWindow() congestion.ByteCount {
	return congestion.ByteCount(max(s.cwnd, minCwndPackets)) * s.maxDatagramSize
}

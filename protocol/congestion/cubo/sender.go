package cubo

import (
	"fmt"

	"github.com/apernet/quic-go/congestion"
	"github.com/apernet/quic-go/monotime"
)

const (
	minPacingBps uint64 = 65536 // 64 KB/s 保底发送速率，避免 quic-go 发送定时器边界卡死

	initialCwndPackets = 32
	minCwndPackets     = 4
	defaultInitRTTUs   = 60_000 // 尚未获得实测 RTT 前按 60ms 估算初始发送节奏
	Version            = "v0.3.2"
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

	caState       caState
	lastSent      congestion.PacketNumber
	endRecoveryAt congestion.PacketNumber
	ecnPending    bool
	ecnInRecovery bool
	wasCwndLim    bool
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
	s.sampler.onPacketSent(sentTime, priorInFlight, packetNumber, bytes, s.maxDatagramSize, isRetransmittable)
}

func (s *Sender) CanSend(bytesInFlight congestion.ByteCount) bool {
	return bytesInFlight < s.GetCongestionWindow()
}

func (s *Sender) MaybeExitSlowStart() {}

func (s *Sender) OnPacketAcked(_ congestion.PacketNumber, _ congestion.ByteCount, _ congestion.ByteCount, _ monotime.Time) {
}

func (s *Sender) OnCongestionEvent(number congestion.PacketNumber, lostBytes congestion.ByteCount, _ congestion.ByteCount) {
	// lostBytes == 0 由 quic-go 的 ECN 追踪器在检测到新 ECN-CE 拥塞标记时触发。
	if lostBytes != 0 {
		return
	}
	if number > s.endRecoveryAt {
		s.ecnPending = true
	} else if s.caState == caRecovery {
		// 同一窗口的 CE 不触发第二次退避，但本轮恢复期间不再额外提速。
		s.ecnInRecovery = true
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

	ecn := s.ecnPending
	s.ecnPending = false
	s.updateRecovery(ackedPackets, rs.largestLost, ecn, mss, srttUs, rttUs)

	isCwndLim := s.wasCwndLim || priorInFlight+s.maxDatagramSize >= cwndBytes
	if rs.ackedPkts > 0 {
		s.wasCwndLim = false
	}
	if rs.ackedPkts == 0 && rs.losses == 0 && !ecn {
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
		ecnInRecovery:     s.ecnInRecovery,
		isAppLimited:      rs.isAppLimited,
		isCwndLimited:     isCwndLim,
		isRwndLimited:     false,
	}

	var out ackOut
	s.core.onAck(&s.params, &in, &out)
	s.cwnd = max(out.cwnd, minCwndPackets)
	s.pacingRate = out.pacingRate
}

// updateRecovery 每个发送窗口最多退避一次。恢复期间的丢包仍计入核心的每轮统计。
func (s *Sender) updateRecovery(acked []congestion.AckedPacketInfo, largestLost congestion.PacketNumber, ecn bool, mss, srtt uint32, rtt int32) {
	newEpisode := ecn || largestLost > s.endRecoveryAt
	if newEpisode && s.caState != caLoss {
		if s.InRecovery() {
			s.core.onStateChange(caOpen, s.cwnd)
		}
		queued := ecn || (s.core.isAckQueued(&ackIn{srttUs: srtt, rsRTTUs: rtt}) &&
			(s.core.roundCnt == 0 || s.core.roundSevere || (s.core.hasRTT && srtt > s.core.minRTTUs+max(5000, s.core.minRTTUs/2))))
		s.ssthresh = s.core.ssthresh(&s.params, s.cwnd, mss, srtt, queued)
		s.ecnInRecovery = false
		s.caState = caRecovery
		if ecn {
			s.caState = caCWR
		}
		s.core.onStateChange(s.caState, s.cwnd)
		s.endRecoveryAt = s.lastSent
		s.cwnd = min(s.cwnd, s.ssthresh)
		return
	}
	if !s.InRecovery() || (s.caState == caLoss && s.cwnd < s.ssthresh) {
		return
	}
	for _, pkt := range acked {
		if pkt.PacketNumber > s.endRecoveryAt {
			s.ecnInRecovery = false
			s.caState = caOpen
			s.core.onStateChange(caOpen, s.cwnd)
			return
		}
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
	s.ecnInRecovery = false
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

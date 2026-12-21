package cubo

import (
	"fmt"
	"sync/atomic"
	"time"

	"github.com/apernet/quic-go"
	"github.com/apernet/quic-go/congestion"
	"github.com/apernet/quic-go/monotime"
)

// Stats 提供无锁原子快照，供外层选路器实时观测 QUIC 丢包率与往返延迟。
type Stats struct {
	Acked  uint64
	Lost   uint64
	SRTT   time.Duration
	MinRTT time.Duration
}

const (
	minPacingBps       uint64 = 65536
	initialCwndPackets        = 32
	defaultInitRTTUs          = 60_000
	Version                   = "v0.3.6"
)

// Use 在 QUIC 连接上安装用户态 cubo 拥塞控制器。
func Use(conn *quic.Conn) {
	conn.SetCongestionControl(NewSender(conn.InitialPacketSize()))
}

// Sender 实现 apernet/quic-go 的 CongestionControlEx 接口，驱动纯 Go 版 cubo 状态机。
type Sender struct {
	rttStats congestion.RTTStatsProvider
	pacer    tokenPacer
	sampler  *rateSampler

	core   coreState
	params params

	epochBase       monotime.Time
	maxDatagramSize congestion.ByteCount
	maxPacingRate   atomic.Uint64

	// 无锁统计快照，由 quic-go 主循环更新，外部健康监测只读。
	ackedTotal atomic.Uint64
	lostTotal  atomic.Uint64
	srttNs     atomic.Int64
	minRTTNs   atomic.Int64

	cwnd           uint32
	cwndClamp      uint32
	ssthresh       uint32
	pacingRate     uint64
	fallbackSRTTUs uint32

	caState       caState
	lastSent      congestion.PacketNumber
	endRecoveryAt congestion.PacketNumber
	wasCwndLim    bool
}

var _ congestion.CongestionControlEx = (*Sender)(nil)

// NewSender 为指定初始最大数据报长度创建 cubo QUIC 拥塞控制器。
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
	s.pacingRate = s.core.init(&s.params, usecPerSec, defaultInitRTTUs, s.cwnd, uint32(initialMaxDatagramSize), 0)
	s.pacer = newTokenPacer(initialMaxDatagramSize)
	return s
}

// SetMaxPacingRate 设置外部协商的最大发送速率上限（字节/秒，0 表示不限）。可跨协程安全调用。
func (s *Sender) SetMaxPacingRate(bytesPerSec uint64) {
	s.maxPacingRate.Store(bytesPerSec)
}

// Stats 返回当前 QUIC 连接的累计确认/丢包数与 RTT 估计（跨协程无锁可读）。
func (s *Sender) Stats() Stats {
	return Stats{
		Acked:  s.ackedTotal.Load(),
		Lost:   s.lostTotal.Load(),
		SRTT:   time.Duration(s.srttNs.Load()),
		MinRTT: time.Duration(s.minRTTNs.Load()),
	}
}

func (s *Sender) pacerRateBps() uint64 {
	rate := max(s.pacingRate, minPacingBps)
	if capRate := s.maxPacingRate.Load(); capRate > 0 && rate > capRate {
		return max(capRate, minPacingBps)
	}
	return rate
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
}

func (s *Sender) TimeUntilSend(_ congestion.ByteCount) monotime.Time {
	return s.pacer.timeUntilSend(s.pacerRateBps())
}

func (s *Sender) HasPacingBudget(now monotime.Time) bool {
	return s.pacer.budget(now, s.pacerRateBps()) >= s.maxDatagramSize
}

func (s *Sender) CanSend(bytesInFlight congestion.ByteCount) bool {
	can := bytesInFlight < s.GetCongestionWindow()
	if !can {
		s.wasCwndLim = true
	}
	return can
}

func (s *Sender) MaybeExitSlowStart() {}

func (s *Sender) OnPacketSent(
	sentTime monotime.Time,
	bytesInFlight congestion.ByteCount,
	packetNumber congestion.PacketNumber,
	bytes congestion.ByteCount,
	isRetransmittable bool,
) {
	if isRetransmittable && bytesInFlight == 0 {
		s.pacingRate = s.core.onTxStart(s.sampler.isAppLimited, s.maxPacingRate.Load(), s.pacingRate)
	}
	s.pacer.onPacketSent(sentTime, bytes, s.pacerRateBps())
	s.sampler.onPacketSent(sentTime, bytesInFlight, packetNumber, bytes, s.maxDatagramSize, isRetransmittable)
	s.lastSent = packetNumber

	if isRetransmittable && bytesInFlight+bytes < s.GetCongestionWindow() {
		if bytesInFlight == 0 {
			s.sampler.markAppLimited()
		}
	} else if isRetransmittable {
		s.wasCwndLim = true
	}
}

func (s *Sender) OnPacketAcked(
	number congestion.PacketNumber,
	ackedBytes congestion.ByteCount,
	priorInFlight congestion.ByteCount,
	eventTime monotime.Time,
) {
	s.OnCongestionEventEx(priorInFlight, eventTime, []congestion.AckedPacketInfo{{
		PacketNumber: number,
		BytesAcked:   ackedBytes,
		ReceivedTime: eventTime,
	}}, nil)
}

func (s *Sender) OnCongestionEvent(
	number congestion.PacketNumber,
	lostBytes congestion.ByteCount,
	priorInFlight congestion.ByteCount,
) {
	s.OnCongestionEventEx(priorInFlight, 0, nil, []congestion.LostPacketInfo{{
		PacketNumber: number,
		BytesLost:    lostBytes,
	}})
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

	rs := s.sampler.onCongestionEvent(eventTime, ackedPackets, lostPackets)
	rttUs := s.sampleRTTUs(rs.rttUs, len(ackedPackets) > 0)
	srttUs := s.currentSRTTUs(rttUs)

	if rs.ackedPkts > 0 {
		s.ackedTotal.Add(uint64(rs.ackedPkts))
	}
	if rs.losses > 0 {
		s.lostTotal.Add(uint64(rs.losses))
	}
	if srttUs > 0 {
		s.srttNs.Store(int64(srttUs) * 1000)
	}

	s.updateRecovery(ackedPackets, rs.largestLost, mss, srttUs)

	isCwndLim := s.wasCwndLim || priorInFlight+s.maxDatagramSize >= cwndBytes
	if rs.ackedPkts > 0 {
		s.wasCwndLim = false
	}
	if rs.ackedPkts == 0 && rs.losses == 0 {
		return
	}

	in := ackIn{
		nowUs:             nowUs,
		maxPacingRate:     s.maxPacingRate.Load(),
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
	s.cwnd = max(out.cwnd, minCwndPkts)
	s.pacingRate = out.pacingRate
	if s.core.minRTTUs > 0 {
		s.minRTTNs.Store(int64(s.core.minRTTUs) * 1000)
	}
}

func (s *Sender) updateRecovery(acked []congestion.AckedPacketInfo, largestLost congestion.PacketNumber, mss, srtt uint32) {
	if largestLost > s.endRecoveryAt && s.caState != caLoss {
		if s.InRecovery() {
			s.core.onStateChange(caOpen, s.cwnd)
		}
		s.ssthresh = s.core.ssthresh(&s.params, s.cwnd, mss, srtt, caRecovery)
		s.caState = caRecovery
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
	s.ssthresh = s.core.ssthresh(&s.params, s.cwnd, mss, srttUs, caLoss)
	s.core.onStateChange(caLoss, s.cwnd)
	s.caState = caLoss
	s.cwnd = minCwndPkts
	if s.lastSent != invalidPacketNumber {
		s.endRecoveryAt = s.lastSent
	}
	refRTT := srttUs
	if refRTT == 0 {
		refRTT = defaultInitRTTUs
	}
	s.pacingRate = cwndToRateBps(s.cwnd, mss, refRTT, gainUnit, s.maxPacingRate.Load())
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
		return uint32(min(max(scaled, uint64(minCwndPkts)), uint64(s.cwndClamp)))
	}
	if s.cwnd != initialCwndPackets && s.cwnd != minCwndPkts {
		s.cwnd = scalePkts(s.cwnd)
	}
	s.ssthresh = scalePkts(s.ssthresh)
	s.core.savedCwnd = scalePkts(s.core.savedCwnd)
	s.pacer.setMaxDatagramSize(size)
}

func (s *Sender) InSlowStart() bool { return s.core.phase == phaseFastStart }
func (s *Sender) InRecovery() bool  { return s.caState >= caCWR }

func (s *Sender) GetCongestionWindow() congestion.ByteCount {
	return congestion.ByteCount(max(s.cwnd, minCwndPkts)) * s.maxDatagramSize
}

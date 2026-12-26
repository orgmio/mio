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
	Version                   = "v2.0.7"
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

	core coreState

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
	pressure      uint8
	lastPressure  monotime.Time
	inFlight      congestion.ByteCount
	noAckSince    monotime.Time
}

var _ congestion.CongestionControlEx = (*Sender)(nil)

// NewSender 为指定初始最大数据报长度创建 cubo QUIC 拥塞控制器。
func NewSender(initialMaxDatagramSize congestion.ByteCount) *Sender {
	if initialMaxDatagramSize <= 0 {
		initialMaxDatagramSize = congestion.InitialPacketSize
	}
	s := &Sender{
		core:            coreState{step: 1, since: uint32(usecPerSec), refreshed: uint32(usecPerSec)},
		sampler:         newRateSampler(),
		maxDatagramSize: initialMaxDatagramSize,
		cwnd:            initialCwndPackets,
		cwndClamp:       uint32(congestion.MaxCongestionWindowPackets),

		caState:       caOpen,
		lastSent:      invalidPacketNumber,
		endRecoveryAt: invalidPacketNumber,
	}
	s.pacingRate = initialRate(uint32(initialMaxDatagramSize), defaultInitRTTUs)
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
	return bytesInFlight < s.GetCongestionWindow()
}

func (s *Sender) MaybeExitSlowStart() {}

func (s *Sender) OnPacketSent(
	sentTime monotime.Time,
	bytesInFlight congestion.ByteCount,
	packetNumber congestion.PacketNumber,
	bytes congestion.ByteCount,
	isRetransmittable bool,
) {
	// 纯 ACK 不占用发送预算，也不刷新数据包的空闲计时。
	if !isRetransmittable {
		return
	}
	// HyNetworks/quic-go 回调时已将本包计入在途字节。
	priorInFlight := max(0, bytesInFlight-bytes)
	s.trackFlight(sentTime, priorInFlight)
	s.inFlight = bytesInFlight
	if priorInFlight == 0 && s.caState == caOpen && s.core.bw > 0 {
		refRTT := s.core.rtt
		if refRTT == 0 {
			refRTT = defaultInitRTTUs
		}
		if sentTime.Sub(s.pacer.lastSent) >= time.Duration(refRTT)*time.Microsecond {
			s.core.restart = s.core.canRestart()
			s.core.pressure, s.pressure = 0, 0
			// 巡航窗口可达数倍 BDP，不能直接以整个窗口推算重启速率。
			floorRate := initialCwndPackets * uint64(s.maxDatagramSize) * usecPerSec / uint64(refRTT)
			if s.InSlowStart() && s.core.start.ceiling == 0 {
				floorRate = initialRate(uint32(s.maxDatagramSize), refRTT)
			}
			s.pacingRate = max(uint64(s.core.bw)*64, floorRate)
		}
	}
	s.pacer.onPacketSent(sentTime, bytes, s.pacerRateBps())
	// 两次发送压力至少相隔一个短窗口，避免同一次突发反复计数。
	if (bytesInFlight >= s.GetCongestionWindow() || s.pacer.tokens < s.maxDatagramSize) &&
		(s.lastPressure.IsZero() || sentTime.Sub(s.lastPressure) >= time.Duration(max(1, s.core.rtt/8))*time.Microsecond) {
		s.lastPressure = sentTime
		s.pressure = min(2, s.pressure+1)
	}
	s.sampler.onPacketSent(sentTime, priorInFlight, packetNumber, bytes, s.maxDatagramSize)
	s.lastSent = packetNumber

	if priorInFlight == 0 && bytes < s.GetCongestionWindow() {
		s.sampler.markAppLimited()
	}
}

func (s *Sender) trackFlight(now monotime.Time, prior congestion.ByteCount) {
	if s.inFlight == 0 {
		s.noAckSince = now
		return
	}
	// QueueProbePacket 会先移除旧包，且不回调丢包或超时。仅在持续无确认时收缩窗口。
	if prior >= s.inFlight || s.caState == caLoss || s.rttStats == nil || s.rttStats.SmoothedRTT() <= 0 {
		return
	}
	if pto := s.rttStats.PTO(true); pto > 0 && now.Sub(s.noAckSince)/3 >= pto {
		s.OnRetransmissionTimeout(true)
	}
}

// HyNetworks/quic-go 在调用 OnCongestionEventEx 前仍会逐包触发 OnPacketAcked 和 OnCongestionEvent，
// 实现 CongestionControlEx 时此处必须留空，避免重复计数及无时间戳回调破坏状态机。
func (s *Sender) OnPacketAcked(
	_ congestion.PacketNumber,
	_ congestion.ByteCount,
	_ congestion.ByteCount,
	_ monotime.Time,
) {
}

func (s *Sender) OnCongestionEvent(
	_ congestion.PacketNumber,
	_ congestion.ByteCount,
	_ congestion.ByteCount,
) {
}

func (s *Sender) OnCongestionEventEx(
	priorInFlight congestion.ByteCount,
	eventTime monotime.Time,
	ackedPackets []congestion.AckedPacketInfo,
	lostPackets []congestion.LostPacketInfo,
) {
	nowUs := s.nowUs(eventTime)
	mss := uint32(max(s.maxDatagramSize, 1))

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
	s.inFlight = inFlight
	if len(ackedPackets) > 0 {
		s.noAckSince = eventTime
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

	if s.caState == caLoss {
		s.core.enter(uint32(nowUs), phaseDrain, true)
	}
	s.updateRecovery(ackedPackets, rs.largestLost)
	if s.caState == caLoss || rs.ackedPkts == 0 && rs.losses == 0 {
		return
	}

	in := ackIn{
		now: uint32(nowUs), rtt: uint32(max(rttUs, 0)), srtt: srttUs,
		sendSpan: uint32(max(rs.sendSpanUs, 0)), ackSpan: uint32(max(rs.ackSpanUs, 0)),
		interval: uint32(max(rs.intervalUs, 0)), mss: mss,
		delivered: s.sampler.deliveredPkts, prior: rs.priorDelivered, acked: rs.ackedPkts, lost: uint32(rs.losses),
		sample: rs.deliveredPkts, sampleLost: rs.sampleLost, bytes: rs.deliveredBytes,
		pace: s.pacerRateBps(), limit: s.maxPacingRate.Load(), flight: s.bytesToPacketsCeil(inFlight),
		cwnd: s.cwnd, clamp: s.cwndClamp, state: s.caState, limited: rs.isAppLimited, idle: rs.idle,
	}
	in.pressure = s.pressure
	in.totalBytes = s.sampler.deliveredBytes
	s.pressure = 0
	out := s.core.onAck(&in)
	s.cwnd = max(out.cwnd, minCwndPkts)
	if out.pace > 0 {
		s.pacingRate = out.pace
	}
	if out.ssthresh > 0 {
		s.ssthresh = out.ssthresh
	}
	if s.core.rtt > 0 {
		s.minRTTNs.Store(int64(s.core.rtt) * 1000)
	}
}

func (s *Sender) updateRecovery(acked []congestion.AckedPacketInfo, largestLost congestion.PacketNumber) {
	if largestLost > s.endRecoveryAt && s.caState != caLoss {
		s.caState = caRecovery
		s.endRecoveryAt = s.lastSent
		return
	}
	if s.InRecovery() {
		for _, pkt := range acked {
			if pkt.PacketNumber > s.endRecoveryAt {
				s.caState = caOpen
				return
			}
		}
	}
}

func (s *Sender) OnRetransmissionTimeout(packetsRetransmitted bool) {
	if !packetsRetransmitted {
		return
	}
	mss := uint32(max(s.maxDatagramSize, 1))
	srttUs := s.currentSRTTUs(-1)
	s.core.savedCwnd = s.cwnd
	s.caState = caLoss
	s.core.restart, s.pressure = false, 0
	s.core.pressure = 0
	s.cwnd = minCwndPkts
	if s.lastSent != invalidPacketNumber {
		s.endRecoveryAt = s.lastSent
	}
	refRTT := srttUs
	if refRTT == 0 {
		refRTT = defaultInitRTTUs
	}
	s.pacingRate = uint64(s.cwnd) * uint64(mss) * usecPerSec / uint64(refRTT)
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
		if pkts == 0 {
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
func (s *Sender) InRecovery() bool  { return s.caState >= caRecovery }

func (s *Sender) GetCongestionWindow() congestion.ByteCount {
	return congestion.ByteCount(max(s.cwnd, minCwndPkts)) * s.maxDatagramSize
}

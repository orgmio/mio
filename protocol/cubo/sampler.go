package cubo

import (
	"time"

	"github.com/apernet/quic-go/congestion"
	"github.com/apernet/quic-go/monotime"
)

const invalidPacketNumber congestion.PacketNumber = -1

const (
	initialQueueCapacity = 128
	maxQueueSpan         = 65536
)

type sentPacketState struct {
	lost           uint32
	idle           bool
	present        bool
	mtuProbe       bool
	isAppLimited   bool
	sentTime       monotime.Time
	firstSentTime  monotime.Time
	deliveredTime  monotime.Time
	deliveredPkts  uint32
	deliveredBytes uint64
	size           congestion.ByteCount
}

type packetQueue struct {
	ring        []sentPacketState
	head        int
	count       int
	presentCnt  int
	firstPacket congestion.PacketNumber
}

func newPacketQueue(capacity int) packetQueue {
	return packetQueue{
		ring:        make([]sentPacketState, capacity),
		firstPacket: invalidPacketNumber,
	}
}

func (q *packetQueue) empty() bool { return q.count == 0 }
func (q *packetQueue) len() int    { return q.count }

func (q *packetQueue) at(offset int) *sentPacketState {
	return &q.ring[(q.head+offset)%len(q.ring)]
}

func (q *packetQueue) grow(minCap int) {
	newCap := max(len(q.ring)*2, minCap)
	next := make([]sentPacketState, newCap)
	if q.count > 0 {
		firstPart := min(q.count, len(q.ring)-q.head)
		copy(next, q.ring[q.head:q.head+firstPart])
		if rest := q.count - firstPart; rest > 0 {
			copy(next[firstPart:], q.ring[:rest])
		}
	}
	q.ring = next
	q.head = 0
}

func (q *packetQueue) popFront() {
	if q.count == 0 {
		return
	}
	q.ring[q.head] = sentPacketState{}
	q.head = (q.head + 1) % len(q.ring)
	q.count--
}

func (q *packetQueue) trimFront() {
	for q.count > 0 && !q.ring[q.head].present {
		q.popFront()
		q.firstPacket++
	}
	if q.count == 0 {
		q.head = 0
		q.firstPacket = invalidPacketNumber
	}
}

func (q *packetQueue) emplace(pn congestion.PacketNumber, state sentPacketState) {
	if pn < 0 {
		return
	}
	state.present = true
	if q.count == 0 {
		q.head = 0
		q.firstPacket = pn
		q.ring[0] = state
		q.count = 1
		q.presentCnt = 1
		return
	}
	if pn < q.firstPacket {
		return
	}
	offset := int(pn - q.firstPacket)
	if offset >= maxQueueSpan {
		q.removeUpTo(pn - maxQueueSpan + 1)
		if q.count == 0 {
			q.head = 0
			q.firstPacket = pn
			q.ring[0] = state
			q.count = 1
			q.presentCnt = 1
			return
		}
		offset = int(pn - q.firstPacket)
	}
	if offset >= len(q.ring) {
		q.grow(offset + 1)
	}
	if offset >= q.count {
		for i := q.count; i < offset; i++ {
			*q.at(i) = sentPacketState{}
		}
		q.count = offset + 1
	}
	slot := q.at(offset)
	if !slot.present {
		q.presentCnt++
	}
	*slot = state
}

func (q *packetQueue) take(pn congestion.PacketNumber) (sentPacketState, bool) {
	if pn < 0 || q.presentCnt == 0 || pn < q.firstPacket {
		return sentPacketState{}, false
	}
	offset := int(pn - q.firstPacket)
	if offset >= q.len() {
		return sentPacketState{}, false
	}
	slot := q.at(offset)
	if !slot.present {
		return sentPacketState{}, false
	}
	out := *slot
	*slot = sentPacketState{}
	q.presentCnt--
	if pn == q.firstPacket {
		q.trimFront()
	}
	return out, true
}

func (q *packetQueue) removeUpTo(pn congestion.PacketNumber) {
	for !q.empty() && q.firstPacket != invalidPacketNumber && q.firstPacket < pn {
		if q.ring[q.head].present {
			q.presentCnt--
		}
		q.popFront()
		q.firstPacket++
	}
	q.trimFront()
}

type rateSample struct {
	sampleLost     uint32
	idle           bool
	priorDelivered uint32
	deliveredPkts  uint32
	deliveredBytes uint64
	sendSpanUs     int32
	ackSpanUs      int32
	intervalUs     int32
	rttUs          int32
	ackedPkts      uint32
	losses         int32
	largestLost    congestion.PacketNumber
	isAppLimited   bool
}

type rateSampler struct {
	lost                 uint32
	queue                packetQueue
	deliveredPkts        uint32
	deliveredBytes       uint64
	deliveredTime        monotime.Time
	firstSentTime        monotime.Time
	lastSentPacket       congestion.PacketNumber
	isAppLimited         bool
	endOfAppLimitedPhase congestion.PacketNumber
}

func newRateSampler() *rateSampler {
	return &rateSampler{
		queue:                newPacketQueue(initialQueueCapacity),
		lastSentPacket:       invalidPacketNumber,
		endOfAppLimitedPhase: invalidPacketNumber,
	}
}

func (r *rateSampler) markAppLimited() {
	r.isAppLimited = true
	r.endOfAppLimitedPhase = r.lastSentPacket
}

func (r *rateSampler) onPacketSent(
	sentTime monotime.Time,
	priorInFlight congestion.ByteCount,
	pn congestion.PacketNumber,
	size, maxDatagramSize congestion.ByteCount,
) {
	r.lastSentPacket = pn
	if priorInFlight == 0 {
		r.firstSentTime = sentTime
		r.deliveredTime = sentTime
	}
	r.queue.emplace(pn, sentPacketState{
		lost: r.lost, idle: priorInFlight == 0 && r.deliveredPkts != 0,
		mtuProbe:       size > maxDatagramSize,
		sentTime:       sentTime,
		firstSentTime:  r.firstSentTime,
		deliveredTime:  r.deliveredTime,
		deliveredPkts:  r.deliveredPkts,
		deliveredBytes: r.deliveredBytes,
		size:           size,
		isAppLimited:   r.isAppLimited,
	})
}

func (r *rateSampler) onCongestionEvent(
	eventTime monotime.Time,
	ackedPackets []congestion.AckedPacketInfo,
	lostPackets []congestion.LostPacketInfo,
) rateSample {
	var rs rateSample
	rs.intervalUs = -1
	rs.rttUs = -1
	rs.largestLost = invalidPacketNumber

	for _, lost := range lostPackets {
		state, ok := r.queue.take(lost.PacketNumber)
		if ok && state.mtuProbe {
			continue
		}
		rs.losses++
		r.lost++
		rs.largestLost = max(rs.largestLost, lost.PacketNumber)
	}

	var hasAnchor bool
	var anchor sentPacketState
	var minSampleRTT time.Duration

	for _, ack := range ackedPackets {
		rs.ackedPkts++
		if r.isAppLimited && (r.endOfAppLimitedPhase == invalidPacketNumber || ack.PacketNumber > r.endOfAppLimitedPhase) {
			r.isAppLimited = false
		}
		state, ok := r.queue.take(ack.PacketNumber)
		if !ok {
			r.deliveredPkts++
			r.deliveredBytes += uint64(ack.BytesAcked)
			r.deliveredTime = eventTime
			continue
		}
		r.deliveredPkts++
		r.deliveredBytes += uint64(state.size)
		r.deliveredTime = eventTime

		if !hasAnchor ||
			int32(state.deliveredPkts-anchor.deliveredPkts) > 0 ||
			(state.deliveredPkts == anchor.deliveredPkts && state.sentTime.After(anchor.sentTime)) {
			hasAnchor = true
			anchor = state
		}
		if rtt := eventTime.Sub(state.sentTime); rtt > 0 && (minSampleRTT == 0 || rtt < minSampleRTT) {
			minSampleRTT = rtt
		}
	}

	if !hasAnchor {
		rs.priorDelivered = r.deliveredPkts
		rs.isAppLimited = r.isAppLimited
		return rs
	}

	r.firstSentTime = anchor.sentTime
	rs.priorDelivered = anchor.deliveredPkts
	rs.sampleLost = r.lost - anchor.lost
	rs.idle = anchor.idle
	rs.isAppLimited = anchor.isAppLimited

	if minSampleRTT > 0 {
		rttUs := minSampleRTT.Microseconds()
		if rttUs <= 0 {
			rttUs = 1
		}
		if rttUs > 0x7fffffff {
			rttUs = 0x7fffffff
		}
		rs.rttUs = int32(rttUs)
	}

	if anchor.deliveredTime.IsZero() || anchor.firstSentTime.IsZero() {
		return rs
	}
	rs.deliveredPkts = r.deliveredPkts - anchor.deliveredPkts
	rs.deliveredBytes = r.deliveredBytes - anchor.deliveredBytes

	sndUs := anchor.sentTime.Sub(anchor.firstSentTime).Microseconds()
	ackUs := eventTime.Sub(anchor.deliveredTime).Microseconds()
	if sndUs > 0 {
		rs.sendSpanUs = int32(min(sndUs, 0x7fffffff))
	}
	if ackUs > 0 {
		rs.ackSpanUs = int32(min(ackUs, 0x7fffffff))
	}
	intervalUs := max(sndUs, ackUs)
	if intervalUs <= 0 {
		return rs
	}
	if intervalUs > 0x7fffffff {
		intervalUs = 0x7fffffff
	}
	rs.intervalUs = int32(intervalUs)
	return rs
}

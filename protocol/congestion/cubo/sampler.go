package cubo

import (
	"time"

	"github.com/apernet/quic-go/congestion"
	"github.com/apernet/quic-go/monotime"
)

const invalidPacketNumber congestion.PacketNumber = -1

const (
	initialQueueCapacity = 256
	maxTrackedQueueSpan  = 65536
)

type sentPacketState struct {
	present        bool
	mtuProbe       bool
	sentTime       monotime.Time
	firstSentTime  monotime.Time
	deliveredTime  monotime.Time
	deliveredPkts  uint32
	deliveredBytes uint64
	size           congestion.ByteCount
	isAppLimited   bool
}

type packetQueue struct {
	ring        []sentPacketState
	head        int
	tail        int
	full        bool
	presentCnt  int
	firstPacket congestion.PacketNumber
}

func newPacketQueue(capacity int) packetQueue {
	return packetQueue{
		ring:        make([]sentPacketState, capacity),
		firstPacket: invalidPacketNumber,
	}
}

func (q *packetQueue) len() int {
	if q.full {
		return len(q.ring)
	}
	if q.tail >= q.head {
		return q.tail - q.head
	}
	return q.tail - q.head + len(q.ring)
}

func (q *packetQueue) empty() bool {
	return !q.full && q.head == q.tail
}

func (q *packetQueue) grow() {
	old := q.ring
	newCap := len(old) * 2
	if newCap == 0 {
		newCap = initialQueueCapacity
	}
	q.ring = make([]sentPacketState, newCap)
	n := copy(q.ring, old[q.head:])
	copy(q.ring[n:], old[:q.head])
	q.head = 0
	q.tail = len(old)
	q.full = false
}

func (q *packetQueue) pushBack(v sentPacketState) {
	if q.full || len(q.ring) == 0 {
		q.grow()
	}
	q.ring[q.tail] = v
	q.tail++
	if q.tail == len(q.ring) {
		q.tail = 0
	}
	if q.tail == q.head {
		q.full = true
	}
}

func (q *packetQueue) popFront() {
	if q.empty() {
		return
	}
	q.full = false
	q.ring[q.head] = sentPacketState{}
	q.head++
	if q.head == len(q.ring) {
		q.head = 0
	}
}

func (q *packetQueue) at(offset int) *sentPacketState {
	idx := (q.head + offset) % len(q.ring)
	return &q.ring[idx]
}

func (q *packetQueue) trimFront() {
	for !q.empty() && !q.ring[q.head].present {
		q.popFront()
		q.firstPacket++
	}
	if q.empty() {
		q.firstPacket = invalidPacketNumber
		// 仅释放异常跨度形成的大数组，普通窗口复用原有容量。
		if len(q.ring) >= maxTrackedQueueSpan {
			*q = newPacketQueue(initialQueueCapacity)
		}
	}
}

func (q *packetQueue) emplace(pn congestion.PacketNumber, state sentPacketState) {
	if pn < 0 {
		return
	}
	state.present = true
	if q.presentCnt == 0 {
		q.head, q.tail, q.full = 0, 0, false
		q.pushBack(state)
		q.presentCnt = 1
		q.firstPacket = pn
		return
	}
	last := q.firstPacket + congestion.PacketNumber(q.len()-1)
	if pn <= last {
		return
	}
	// 防止对端跳过极大包号区间导致环形缓冲区无界扩张。
	if pn-q.firstPacket >= maxTrackedQueueSpan {
		q.removeUpTo(pn - maxTrackedQueueSpan/2)
		if q.presentCnt == 0 {
			q.pushBack(state)
			q.presentCnt = 1
			q.firstPacket = pn
			return
		}
	}
	offset := int(pn - q.firstPacket)
	if gap := offset - q.len(); gap > 0 {
		for range gap {
			q.pushBack(sentPacketState{})
		}
	}
	q.pushBack(state)
	q.presentCnt++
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

// rateSample 对应 Linux tcp_rate.c 产出的单次 ACK 事件速率采样快照。
type rateSample struct {
	priorDelivered uint32
	deliveredPkts  uint32
	deliveredBytes uint64
	intervalUs     int32
	rttUs          int32
	ackedPkts      uint32
	losses         int32
	largestLost    congestion.PacketNumber
	isAppLimited   bool
}

// rateSampler 按 Linux tcp_rate_skb_sent / tcp_rate_skb_delivered / tcp_rate_gen 语义生成交付速率样本。
type rateSampler struct {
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
	isRetransmittable bool,
) {
	r.lastSentPacket = pn
	if !isRetransmittable {
		return
	}
	if priorInFlight == 0 {
		r.firstSentTime = sentTime
		r.deliveredTime = sentTime
	}
	r.queue.emplace(pn, sentPacketState{
		// quic-go 的批量丢包回调没有探测标志。记录发送时超过当前 MTU 的包。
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

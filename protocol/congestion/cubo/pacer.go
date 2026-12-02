package cubo

import (
	"math/bits"
	"time"

	"github.com/apernet/quic-go/congestion"
	"github.com/apernet/quic-go/monotime"
)

const (
	pacerMaxBurstPackets = 10
	pacerBurstWindowNs   = uint64(4 * congestion.MinPacingDelay)
	nsPerSec             = uint64(time.Second)
)

// tokenPacer 使用 128 位整数算术实现抗溢出的发送令牌桶。
type tokenPacer struct {
	tokens          congestion.ByteCount
	maxDatagramSize congestion.ByteCount
	lastSent        monotime.Time
}

func newTokenPacer(maxDatagramSize congestion.ByteCount) tokenPacer {
	if maxDatagramSize <= 0 {
		maxDatagramSize = congestion.InitialPacketSize
	}
	return tokenPacer{
		tokens:          pacerMaxBurstPackets * maxDatagramSize,
		maxDatagramSize: maxDatagramSize,
	}
}

func mulDivU64(a, b, div uint64) uint64 {
	hi, lo := bits.Mul64(a, b)
	if hi >= div {
		return u64Max
	}
	q, _ := bits.Div64(hi, lo, div)
	return q
}

func (p *tokenPacer) maxBurst(rateBps uint64) congestion.ByteCount {
	pktFloor := uint64(pacerMaxBurstPackets * p.maxDatagramSize)
	timeWindow := mulDivU64(rateBps, pacerBurstWindowNs, nsPerSec)
	burst := max(pktFloor, timeWindow)
	if burst > (1<<62 - 1) {
		burst = 1<<62 - 1
	}
	return congestion.ByteCount(burst)
}

func (p *tokenPacer) budget(now monotime.Time, rateBps uint64) congestion.ByteCount {
	capBytes := p.maxBurst(rateBps)
	if p.lastSent.IsZero() {
		return capBytes
	}
	elapsed := now.Sub(p.lastSent)
	if elapsed <= 0 {
		return min(p.tokens, capBytes)
	}
	added := mulDivU64(rateBps, uint64(elapsed.Nanoseconds()), nsPerSec)
	cur := uint64(max(p.tokens, 0))
	if added > uint64(capBytes) || cur+added >= uint64(capBytes) {
		return capBytes
	}
	return congestion.ByteCount(cur + added)
}

func (p *tokenPacer) onPacketSent(sentTime monotime.Time, size congestion.ByteCount, rateBps uint64) {
	avail := p.budget(sentTime, rateBps)
	if size >= avail {
		p.tokens = 0
	} else {
		p.tokens = avail - size
	}
	p.lastSent = sentTime
}

func (p *tokenPacer) timeUntilSend(rateBps uint64) monotime.Time {
	if p.lastSent.IsZero() || p.tokens >= p.maxDatagramSize {
		return 0
	}
	deficit := uint64(p.maxDatagramSize - p.tokens)
	bw := max(rateBps, minPacingBps)
	hi, lo := bits.Mul64(deficit, nsPerSec)
	waitNs, rem := bits.Div64(hi, lo, bw)
	if rem > 0 {
		waitNs++
	}
	delay := max(congestion.MinPacingDelay, time.Duration(waitNs))
	return p.lastSent.Add(delay)
}

func (p *tokenPacer) setMaxDatagramSize(size congestion.ByteCount) {
	p.maxDatagramSize = size
}

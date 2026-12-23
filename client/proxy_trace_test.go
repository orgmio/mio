package client

import (
	"net/http"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/apernet/quic-go/qlog"
	"github.com/apernet/quic-go/qlogwriter"
)

type receiveTrace struct {
	sync.Mutex
	times map[qlog.PacketNumber]time.Time
}

func (r *receiveTrace) AddProducer() qlogwriter.Recorder { return r }
func (r *receiveTrace) Close() error                     { return nil }
func (r *receiveTrace) RecordEvent(event qlogwriter.Event) {
	if e, ok := event.(qlog.PacketReceived); ok && e.Header.PacketType == qlog.PacketType1RTT {
		now := time.Now()
		r.Lock()
		r.times[e.Header.PacketNumber] = now
		r.Unlock()
	}
}

type download struct {
	tr   *http.Transport
	id   atomic.Int64
	gaps []readGap
}
type readGap struct{ start, end time.Time }
type span struct {
	id     qlog.StreamID
	lo, hi int64
}
type sentPacket struct {
	at     time.Time
	pn     qlog.PacketNumber
	n      int
	repeat int64
	frames []span
}
type windowBlock struct {
	start, end time.Time
	credit     int64
	stats      proxyStats
}

// 以阻塞起点对齐 1 ms 分桶，重传之间的空桶仍计入静默。
func (b windowBlock) activity(packets []sentPacket) (quiet, retry time.Duration, repeated int64) {
	quiet = b.end.Sub(b.start)
	last, lastRetry := -time.Millisecond, -time.Millisecond
	for _, p := range packets {
		if p.at.Before(b.start) || !p.at.Before(b.end) || len(p.frames) == 0 {
			continue
		}
		bucket := p.at.Sub(b.start).Truncate(time.Millisecond)
		d := min(time.Millisecond, b.end.Sub(b.start)-bucket)
		if bucket != last {
			last = bucket
			quiet -= d
		}
		if p.repeat > 0 && bucket != lastRetry {
			lastRetry = bucket
			retry += d
		}
		repeated += p.repeat
	}
	return
}

func (p *proxyTrace) analyze(t *testing.T, begin time.Time, rx *receiveTrace, downloads []download) {
	p.mu.Lock()
	defer p.mu.Unlock()
	rx.Lock()
	defer rx.Unlock()
	if len(rx.times) == 0 {
		t.Fatal("客户端未记录收包")
	}
	const interval = 40 * time.Millisecond
	var peak, bytes int
	var ramp time.Duration
	left := 0
	for _, pkt := range p.packets {
		bytes += pkt.n
		for pkt.at.Sub(p.packets[left].at) >= interval {
			bytes -= p.packets[left].n
			left++
		}
		if pkt.at.Sub(begin) < interval {
			continue
		}
		peak = max(peak, bytes)
		if ramp == 0 && bytes >= 342_000_000/8*int(interval/time.Millisecond)/1000 {
			ramp = pkt.at.Sub(begin)
		}
	}
	t.Logf("40ms 滑窗峰值 %.2f Mbps，首次达到 342 Mbps %v，最大 RTT 增量 %v", float64(peak)*8e-6/interval.Seconds(), ramp, p.stats.peakLift)
	for _, b := range p.blocks {
		if b.end.IsZero() {
			t.Logf("额度 %d 尚未更新", b.credit)
			continue
		}
		quiet, retry, n := b.activity(p.packets)
		t.Logf("阻塞 %v 额度=%d in_flight=%d bytes_retransmitted=%d cwnd=%d srtt=%v MAX_DATA 延迟=%v 无流数据=%v 重传活跃=%v 重传字节=%d", b.start.Sub(begin), b.credit, b.stats.flight, b.stats.repeated, b.stats.window, b.stats.rtt, b.end.Sub(b.start), quiet, retry, n)
	}
	for i := range downloads {
		d := &downloads[i]
		id := qlog.StreamID(d.id.Load())
		var frames []arrival
		for _, pkt := range p.packets {
			for _, f := range pkt.frames {
				if f.id == id {
					frames = append(frames, arrival{f, pkt.at, p.losses[pkt.pn], rx.times[pkt.pn]})
				}
			}
		}
		if len(frames) == 0 {
			t.Errorf("流 %d 无发送记录", id)
			continue
		}
		slices.SortStableFunc(frames, func(a, b arrival) int { return int(a.lo - b.lo) })
		var longest time.Duration
		for _, g := range d.gaps {
			longest = max(longest, g.end.Sub(g.start))
		}
		for _, g := range d.gaps {
			if g.end.Sub(g.start) == longest || g.end.Sub(begin) >= 800*time.Millisecond && g.start.Sub(begin) <= 1300*time.Millisecond {
				traceGap(t, begin, g, frames)
			}
		}
	}
}

type arrival struct {
	span
	sent, lost, received time.Time
}

// 按偏移合并已到达区间，返回首个缺口和缺口之后的唯一字节数。
func reorder(frames []arrival, at time.Time) (next, queued int64) {
	var high int64
	for _, f := range frames {
		if f.received.IsZero() || !f.received.Before(at) {
			continue
		}
		if f.lo <= next {
			next = max(next, f.hi)
		} else {
			queued += max(0, f.hi-max(high, f.lo))
		}
		high = max(high, f.hi)
	}
	return
}

func traceGap(t *testing.T, begin time.Time, g readGap, frames []arrival) {
	offset, _ := reorder(frames, g.start)
	// HTTP 分块可能跨过多个 STREAM 帧，优先关联停顿期间真正补齐的最后一个丢失区间。
	end, _ := reorder(frames, g.end)
	var latest time.Time
	for _, f := range frames {
		if f.lo < offset || f.lo >= end || f.lost.IsZero() {
			continue
		}
		for _, retry := range frames {
			if retry.lo <= f.lo && f.lo < retry.hi && retry.received.After(g.start) && retry.received.Before(g.end) && retry.received.After(latest) {
				next, _ := reorder(frames, retry.received)
				if next == f.lo {
					offset, latest = f.lo, retry.received
				}
			}
		}
	}
	var attempts []arrival
	for _, f := range frames {
		if f.lo <= offset && offset < f.hi {
			attempts = append(attempts, f)
		}
	}
	slices.SortFunc(attempts, func(a, b arrival) int { return a.sent.Compare(b.sent) })
	t.Logf("流 %d HTTP 停顿 %v 至 %v，间隔 %v，缺口 %d", frames[0].id, g.start.Sub(begin), g.end.Sub(begin), g.end.Sub(g.start), offset)
	stamp := func(at time.Time) string {
		if at.IsZero() {
			return "未观测"
		}
		return at.Sub(begin).String()
	}
	for i, f := range attempts {
		t.Logf("stream_id=%d offset=%d length=%d 第%d次重传(0为首发) 发送=%v 判丢=%s 收到=%s", f.id, f.lo, f.hi-f.lo, i, f.sent.Sub(begin), stamp(f.lost), stamp(f.received))
		if !f.received.IsZero() {
			_, queued := reorder(frames, f.received)
			t.Logf("补齐前乱序积压 %d 字节，HTTP 恢复距收包 %v", queued, g.end.Sub(f.received))
			break
		}
	}
}

func TestProxyReorder(t *testing.T) {
	now := time.Now()
	frames := []arrival{
		{span: span{lo: 0, hi: 100}, received: now},
		{span: span{lo: 100, hi: 200}, received: now.Add(time.Second)},
		{span: span{lo: 200, hi: 300}, received: now},
		{span: span{lo: 250, hi: 350}, received: now},
	}
	if next, queued := reorder(frames, now.Add(time.Second)); next != 100 || queued != 150 {
		t.Fatalf("补齐前偏移 %d，积压 %d", next, queued)
	}
	if next, queued := reorder(frames, now.Add(2*time.Second)); next != 350 || queued != 0 {
		t.Fatalf("补齐后偏移 %d，积压 %d", next, queued)
	}
}

func TestProxyWindowActivity(t *testing.T) {
	now := time.Now()
	b := windowBlock{start: now, end: now.Add(4500 * time.Microsecond)}
	var packets []sentPacket
	for _, us := range []int{1000, 1100, 4200, 4500} {
		packets = append(packets, sentPacket{at: now.Add(time.Duration(us) * time.Microsecond), repeat: 10, frames: []span{{hi: 10}}})
	}
	if quiet, retry, n := b.activity(packets); quiet != 3*time.Millisecond || retry != 1500*time.Microsecond || n != 30 {
		t.Fatalf("静默 %v，重传 %v，字节 %d", quiet, retry, n)
	}
}

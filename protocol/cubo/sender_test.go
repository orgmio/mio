package cubo

import (
	"testing"
	"time"

	"github.com/apernet/quic-go/congestion"
	"github.com/apernet/quic-go/monotime"
)

func TestAckBudget(t *testing.T) {
	s := NewSender(1250)
	start := monotime.Now()
	s.OnPacketSent(start, 1250, 1, 1250, true)
	before := s.pacer
	for pn := congestion.PacketNumber(2); pn <= 1000; pn++ {
		s.OnPacketSent(start.Add(time.Duration(pn)*time.Microsecond), 1250, pn, 40, false)
	}
	if s.pacer != before || s.lastSent != 1 || s.sampler.lastSentPacket != 1 {
		t.Fatal("纯 ACK 消耗预算或改变数据包时间线")
	}
	s.OnPacketSent(start.Add(time.Millisecond), 1300, 1001, 50, true)
	if s.pacer.tokens >= s.pacer.maxBurst(s.pacerRateBps()) || s.lastSent != 1001 {
		t.Fatal("需要确认的小包未计入预算")
	}
}

func TestIdleRate(t *testing.T) {
	s := NewSender(1250)
	s.core.phase, s.core.rtt, s.core.bw = phaseCruise, 100000, 156250
	s.cwnd = 3200
	s.pacingRate = 8000000
	start := monotime.Now()
	s.pacer.lastSent = start
	s.OnPacketSent(start.Add(time.Millisecond), 1250, 1, 1250, true)
	if s.pacingRate != 8000000 {
		t.Fatal("短暂清空在途数据改变了发送速率")
	}
	s.OnPacketSent(start.Add(time.Second), 0, 2, 40, false)
	s.OnPacketSent(start.Add(time.Second), 1250, 3, 1250, true)
	if s.pacingRate != 10000000 || !s.core.restart {
		t.Fatalf("空闲后未按历史带宽恢复 %d", s.pacingRate)
	}
	s.core.bw = 1
	s.OnPacketSent(start.Add(2*time.Second), 1250, 4, 1250, true)
	if s.pacingRate != 400000 {
		t.Fatalf("低速恢复未使用初始窗口保底 %d", s.pacingRate)
	}
}

func TestProbeTimeout(t *testing.T) {
	s := NewSender(1250)
	stats := &simRTTStats{smoothed: 50 * time.Millisecond}
	s.SetRTTStatsProvider(stats)
	pto := stats.PTO(true)
	start := monotime.Now()
	s.OnPacketSent(start, 1250, 1, 1250, true)
	s.OnPacketSent(start.Add(pto), 1250, 3, 1250, true)
	if s.InRecovery() {
		t.Fatal("单次探测误触发超时")
	}
	s.OnPacketSent(start.Add(3*pto), 1250, 5, 1250, true)
	if s.caState != caLoss || s.cwnd != minCwndPkts || s.pacingRate != 100000 {
		t.Fatalf("无确认探测未收缩窗口或速率 %+v", s)
	}
	s.OnCongestionEventEx(1250, start.Add(3*pto+time.Millisecond), []congestion.AckedPacketInfo{{PacketNumber: 5, BytesAcked: 1250}}, nil)
	if s.InRecovery() || s.InSlowStart() {
		t.Fatal("新包得到确认后未退出超时恢复")
	}
	s.OnPacketSent(start.Add(10*pto), 1250, 6, 1250, true)
	if s.InRecovery() {
		t.Fatal("正常空闲误触发超时")
	}
}

func TestSetMaxDatagramSizeShrink(t *testing.T) {
	s := NewSender(1400)
	s.cwnd = 100
	s.ssthresh = 80
	s.core.savedCwnd = 90
	beforeBytes := s.GetCongestionWindow()

	// MTU 缩小不得 panic，且应保持字节窗口量级并同步更新 pacer。
	s.SetMaxDatagramSize(1200)
	if s.maxDatagramSize != 1200 || s.pacer.maxDatagramSize != 1200 {
		t.Fatalf("MTU 未更新: sender=%d pacer=%d", s.maxDatagramSize, s.pacer.maxDatagramSize)
	}
	if got := s.GetCongestionWindow(); got < beforeBytes {
		t.Fatalf("MTU 缩小后字节窗口异常收缩: got %d want >= %d", got, beforeBytes)
	}
	// 非正值忽略。
	s.SetMaxDatagramSize(0)
	s.SetMaxDatagramSize(-1)
	if s.maxDatagramSize != 1200 {
		t.Fatalf("非法 MTU 被接受: %d", s.maxDatagramSize)
	}
}

func TestLongIdleTimestampNoWrap(t *testing.T) {
	// 跨越 2^32 微秒（约 71.58 分钟），验证长连接保活后不因 32 位回绕异常。
	c := coreState{
		phase:     phaseCruise,
		step:      1,
		rtt:       50_000,
		bw:        100_000,
		since:     usecPerSec,
		refreshed: usecPerSec,
	}
	afterTwoHours := usecPerSec + uint64((2 * time.Hour).Microseconds())
	a := ackIn{
		now:   afterTwoHours,
		rtt:   50_000,
		srtt:  80_000, // > 1.3 * 50_000，触发 REF_RTT
		acked: 1,
		mss:   1250,
		cwnd:  100,
		state: caOpen,
	}
	c.decide(&a, 100, false, false, 100_000, 100_000, false, false)
	if c.phase != phaseRefRTT {
		t.Fatalf("跨越 72 分钟后未正确进入 REF_RTT，当前阶段 %d", c.phase)
	}
	if c.since != afterTwoHours {
		t.Fatalf("since 时间戳截断: got %d want %d", c.since, afterTwoHours)
	}
}

func TestRetransmissionTimeoutPreservesSavedCwnd(t *testing.T) {
	s := NewSender(1250)
	s.cwnd = 200
	s.OnRetransmissionTimeout(true)
	if s.cwnd != minCwndPkts || s.core.savedCwnd != 200 {
		t.Fatalf("首次超时未保存原始窗口: cwnd=%d saved=%d", s.cwnd, s.core.savedCwnd)
	}
	s.OnRetransmissionTimeout(true)
	if s.core.savedCwnd != 200 {
		t.Fatalf("连续超时覆写了原始窗口: saved=%d", s.core.savedCwnd)
	}
}

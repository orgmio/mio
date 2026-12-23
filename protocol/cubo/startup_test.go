package cubo

import (
	"testing"
	"time"

	"github.com/apernet/quic-go/congestion"
	"github.com/apernet/quic-go/monotime"
)

func TestStartupDemand(t *testing.T) {
	c := coreState{phase: phaseCruise, step: 1, rtt: 100000, bw: 10000, stall: 3, queued: 1}
	a := ackIn{state: caOpen, srtt: c.rtt, acked: 1, mss: 1250, cwnd: 64}
	c.round = round{delivered: 10, lost: 1}
	c.finish(&a)
	if c.restart {
		t.Fatal("丢包降速不能重启")
	}
	c.round = round{delivered: 10, pressure: 2}
	c.finish(&a)
	if c.restart {
		t.Fatal("连续满载不能重启")
	}
	c.round = round{delivered: 10}
	c.finish(&a)
	a.pressure, a.delivered = 1, 1
	c.onAck(&a)
	if !c.restart || c.phase == phaseFastStart {
		t.Fatal("单次突发不应触发快速启动")
	}
	a.delivered++
	c.onAck(&a)
	if c.phase != phaseFastStart || c.restart || c.stall != 0 || c.queued != 0 {
		t.Fatalf("低负载后未重新起速 %+v", c)
	}
}

func TestStartupExit(t *testing.T) {
	c := coreState{rtt: 100000, step: 1}
	a := ackIn{srtt: c.rtt, flight: 400, state: caRecovery}
	tick := func(raw uint32) {
		c.round = round{delivered: 100, lost: 22, raw: raw, peak: raw, measured: 100, aboveLow: true, pressure: 2}
		c.finish(&a)
		c.decide(&a, 100, true, false, raw, c.bw, false)
	}
	for _, raw := range []uint32{100, 104, 109, 110, 114, 119} {
		tick(raw)
		if c.phase != phaseFastStart {
			t.Fatal("丢包或累计增长达到 10% 时提前退出")
		}
	}
	tick(120)
	if c.phase != phaseDrain {
		t.Fatal("连续三轮增长不足未排空")
	}
	c = coreState{rtt: 100000, step: 1}
	a.srtt = 150001
	tick(100)
	if c.phase != phaseFastStart {
		t.Fatal("单轮高延迟提前退出")
	}
	tick(200)
	if c.phase != phaseDrain {
		t.Fatal("连续两轮高延迟未排空")
	}
}

func TestStartupLimits(t *testing.T) {
	c := coreState{rtt: 100000, prev: feedback{severe: true}}
	a := ackIn{state: caRecovery, srtt: c.rtt, cwnd: 100, pace: 1000000, mss: 1200}
	if out := c.output(&a, 1, 100, false); out.cwnd < a.cwnd || out.pace < a.pace {
		t.Fatalf("低样本压低启动窗口或速率 %+v", out)
	}
	a.limit, a.clamp = 500000, 80
	if out := c.output(&a, 1, 100, false); out.cwnd != a.clamp || out.pace != a.limit {
		t.Fatalf("未遵守显式上限 %+v", out)
	}
}

func TestStartupIdleAndTimeout(t *testing.T) {
	s := NewSender(1250)
	s.core.phase, s.core.rtt, s.core.bw = phaseCruise, 100000, 10000
	now := monotime.Now()
	s.pacer.lastSent = now
	s.OnPacketSent(now.Add(time.Millisecond), 1250, 1, 1250, true)
	if s.core.restart {
		t.Fatal("短暂停顿误判为空闲")
	}
	s.OnPacketSent(now.Add(time.Second), 1250, 2, 1250, true)
	if !s.core.restart {
		t.Fatal("空闲后未获得重启资格")
	}
	s.core.phase = phaseFastStart
	s.OnRetransmissionTimeout(true)
	if s.cwnd != minCwndPkts || s.core.restart {
		t.Fatal("超时未收缩窗口或清除重启资格")
	}
	s.OnPacketSent(now.Add(2*time.Second), 1250, 3, 1250, true)
	s.OnCongestionEventEx(1250, now.Add(2100*time.Millisecond), []congestion.AckedPacketInfo{{PacketNumber: 3, BytesAcked: 1250}}, nil)
	if s.InSlowStart() || s.core.restart {
		t.Fatal("超时恢复后误重启")
	}
}

func TestStartupShortWindows(t *testing.T) {
	const base = 160000
	var s startup
	a := ackIn{acked: 1, srtt: base}
	check := func(delta, rtt, want uint32) {
		t.Helper()
		a.now += delta
		a.rtt = rtt
		if s.observe(&a, base) || s.gain(100, 100) != want {
			t.Fatalf("时间 %d，RTT %d，增益 %d，期望 %d", a.now, rtt, s.gain(100, 100), want)
		}
	}
	check(0, base, startupGain)
	check(10000, 240000, startupGain)
	check(10000, 176000, startupGain)
	check(20000, 192000, 512)
	check(20000, 208000, 320)
	check(20000, 208000, 256)
	check(20000, base, startupGain)
	check(100000, 208000, startupGain)
}

func TestStartupEarlyDrain(t *testing.T) {
	c := coreState{rtt: 160000, step: 1}
	a := ackIn{acked: 1, rtt: 224000, srtt: 224000, flight: 250, cwnd: 450}
	c.decide(&a, 100, false, false, 0, 1000, false)
	if c.phase != phaseDrain || c.output(&a, 100, 1000, false).pace >= 64000 {
		t.Fatal("严重排队未在交付轮结束前排空")
	}
}

func TestStartupFlightLimit(t *testing.T) {
	c := coreState{rtt: 160000, step: 1}
	a := ackIn{state: caRecovery, srtt: c.rtt, flight: 150, cwnd: 450, pace: 224000, mss: 1250}
	if out := c.output(&a, 100, 1000, true); out.pace != 128000 || out.cwnd != 200 {
		t.Fatalf("旧速率或窗口覆盖了在途限制 %+v", out)
	}
	if c.start.gain(64, 4) != startupGain {
		t.Fatal("过小的初始样本限制起速")
	}
}

func TestStartupCannotRestartItself(t *testing.T) {
	c := coreState{rtt: 160000, step: 1, stall: 2, baseline: 100, next: 10}
	c.round = round{delivered: 1}
	c.finish(&ackIn{srtt: c.rtt})
	if c.restart {
		t.Fatal("启动期间获得重启资格")
	}
	c.restart = true
	c.onAck(&ackIn{acked: 1, pressure: 2, srtt: c.rtt, rtt: c.rtt, mss: 1250, cwnd: 64})
	if c.stall != 2 || c.baseline != 100 {
		t.Fatal("快速启动重置了自身的退出计数")
	}
}

func TestStartupPressureSpacing(t *testing.T) {
	s := NewSender(1250)
	s.core.rtt = 160000
	start := monotime.Now()
	for i, delta := range []time.Duration{0, time.Millisecond, 19 * time.Millisecond, 20 * time.Millisecond} {
		s.OnPacketSent(start.Add(delta), s.GetCongestionWindow(), congestion.PacketNumber(i+1), 1250, true)
		if s.pressure != 1 && i < 3 || i == 3 && s.pressure != 2 {
			t.Fatalf("发送压力计数错误 %v %d", delta, s.pressure)
		}
	}
}

func TestStartupDeliveryTrend(t *testing.T) {
	const base = 160000
	var s startup
	a := ackIn{acked: 1, rtt: base, srtt: base, pace: 10000000}
	step := func(bytes uint64, rtt uint32) bool {
		a.now += base / 16
		a.totalBytes += bytes
		a.rtt = rtt
		return s.observe(&a, base)
	}
	step(0, base)
	for i := 1; i <= 8; i++ {
		for range 4 {
			if step(uint64(i)*10000, base) {
				t.Fatal("低延迟增长期间误排空")
			}
		}
		if s.rate != uint32(i)*15625 || !s.growing || s.gain(300, 100) != startupGain {
			t.Fatalf("第 %d 窗口的实际交付增量或增益错误 %+v", i, s)
		}
		if i < 8 && s.ceiling != 0 {
			t.Fatal("样本不足时限制启动")
		}
	}
	if s.ceiling != 11250000 {
		t.Fatalf("持续增长时速率上限错误 %d", s.ceiling)
	}
	step(80000, 169000)
	step(80000, 169000)
	if s.limit != 640 {
		t.Fatal("轻微排队未在短窗口内收敛")
	}
	step(80000, 180000)
	if s.limit != 640 {
		t.Fatal("单个样本不应提高制动幅度")
	}
	step(80000, 180000)
	if s.growing || s.limit != 282 || s.ceiling != 10625000 {
		t.Fatalf("交付停滞时未及时收敛 %+v", s)
	}
	step(80000, 200000)
	if !step(80000, 200000) {
		t.Fatal("达到排队预算后未排空")
	}
	step(80000, base)
	a.idle = true
	step(0, base)
	if s != (startup{}) {
		t.Fatal("空闲后仍沿用旧交付样本")
	}
}

func TestStartupQueueBudget(t *testing.T) {
	s := startup{rate: 156250, limit: 384, ceiling: 15000000}
	for _, tc := range []struct{ base, want uint32 }{
		{80000, 800},
		{160000, 1600},
		{300000, 2720},
	} {
		out := ackOut{pace: 20000000, cwnd: 10000}
		s.budget(&out, s.rate, tc.base, 1250)
		if out.cwnd != tc.want || out.pace != s.ceiling {
			t.Fatalf("基准 RTT %d，窗口或速率错误 %+v", tc.base, out)
		}
	}
}

func TestStartupSmallRequest(t *testing.T) {
	c := coreState{phase: phaseFastStart, rtt: 160000, step: 1}
	a := ackIn{state: caOpen, srtt: c.rtt, mss: 1250, cwnd: 32, pace: 5000000, limited: true}
	if out := c.output(&a, 1, 100, false); out.pace != 875000 {
		t.Fatalf("小请求后启动速率错误 %+v", out)
	}
	a.limit = 400000
	if out := c.output(&a, 1, 100, false); out.pace != a.limit {
		t.Fatalf("启动超过限速 %+v", out)
	}
	a.srtt = 200000
	if out := c.output(&a, 1, 100, false); out.pace >= a.limit {
		t.Fatalf("排队期间仍保留启动速率 %+v", out)
	}
}

func TestStartupDrainExit(t *testing.T) {
	c := coreState{phase: phaseDrain, rtt: 160000, prev: feedback{shallow: true}}
	a := ackIn{state: caRecovery, acked: 1, flight: 95, rtt: 160000, srtt: 205000, cwnd: 400}
	tick := func() { c.decide(&a, 100, true, false, 0, 1000, false) }
	tick()
	if c.phase != phaseDrain || c.output(&a, 100, 1000, false).cwnd != 150 {
		t.Fatal("延迟仍高时提前退出排空或恢复旧窗口")
	}
	a.srtt = c.rtt
	tick()
	if c.phase != phaseCruise {
		t.Fatal("延迟和在途量恢复后未结束排空")
	}
	c.enter(0, phaseDrain, true)
	a.now, a.srtt, a.flight = 240000, 205000, 120
	tick()
	if c.phase != phaseCruise {
		t.Fatal("超过排空时限未退出")
	}
}

func TestStartupExcess(t *testing.T) {
	const base = 160000
	for _, phase := range []phase{phaseFastStart, phaseActiveProbe} {
		c := coreState{phase: phase, rtt: base, step: 1}
		a := ackIn{acked: 1, rtt: base, srtt: base, pace: 60000000, flight: rampFlight, mss: 1250}
		for i := 0; i <= 8; i++ {
			a.now = uint32(i) * 10000
			a.totalBytes = uint64(i) * 400000
			c.decide(&a, 1000, false, false, 0, 800000, true)
			if c.phase != phase || i < 8 && c.start.ceiling != 0 {
				t.Fatalf("过早退出或限速 %+v", c.start)
			}
		}
		if c.start.ceiling != 62500000 {
			t.Fatalf("持续超发未限速 %+v", c.start)
		}
		a.rtt = base + 5000
		a.now += 10000
		c.decide(&a, 1000, false, false, 0, 800000, true)
		if c.phase != phase {
			t.Fatal("单次抖动提前排空")
		}
		a.now += 10000
		c.decide(&a, 1000, false, false, 0, 800000, true)
		if c.phase != phaseDrain || c.slow || c.output(&a, 1000, 800000, true).pace != 37500000 {
			t.Fatalf("未按近期交付速率轻排空 %+v", c)
		}
	}
}

func TestStartupFlightSteps(t *testing.T) {
	for _, tc := range []struct {
		flight  uint32
		ceiling uint64
	}{
		{rampFlight - 1, 0}, {rampFlight, 62500000}, {2 * rampFlight, 61250000}, {3 * rampFlight, 60937500},
	} {
		var s startup
		for i := 1; i <= 2; i++ {
			s.measure(&ackIn{now: uint32(i) * 40000, totalBytes: uint64(i) * 1600000, pace: 60000000, flight: tc.flight}, 160000)
		}
		if s.ceiling != tc.ceiling {
			t.Fatalf("在途 %d，速率上限 %d，期望 %d", tc.flight, s.ceiling, tc.ceiling)
		}
	}
}

package bench

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/orgmio/mio/client"
	"github.com/orgmio/mio/protocol"
)

// TestMatrixL2Throughput 执行 BENCHMARK.md L2：清网极限吞吐与算力效率矩阵。
func TestMatrixL2Throughput(t *testing.T) {
	env := newBenchEnv(t)
	full := isFullMode()
	perStream := int64(4 << 20) // 快速模式 4 MiB/流
	if full {
		perStream = 32 << 20 // 完整模式 32 MiB/流
	}

	directDial := func(ctx context.Context, addr string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp", addr)
	}
	tcpPool := env.newTCPPool(protocol.DefaultPadding())
	defer tcpPool.Close()

	quicSess, err := env.dialQUIC(env.ctx, "")
	if err != nil {
		t.Fatalf("DialQUIC: %v", err)
	}
	defer quicSess.Close()

	measure := func(name string, dial func(context.Context, string) (net.Conn, error), dir string, streams int) float64 {
		t.Helper()
		before := takeUsage()
		start := time.Now()
		var wg sync.WaitGroup
		var errs atomic.Int32
		for range streams {
			wg.Go(func() {
				var err error
				switch dir {
				case "download":
					_, _, err = runDownload(dial, env.targetTCPAddr, perStream)
				case "upload":
					_, err = runUpload(dial, env.targetTCPAddr, perStream)
				case "bidi":
					_, err = runBidi(dial, env.targetTCPAddr, perStream)
				}
				if err != nil {
					errs.Add(1)
					t.Errorf("%s %s (%d streams): %v", name, dir, streams, err)
				}
			})
		}
		wg.Wait()
		elapsed := time.Since(start)
		after := takeUsage()
		totalBytes := perStream * int64(streams)
		if dir == "bidi" {
			totalBytes *= 2
		}
		rate := mbps(totalBytes, elapsed)
		t.Logf("[L2] %-10s | %-8s | %2d streams | %8.1f Mbps | CPU: %5.2f s/GiB | Alloc: %6.1f MB/s | PeakRSS: %6.1f MiB | errs=%d",
			name, dir, streams, rate, cpuSecPerGiB(before, after, totalBytes), allocMBPerSec(before, after, elapsed), float64(after.peakRSS)/(1<<20), errs.Load())
		return rate
	}

	// 1. 明文直连基线
	directDL1 := measure("direct", directDial, "download", 1)
	directDL4 := measure("direct", directDial, "download", 4)
	directUL1 := measure("direct", directDial, "upload", 1)
	directUL4 := measure("direct", directDial, "upload", 4)

	// 2. 强制 tcp（4 条 H2 + 类 AnyTLS 填充）
	for _, s := range []int{1, 4, 16} {
		dl := measure("tcp-h2", tcpPool.DialTCP, "download", s)
		ul := measure("tcp-h2", tcpPool.DialTCP, "upload", s)
		_ = measure("tcp-h2", tcpPool.DialTCP, "bidi", s)
		if s == 1 {
			t.Logf("[L2] tcp-h2 1-stream ratio vs direct: DL=%.1f%% UL=%.1f%%", dl/directDL1*100, ul/directUL1*100)
		} else if s == 4 {
			t.Logf("[L2] tcp-h2 4-stream ratio vs direct: DL=%.1f%% UL=%.1f%%", dl/directDL4*100, ul/directUL4*100)
		}
	}

	// 3. 强制 quic（Hysteria 2 + cubo）
	for _, s := range []int{1, 4, 16} {
		dl := measure("quic-cubo", quicSess.DialTCP, "download", s)
		ul := measure("quic-cubo", quicSess.DialTCP, "upload", s)
		_ = measure("quic-cubo", quicSess.DialTCP, "bidi", s)
		if s == 1 {
			t.Logf("[L2] quic-cubo 1-stream ratio vs direct: DL=%.1f%% UL=%.1f%%", dl/directDL1*100, ul/directUL1*100)
		} else if s == 4 {
			t.Logf("[L2] quic-cubo 4-stream ratio vs direct: DL=%.1f%% UL=%.1f%%", dl/directDL4*100, ul/directUL4*100)
		}
	}

	// 4. 强制 quic UDP Datagram（单会话 + 多会话，含超 MTU 2400B 分片）
	for _, tc := range []struct {
		name     string
		sessions int
		pktSize  int
		count    int
	}{
		{"udp-single-512B", 1, 512, 200},
		{"udp-multi-frag-2400B", 4, 2400, 50},
	} {
		start := time.Now()
		var sent, recvd atomic.Int64
		var wg sync.WaitGroup
		for range tc.sessions {
			wg.Go(func() {
				assoc, err := quicSess.OpenUDP(env.ctx)
				if err != nil {
					t.Errorf("OpenUDP: %v", err)
					return
				}
				defer assoc.Close()
				// 丢失任一分片时接收可能一直阻塞，给每个会话设置总时限。
				timeout := time.AfterFunc(15*time.Second, func() { assoc.Close() })
				defer timeout.Stop()
				payload := bytes.Repeat([]byte("u"), tc.pktSize)
				buf := make([]byte, 4096)
				for range tc.count {
					sent.Add(1)
					if err := assoc.Send(env.targetUDPAddr, payload); err != nil {
						t.Errorf("UDP send: %v", err)
						return
					}
					n, _, err := assoc.Receive(buf)
					if err != nil || n != tc.pktSize || !bytes.Equal(buf[:n], payload) {
						t.Errorf("UDP recv: n=%d err=%v", n, err)
						return
					}
					recvd.Add(1)
				}
			})
		}
		wg.Wait()
		d := time.Since(start)
		pps := float64(recvd.Load()) / d.Seconds()
		t.Logf("[L2] %-22s | sent=%d recvd=%d | %.0f PPS | %.1f Mbps",
			tc.name, sent.Load(), recvd.Load(), pps, mbps(recvd.Load()*int64(tc.pktSize)*2, d))
	}

	// 5. 默认 auto（首连 TCP + 后台升级 QUIC，验证升级瞬间在途 TCP 流 0 断流）
	autoPool := env.newTCPPool(protocol.DefaultPadding())
	probeGate := make(chan struct{})
	router, err := client.NewRouter(client.RouterConfig{
		Transport: "auto",
		TCP:       tcpPathWrap{autoPool},
		DialQUIC: func(ctx context.Context) (client.PathSession, error) {
			<-probeGate
			s, err := env.dialQUIC(ctx, "")
			if err != nil {
				return nil, err
			}
			return quicPathWrap{s}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer router.Close()

	// 在 TCP 上启动一条持续在途下载流，中途放行 QUIC 升级
	var inFlightErr error
	var wg sync.WaitGroup
	wg.Go(func() {
		_, _, inFlightErr = runDownload(router.DialTCP, env.targetTCPAddr, perStream*2)
	})
	time.Sleep(15 * time.Millisecond)
	close(probeGate)
	deadline := time.Now().Add(3 * time.Second)
	for router.State() != client.StateQUICActive && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if router.State() != client.StateQUICActive {
		t.Fatalf("auto router failed to upgrade to QUIC, state=%v", router.State())
	}
	// 新流应走 QUIC
	if _, _, err := runDownload(router.DialTCP, env.targetTCPAddr, perStream); err != nil {
		t.Fatalf("post-upgrade QUIC download failed: %v", err)
	}
	wg.Wait()
	if inFlightErr != nil {
		t.Fatalf("in-flight TCP stream failed during auto upgrade: %v", inFlightErr)
	}
	t.Logf("[L2] auto upgrade verified: 0 in-flight TCP stream errors, final state=%v", router.State())
}

// TestMatrixL3Experience 执行 BENCHMARK.md L3：冷启动分段起速、短连接、静默保活与填充对照。
func TestMatrixL3Experience(t *testing.T) {
	env := newBenchEnv(t)
	full := isFullMode()

	// 1. 冷连接与复用连接 TTFB（p50/p95/p99）
	measureTTFB := func(name string, cold bool, dial func(context.Context, string) (net.Conn, error), iters int) {
		samples := make([]time.Duration, 0, iters)
		for range iters {
			ttfb, _, err := runDownload(dial, env.targetTCPAddr, 4096)
			if err != nil {
				t.Fatalf("%s TTFB failed: %v", name, err)
			}
			samples = append(samples, ttfb)
		}
		t.Logf("[L3] TTFB %-14s (cold=%v, n=%d): p50=%v p95=%v p99=%v",
			name, cold, iters, percentile(samples, 0.50), percentile(samples, 0.95), percentile(samples, 0.99))
	}

	tcpPool := env.newTCPPool(protocol.DefaultPadding())
	defer tcpPool.Close()
	quicSess, err := env.dialQUIC(env.ctx, "")
	if err != nil {
		t.Fatal(err)
	}
	defer quicSess.Close()

	// 冷连接采样：严格把完整建连（含 QUIC TLS+/auth 或 TCP 隧道+H2 建连）计入 TTFB 计时起点。
	coldIters := 5
	if full {
		coldIters = 10
	}
	coldTCP := make([]time.Duration, 0, coldIters)
	coldQUIC := make([]time.Duration, 0, coldIters)
	newColdPool := env.coldPool(t)
	for range coldIters {
		p := newColdPool()
		ttfbTCP, _, err := runDownload(p.DialTCP, env.targetTCPAddr, 4096)
		_ = p.Close()
		if err != nil {
			t.Fatal(err)
		}
		coldTCP = append(coldTCP, ttfbTCP)

		q0 := time.Now()
		qs, err := env.dialQUIC(env.ctx, "")
		if err != nil {
			t.Fatal(err)
		}
		handshake := time.Since(q0)
		ttfbQ, _, err := runDownload(qs.DialTCP, env.targetTCPAddr, 4096)
		ttfbQ += handshake
		_ = qs.Close()
		if err != nil {
			t.Fatal(err)
		}
		coldQUIC = append(coldQUIC, ttfbQ)
	}
	t.Logf("[L3] TTFB tcp-h2-cold    (n=%d): p50=%v p95=%v p99=%v",
		coldIters, percentile(coldTCP, 0.50), percentile(coldTCP, 0.95), percentile(coldTCP, 0.99))
	t.Logf("[L3] TTFB quic-cold      (n=%d): p50=%v p95=%v p99=%v",
		coldIters, percentile(coldQUIC, 0.50), percentile(coldQUIC, 0.95), percentile(coldQUIC, 0.99))

	measureTTFB("tcp-h2-reused", false, tcpPool.DialTCP, 20)
	measureTTFB("quic-reused", false, quicSess.DialTCP, 20)

	// 2. 分段起速曲线（完整模式测 0-1s / 0-3s / 0-5s / 5-15s；快速模式测 0-200ms / 0-600ms / 600ms-1.2s）
	curveTotal := 1200 * time.Millisecond
	marks := []time.Duration{200 * time.Millisecond, 600 * time.Millisecond, 1200 * time.Millisecond}
	if full {
		curveTotal = 15 * time.Second
		marks = []time.Duration{1 * time.Second, 3 * time.Second, 5 * time.Second, 15 * time.Second}
	}
	measureCurve := func(name string, dial func(context.Context, string) (net.Conn, error)) {
		ctx, cancel := context.WithTimeout(env.ctx, curveTotal+5*time.Second)
		defer cancel()
		c, err := dial(ctx, env.targetTCPAddr)
		if err != nil {
			t.Fatalf("%s curve dial: %v", name, err)
		}
		defer c.Close()
		var req [9]byte
		req[0] = 'D'
		binary.BigEndian.PutUint64(req[1:9], 1<<36) // 持续流直到客户端超时停止
		if _, err := c.Write(req[:]); err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, 32<<10)
		start := time.Now()
		var total int64
		snaps := make([]int64, len(marks))
		nextMark := 0
		for {
			_ = c.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
			n, err := c.Read(buf)
			total += int64(n)
			elapsed := time.Since(start)
			for nextMark < len(marks) && elapsed >= marks[nextMark] {
				snaps[nextMark] = total
				nextMark++
			}
			if nextMark >= len(marks) {
				break
			}
			if err != nil {
				if ne, ok := err.(net.Error); ok && ne.Timeout() {
					continue
				}
				t.Fatalf("%s curve read: %v", name, err)
			}
		}
		if full {
			t.Logf("[L3] Curve %-10s | 0-1s: %.1f Mbps | 0-3s: %.1f Mbps | 0-5s: %.1f Mbps | 5-15s: %.1f Mbps",
				name,
				mbps(snaps[0], 1*time.Second),
				mbps(snaps[1], 3*time.Second),
				mbps(snaps[2], 5*time.Second),
				mbps(snaps[3]-snaps[2], 10*time.Second))
		} else {
			t.Logf("[L3] Curve %-10s (short) | 0-0.2s: %.1f Mbps | 0-0.6s: %.1f Mbps | 0.6-1.2s: %.1f Mbps",
				name,
				mbps(snaps[0], 200*time.Millisecond),
				mbps(snaps[1], 600*time.Millisecond),
				mbps(snaps[2]-snaps[1], 600*time.Millisecond))
		}
	}
	measureCurve("tcp-h2", tcpPool.DialTCP)
	measureCurve("quic-cubo", quicSess.DialTCP)

	// 3. 模拟网页高频短连接（20~50 次 100 KiB）
	shortCount := 20
	if full {
		shortCount = 50
	}
	for _, tc := range []struct {
		name string
		dial func(context.Context, string) (net.Conn, error)
	}{
		{"tcp-h2", tcpPool.DialTCP},
		{"quic-cubo", quicSess.DialTCP},
	} {
		var mu sync.Mutex
		durs := make([]time.Duration, 0, shortCount)
		var failed atomic.Int32
		var wg sync.WaitGroup
		sem := make(chan struct{}, 8)
		for range shortCount {
			sem <- struct{}{}
			wg.Go(func() {
				defer func() { <-sem }()
				_, d, err := runDownload(tc.dial, env.targetTCPAddr, 100<<10)
				if err != nil {
					failed.Add(1)
					return
				}
				mu.Lock()
				durs = append(durs, d)
				mu.Unlock()
			})
		}
		wg.Wait()
		if failed.Load() > 0 {
			t.Fatalf("[L3] %s short requests failed: %d/%d", tc.name, failed.Load(), shortCount)
		}
		t.Logf("[L3] Short 100KiB %-10s (n=%d): p50=%v p95=%v failed=0",
			tc.name, shortCount, percentile(durs, 0.50), percentile(durs, 0.95))
	}

	// 4. 长连接静默保活（完整模式严格 25 秒静默期；快速模式 1 秒验证逻辑）
	silence := 1 * time.Second
	if full {
		silence = 25 * time.Second
	}
	var kaWG sync.WaitGroup
	for _, tc := range []struct {
		name string
		dial func(context.Context, string) (net.Conn, error)
	}{
		{"tcp-h2", tcpPool.DialTCP},
		{"quic-cubo", quicSess.DialTCP},
	} {
		kaWG.Go(func() {
			c, err := tc.dial(env.ctx, env.targetTCPAddr)
			if err != nil {
				t.Errorf("[L3] keepalive %s dial: %v", tc.name, err)
				return
			}
			defer c.Close()
			if _, err := c.Write([]byte{'E'}); err != nil {
				t.Errorf("[L3] keepalive %s mode: %v", tc.name, err)
				return
			}
			ping := []byte("frame-before-silence")
			if _, err := c.Write(ping); err != nil {
				t.Errorf("[L3] keepalive %s pre-write: %v", tc.name, err)
				return
			}
			got := make([]byte, len(ping))
			if _, err := io.ReadFull(c, got); err != nil || !bytes.Equal(got, ping) {
				t.Errorf("[L3] keepalive %s pre-read: %v", tc.name, err)
				return
			}
			time.Sleep(silence)
			pong := []byte("frame-after-silence!")
			if _, err := c.Write(pong); err != nil {
				t.Errorf("[L3] keepalive %s post-write after %v: %v", tc.name, silence, err)
				return
			}
			got2 := make([]byte, len(pong))
			if _, err := io.ReadFull(c, got2); err != nil || !bytes.Equal(got2, pong) {
				t.Errorf("[L3] keepalive %s post-read after %v: %v", tc.name, silence, err)
				return
			}
			t.Logf("[L3] Keepalive %-10s (%v silence): 0 stalls, 0 disconnects, 0 lost frames", tc.name, silence)
		})
	}
	kaWG.Wait()

	// 5. 类 AnyTLS 填充对照实验（交替 5 轮采样消除冷热顺序偏置，按中位数对比稳态损耗）
	bulkSize := int64(16 << 20)
	rounds := 3
	if full {
		bulkSize = 64 << 20
		rounds = 5
	}
	poolOn := env.newTCPPool(protocol.DefaultPadding())
	defer poolOn.Close()
	poolOff := env.newTCPPool(nil)
	defer poolOff.Close()

	// 双方同样预热过 stop=8 窗口并进入稳态
	for range 2 {
		if _, _, err := runDownload(poolOn.DialTCP, env.targetTCPAddr, 2<<20); err != nil {
			t.Fatal(err)
		}
		if _, _, err := runDownload(poolOff.DialTCP, env.targetTCPAddr, 2<<20); err != nil {
			t.Fatal(err)
		}
	}

	offDurs := make([]time.Duration, 0, rounds)
	onDurs := make([]time.Duration, 0, rounds)
	for i := range rounds {
		if i%2 == 0 {
			_, dOff, err := runDownload(poolOff.DialTCP, env.targetTCPAddr, bulkSize)
			if err != nil {
				t.Fatal(err)
			}
			_, dOn, err := runDownload(poolOn.DialTCP, env.targetTCPAddr, bulkSize)
			if err != nil {
				t.Fatal(err)
			}
			offDurs = append(offDurs, dOff)
			onDurs = append(onDurs, dOn)
		} else {
			_, dOn, err := runDownload(poolOn.DialTCP, env.targetTCPAddr, bulkSize)
			if err != nil {
				t.Fatal(err)
			}
			_, dOff, err := runDownload(poolOff.DialTCP, env.targetTCPAddr, bulkSize)
			if err != nil {
				t.Fatal(err)
			}
			offDurs = append(offDurs, dOff)
			onDurs = append(onDurs, dOn)
		}
	}
	medOff := percentile(offDurs, 0.50)
	medOn := percentile(onDurs, 0.50)
	rateOff, rateOn := mbps(bulkSize, medOff), mbps(bulkSize, medOn)
	lossPct := (rateOff - rateOn) / rateOff * 100
	t.Logf("[L3] Padding steady-state (%d MiB, %d interleaved rounds): off=%.1f Mbps on=%.1f Mbps loss=%.2f%%",
		bulkSize>>20, rounds, rateOff, rateOn, lossPct)
}

// TestMatrixL4WeakNetAndHappyEyeballs 执行 BENCHMARK.md L4：确定性弱网与 Happy Eyeballs 切换专项。
func TestMatrixL4WeakNetAndHappyEyeballs(t *testing.T) {
	env := newBenchEnv(t)
	full := isFullMode()

	// 1. 确定性弱网丢包矩阵（固定 seed，QUIC+cubo，双向 RTT=100ms，带宽 100 Mbps）
	lossLevels := []float64{0.0, 0.005, 0.02, 0.05}
	bulkSize := int64(2 << 20)
	shortN := 10
	if full {
		bulkSize = 64 << 20
		shortN = 20
	}
	for _, loss := range lossLevels {
		cfg := NetemConfig{
			Seed:     20261221,
			RTT:      100 * time.Millisecond,
			RateBps:  100 * 1_000_000 / 8, // 100 Mbps
			LossRate: loss,
		}
		env.measureWeakTCP(t, cfg, bulkSize, shortN)
		netem, err := NewUDPNetem(env.quicServerAddr, cfg)
		if err != nil {
			t.Fatal(err)
		}
		sess, err := env.dialQUIC(env.ctx, netem.Addr())
		if err != nil {
			_ = netem.Close()
			t.Fatalf("QUIC dial under %.1f%% loss: %v", loss*100, err)
		}
		_, dur, err := runDownload(sess.DialTCP, env.targetTCPAddr, bulkSize)
		if err != nil {
			_ = sess.Close()
			_ = netem.Close()
			t.Fatalf("QUIC bulk under %.1f%% loss: %v", loss*100, err)
		}

		shortDurs := make([]time.Duration, 0, shortN)
		var shortFail int
		for range shortN {
			_, sd, serr := runDownload(sess.DialTCP, env.targetTCPAddr, 100<<10)
			if serr != nil {
				shortFail++
			} else {
				shortDurs = append(shortDurs, sd)
			}
		}
		_ = sess.Close()
		_ = netem.Close()
		t.Logf("[L4] QUIC+cubo RTT=100ms 100Mbps loss=%4.1f%% | bulk=%.1f Mbps | short100KiB P95=%v fail=%d/%d | randDrop=%d qDrop=%d total=%d",
			loss*100, mbps(bulkSize, dur), percentile(shortDurs, 0.95), shortFail, shortN,
			netem.RandomDropped.Load(), netem.QueueDropped.Load(), netem.Forwarded.Load()+netem.Dropped.Load())
	}

	// 2. 带宽骤降与恢复（300 Mbps -> 50 Mbps -> 300 Mbps）
	dynNetem, err := NewUDPNetem(env.quicServerAddr, NetemConfig{
		Seed:    20261222,
		RTT:     60 * time.Millisecond,
		RateBps: 300 * 1_000_000 / 8,
	})
	if err != nil {
		t.Fatal(err)
	}
	dynSess, err := env.dialQUIC(env.ctx, dynNetem.Addr())
	if err != nil {
		_ = dynNetem.Close()
		t.Fatal(err)
	}
	segSize := int64(2 << 20)
	if full {
		segSize = 6 << 20
	}
	_, d1, err := runDownload(dynSess.DialTCP, env.targetTCPAddr, segSize)
	if err != nil {
		t.Fatal(err)
	}
	dynNetem.SetRate(50 * 1_000_000 / 8)
	_, d2, err := runDownload(dynSess.DialTCP, env.targetTCPAddr, segSize)
	if err != nil {
		t.Fatal(err)
	}
	dynNetem.SetRate(300 * 1_000_000 / 8)
	_, d3, err := runDownload(dynSess.DialTCP, env.targetTCPAddr, segSize)
	if err != nil {
		t.Fatal(err)
	}
	peakQ := time.Duration(dynNetem.PeakQueueNs.Load())
	_ = dynSess.Close()
	_ = dynNetem.Close()
	t.Logf("[L4] Bandwidth shift 300->50->300 Mbps: phase1=%.1f Mbps phase2=%.1f Mbps phase3=%.1f Mbps peakQueue=%v",
		mbps(segSize, d1), mbps(segSize, d2), mbps(segSize, d3), peakQ)

	// 3. Happy Eyeballs 真实双路径专项（黑洞硬降级 + 冷却防抖 + 软干扰降级 + 网络变化重置）
	heNetem, err := NewUDPNetem(env.quicServerAddr, NetemConfig{
		Seed:    20261223,
		RTT:     20 * time.Millisecond,
		RateBps: 200 * 1_000_000 / 8,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer heNetem.Close()

	heTCP := env.newTCPPool(protocol.DefaultPadding())
	defer heTCP.Close()
	var quicDialAttempts atomic.Int32

	router, err := client.NewRouter(client.RouterConfig{
		Transport:      "auto",
		TCP:            tcpPathWrap{heTCP},
		BaseBackoff:    10 * time.Second,
		MaxRaceDelay:   150 * time.Millisecond,
		ProbeTimeout:   500 * time.Millisecond,
		DegradeWindows: 2,
		DialQUIC: func(ctx context.Context) (client.PathSession, error) {
			quicDialAttempts.Add(1)
			s, err := env.dialQUIC(ctx, heNetem.Addr())
			if err != nil {
				return nil, err
			}
			return quicPathWrap{s}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer router.Close()

	// (a) 首连 TCP -> 后台升级 QUIC
	if _, _, err := runDownload(router.DialTCP, env.targetTCPAddr, 64<<10); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(3 * time.Second)
	for router.State() != client.StateQUICActive && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if router.State() != client.StateQUICActive {
		t.Fatalf("expected QUIC_ACTIVE, got %v", router.State())
	}

	// (b) 注入 10% 丢包，持续上行产生真实 ACK 与丢包样本，由生产选路器决定何时降级。
	stream, err := router.DialTCP(env.ctx, env.targetTCPAddr)
	if err != nil {
		t.Fatal(err)
	}
	heNetem.SetLoss(0.10)
	var req [9]byte
	req[0] = 'U'
	binary.BigEndian.PutUint64(req[1:], 1<<36)
	if _, err := stream.Write(req[:]); err != nil {
		stream.Close()
		t.Fatal(err)
	}
	if err := stream.SetWriteDeadline(time.Now().Add(20 * time.Second)); err != nil {
		stream.Close()
		t.Fatal(err)
	}
	buf := make([]byte, 32<<10)
	for router.State() == client.StateQUICActive {
		if _, err = stream.Write(buf); err != nil {
			break
		}
	}
	stream.Close()
	if router.State() != client.StateQUICBroken && err != nil {
		t.Fatalf("弱网上行失败 %v", err)
	}
	if router.State() != client.StateQUICBroken {
		t.Fatalf("expected QUIC_BROKEN after soft interference, got %v", router.State())
	}
	if _, _, err := runDownload(router.DialTCP, env.targetTCPAddr, 64<<10); err != nil {
		t.Fatalf("TCP fallback after soft downgrade failed: %v", err)
	}

	// (c) 网络重置清空退避，同时开启 UDP 黑洞验证硬阻断降级与冷却期抑制
	heNetem.SetLoss(0)
	heNetem.SetBlackhole(true)
	router.ResetNetwork()
	beforeAttempts := quicDialAttempts.Load()
	if _, _, err := runDownload(router.DialTCP, env.targetTCPAddr, 64<<10); err != nil {
		t.Fatalf("TCP under UDP blackhole failed: %v", err)
	}
	deadline = time.Now().Add(2 * time.Second)
	for router.State() != client.StateQUICBroken && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if router.State() != client.StateQUICBroken {
		t.Fatalf("expected QUIC_BROKEN under UDP blackhole, got %v", router.State())
	}
	afterBlackhole := quicDialAttempts.Load()
	// 冷却期内连续发 5 次新流，不应反复触发 QUIC 探测
	for range 5 {
		if _, _, err := runDownload(router.DialTCP, env.targetTCPAddr, 32<<10); err != nil {
			t.Fatalf("TCP during cooldown failed: %v", err)
		}
	}
	if quicDialAttempts.Load() != afterBlackhole {
		t.Fatalf("cooldown failed to suppress QUIC probes: before=%d after=%d", afterBlackhole, quicDialAttempts.Load())
	}

	// (d) 解除黑洞并触发网络切换重置，验证 QUIC 立即恢复
	heNetem.SetBlackhole(false)
	router.ResetNetwork()
	if _, _, err := runDownload(router.DialTCP, env.targetTCPAddr, 32<<10); err != nil {
		t.Fatal(err)
	}
	deadline = time.Now().Add(3 * time.Second)
	for router.State() != client.StateQUICActive && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if router.State() != client.StateQUICActive {
		t.Fatalf("expected QUIC recovery after ResetNetwork, got %v (attempts=%d->%d)",
			router.State(), beforeAttempts, quicDialAttempts.Load())
	}
	if _, _, err := runDownload(router.DialTCP, env.targetTCPAddr, 64<<10); err != nil {
		t.Fatalf("post-recovery QUIC download failed: %v", err)
	}
	t.Logf("[L4] Happy Eyeballs live verification passed: soft-downgrade, blackhole cooldown suppression, and network reset recovery OK")
}

// 避免未使用的 errors 警告。
var _ = errors.New

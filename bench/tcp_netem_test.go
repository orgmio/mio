package bench

import (
	"context"
	"math/rand/v2"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/orgmio/mio/protocol"
)

// 四条隧道在每个方向共用同一带宽上限。
type tcpLink struct {
	sync.Mutex
	next time.Time
}

func (l *tcpLink) schedule(n int, rate int64) time.Time {
	l.Lock()
	defer l.Unlock()
	if now := time.Now(); l.next.Before(now) {
		l.next = now
	}
	l.next = l.next.Add(time.Second * time.Duration(n) / time.Duration(rate))
	return l.next
}

// TCP 字节流不能直接丢字节。按虚拟报文模拟丢失后等待一个 RTT 重传，保持按序交付。
// 该模型测队头阻塞，不模拟内核拥塞控制。
func relayTCP(ctx context.Context, link *tcpLink, dst, src net.Conn, cfg NetemConfig, seed uint64, lost *atomic.Uint64) {
	type segment struct {
		data []byte
		at   time.Time
	}
	queue := make(chan segment, 128)
	done := make(chan struct{})
	go func() {
		defer close(done)
		timer := time.NewTimer(0)
		defer timer.Stop()
		for seg := range queue {
			if wait := time.Until(seg.at); wait > 0 {
				timer.Reset(wait)
				select {
				case <-ctx.Done():
					return
				case <-timer.C:
				}
			}
			if _, err := dst.Write(seg.data); err != nil {
				src.Close()
				return
			}
		}
	}()
	defer func() { close(queue); <-done }()
	rng := rand.New(rand.NewPCG(cfg.Seed, seed))

	for {
		b := make([]byte, 32<<10)
		n, err := src.Read(b)
		if n > 0 {
			next := link.schedule(n, cfg.RateBps)
			at := next.Add(cfg.RTT / 2)
			for i := 0; i < n; i += 1440 {
				retries := 0
				for rng.Float64() < cfg.LossRate {
					retries++
					lost.Add(1)
				}
				if retry := next.Add(cfg.RTT/2 + time.Duration(retries)*cfg.RTT); retry.After(at) {
					at = retry
				}
			}
			select {
			case queue <- segment{b[:n], at}:
			case <-ctx.Done():
				return
			case <-done:
				return
			}
		}
		if err != nil {
			return
		}
	}
}

func (e *benchEnv) measureWeakTCP(t *testing.T, cfg NetemConfig, size int64, shortN int) {
	t.Helper()
	var wg sync.WaitGroup
	var count, lost atomic.Uint64
	var up, down tcpLink
	ctx, cancel := context.WithCancel(e.ctx)
	pool := protocol.NewH2Pool(func(dctx context.Context) (*protocol.TunnelConn, error) {
		raw, err := new(net.Dialer).DialContext(dctx, "tcp", e.tcpServerAddr)
		if err != nil {
			return nil, err
		}
		a, b := net.Pipe()
		id := count.Add(1)
		stop := context.AfterFunc(ctx, func() { b.Close(); raw.Close() })
		wg.Go(func() {
			defer stop()
			defer b.Close()
			defer raw.Close()
			var pair sync.WaitGroup
			pair.Go(func() { relayTCP(ctx, &up, raw, b, cfg, 2*id, &lost); raw.Close() })
			pair.Go(func() { relayTCP(ctx, &down, b, raw, cfg, 2*id+1, &lost); b.Close() })
			pair.Wait()
		})
		return protocol.NewTunnel(a, e.sharedKey[:], e.ivS2C, e.sharedKey[:], e.ivC2S, protocol.DefaultPadding())
	}, "example.com", protocol.H2PoolSize)
	defer func() { cancel(); pool.Close(); wg.Wait() }()
	start := time.Now()
	errs := make(chan error, protocol.H2PoolSize)
	for range protocol.H2PoolSize {
		go func() { _, _, err := runDownload(pool.DialTCP, e.targetTCPAddr, size/protocol.H2PoolSize); errs <- err }()
	}
	var first error
	for range protocol.H2PoolSize {
		if err := <-errs; err != nil && first == nil {
			first = err
		}
	}
	if first != nil {
		t.Fatal(first)
	}
	elapsed := time.Since(start)
	samples := make([]time.Duration, 0, shortN)
	for range shortN {
		_, d, err := runDownload(pool.DialTCP, e.targetTCPAddr, 100<<10)
		if err != nil {
			t.Fatal(err)
		}
		samples = append(samples, d)
	}
	t.Logf("[L4] TCP H2 ordered model loss=%.1f%% streams=%d Mbps=%.1f short P95=%v retries=%d", cfg.LossRate*100, count.Load(), mbps(size, elapsed), percentile(samples, .95), lost.Load())
}

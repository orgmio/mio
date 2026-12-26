package client

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/apernet/quic-go"
	"github.com/apernet/quic-go/qlog"
	"github.com/apernet/quic-go/qlogwriter"

	"github.com/orgmio/mio/v2/internal/quictrace"
	"github.com/orgmio/mio/v2/protocol"
	"github.com/orgmio/mio/v2/server"
)

// 只记录帧元数据和时间，不保留代理内容。
type proxyTrace struct {
	mu        sync.Mutex
	stats     proxyStats
	high      map[qlog.StreamID]int64
	credit    int64
	blockedAt time.Time
	blocks    []windowBlock
	packets   []sentPacket
	losses    map[qlog.PacketNumber]time.Time
}

type proxyStats struct {
	sessions, sent, lost, probes                           int
	connBlocked, streamBlocked, connUpdates, streamUpdates int
	flight, window                                         int
	rtt, peakRTT, peakLift                                 time.Duration
	waits                                                  int
	wait, peakWait                                         time.Duration
	repeated                                               int64
}

func (p *proxyTrace) window(offset int64, blocked bool, now time.Time) {
	if blocked {
		if offset >= p.credit && p.blockedAt.IsZero() {
			p.credit, p.blockedAt = offset, now
			p.stats.waits++
			p.blocks = append(p.blocks, windowBlock{start: now, credit: offset, stats: p.stats})
		}
		return
	}
	if offset <= p.credit {
		return
	}
	p.credit = offset
	if !p.blockedAt.IsZero() {
		d := now.Sub(p.blockedAt)
		p.blocks[len(p.blocks)-1].end = now
		p.stats.wait += d
		p.stats.peakWait = max(p.stats.peakWait, d)
		p.blockedAt = time.Time{}
	}
}

func TestProxyWindowWait(t *testing.T) {
	var p proxyTrace
	now := time.Now()
	p.window(10, true, now)
	p.window(10, true, now.Add(time.Millisecond))
	p.window(10, false, now.Add(2*time.Millisecond))
	p.window(20, false, now.Add(3*time.Millisecond))
	p.window(10, true, now.Add(4*time.Millisecond))
	p.window(20, true, now.Add(5*time.Millisecond))
	p.window(30, false, now.Add(6*time.Millisecond))
	if s := p.stats; s.waits != 2 || s.wait != 4*time.Millisecond || s.peakWait != 3*time.Millisecond {
		t.Fatalf("重复或过期帧影响窗口等待统计 %+v", s)
	}
}

func (p *proxyTrace) snapshot() proxyStats {
	p.mu.Lock()
	defer p.mu.Unlock()
	s := p.stats
	if !p.blockedAt.IsZero() {
		d := time.Since(p.blockedAt)
		s.wait += d
		s.peakWait = max(s.peakWait, d)
	}
	return s
}

func (p *proxyTrace) trace(context.Context, bool, quic.ConnectionID) qlogwriter.Trace {
	p.mu.Lock()
	p.stats.sessions++
	p.mu.Unlock()
	return p
}

func (p *proxyTrace) AddProducer() qlogwriter.Recorder { return p }
func (p *proxyTrace) Close() error                     { return nil }

func (p *proxyTrace) RecordEvent(event qlogwriter.Event) {
	p.mu.Lock()
	defer p.mu.Unlock()
	s := &p.stats
	now := time.Now()
	switch e := event.(type) {
	case qlog.MetricsUpdated:
		if e.MinRTT > 0 {
			s.peakLift = max(s.peakLift, e.LatestRTT-e.MinRTT)
		}
		s.flight, s.window = e.BytesInFlight, e.CongestionWindow
		s.rtt, s.peakRTT = e.SmoothedRTT, max(s.peakRTT, e.SmoothedRTT)
	case qlog.PacketLost:
		s.lost++
		if e.Header.PacketType == qlog.PacketType1RTT {
			if p.losses == nil {
				p.losses = make(map[qlog.PacketNumber]time.Time)
			}
			p.losses[e.Header.PacketNumber] = now
		}
	case qlog.PTOCountUpdated:
		if e.PTOCount > 0 {
			s.probes++
		}
	case qlog.PacketSent:
		s.sent += e.Raw.Length
		pkt := sentPacket{at: now, n: e.Raw.Length, pn: e.Header.PacketNumber}
		for _, f := range e.Frames {
			switch frame := f.Frame.(type) {
			case *qlog.DataBlockedFrame:
				s.connBlocked++
				p.window(int64(frame.MaximumData), true, now)
			case *qlog.StreamFrame:
				if p.high == nil {
					p.high = make(map[qlog.StreamID]int64)
				}
				high := p.high[frame.StreamID]
				repeat := max(0, min(high-frame.Offset, frame.Length))
				s.repeated += repeat
				pkt.repeat += repeat
				if frame.Length > 0 {
					pkt.frames = append(pkt.frames, span{frame.StreamID, frame.Offset, frame.Offset + frame.Length})
				}
				p.high[frame.StreamID] = max(high, frame.Offset+frame.Length)
			case *qlog.StreamDataBlockedFrame:
				s.streamBlocked++
			}
		}
		if e.Header.PacketType == qlog.PacketType1RTT {
			p.packets = append(p.packets, pkt)
		}
	case qlog.PacketReceived:
		for _, f := range e.Frames {
			switch frame := f.Frame.(type) {
			case *qlog.MaxDataFrame:
				s.connUpdates++
				p.window(int64(frame.MaximumData), false, now)
			case *qlog.MaxStreamDataFrame:
				s.streamUpdates++
			}
		}
	}
}

type proxyLink struct {
	active                 atomic.Bool
	packets, dropped, wire atomic.Int64
	peakQueue, peakLate    atomic.Int64
}

// 单客户端回环中继。双向各延迟 80 ms，下行按 380 Mbps 串行化，预热后注入 2% 丢包。
func (l *proxyLink) relay(t *testing.T, remote netip.AddrPort) string {
	t.Helper()
	sock, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	must(t, err)
	if err := sock.SetReadBuffer(2 << 20); err != nil {
		t.Logf("中继无法扩大接收缓冲区 %v", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	var wg sync.WaitGroup
	t.Cleanup(func() {
		cancel()
		must(t, sock.Close())
		wg.Wait()
	})
	type packet struct {
		due  time.Time
		dst  netip.AddrPort
		data []byte
	}
	up, down := make(chan packet, 8192), make(chan packet, 32768)
	for _, q := range []chan packet{up, down} {
		wg.Go(func() {
			timer := time.NewTimer(time.Hour)
			defer timer.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case p := <-q:
					if wait := time.Until(p.due); wait > 0 {
						timer.Reset(wait)
						select {
						case <-timer.C:
						case <-ctx.Done():
							return
						}
					}
					if q == down {
						l.peakLate.Store(max(l.peakLate.Load(), int64(time.Since(p.due))))
					}
					if _, err := sock.WriteToUDPAddrPort(p.data, p.dst); err != nil {
						if ctx.Err() == nil {
							t.Errorf("中继发送失败 %v", err)
						}
						return
					}
				}
			}
		})
	}
	wg.Go(func() {
		var peer netip.AddrPort
		var free time.Time
		rng := rand.New(rand.NewPCG(42, 43))
		buf := make([]byte, 65535)
		for {
			n, src, err := sock.ReadFromUDPAddrPort(buf)
			if err != nil {
				if ctx.Err() == nil {
					t.Errorf("中继接收失败 %v", err)
				}
				return
			}
			now := time.Now()
			q, dst, at := up, remote, now
			if src == remote {
				if !peer.IsValid() {
					t.Error("尚未收到客户端首包")
					return
				}
				if free.Before(now) {
					free = now
				}
				free = free.Add(time.Duration(n) * time.Second / (380000000 / 8))
				q, dst, at = down, peer, free
				l.peakQueue.Store(max(l.peakQueue.Load(), int64(free.Sub(now))))
				l.wire.Add(int64(n))
				if l.active.Load() {
					l.packets.Add(1)
					if rng.Float64() < 0.02 {
						l.dropped.Add(1)
						continue
					}
				}
			} else if !peer.IsValid() {
				peer = src
			} else if src != peer {
				t.Error("客户端切换了 UDP 端点")
				return
			}
			select {
			case q <- packet{at.Add(80 * time.Millisecond), dst, bytes.Clone(buf[:n])}:
			case <-ctx.Done():
				return
			default:
				t.Error("模拟中继队列溢出")
				return
			}
		}
	})
	return sock.LocalAddr().String()
}

// MIO_PROXY_SIM=1 go test -count=1 -run '^TestProxyDownload$' -v ./client
func TestProxyDownload(t *testing.T) {
	if os.Getenv("MIO_PROXY_SIM") != "1" {
		t.Skip("仅在显式运行代理模拟时启用")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	pub, key, err := ed25519.GenerateKey(nil)
	must(t, err)
	encode := base64.RawURLEncoding.EncodeToString
	tls, err := protocol.QUICServerTLS(encode(key.Seed()), "localhost")
	must(t, err)
	var trace proxyTrace
	cfg := protocol.DefaultQUICConfig()
	cfg.Tracer = trace.trace
	ln, err := quic.ListenAddr("127.0.0.1:0", tls, cfg)
	must(t, err)
	certHash, err := protocol.QUICServerCertHash(tls)
	must(t, err)
	done := make(chan error, 1)
	go func() {
		done <- server.ServeQUIC(ctx, ln, "localhost", "127.0.0.1:1", encode(key.Seed()), certHash, nil)
	}()
	defer func() {
		cancel()
		select {
		case err := <-done:
			if !errors.Is(err, context.Canceled) {
				t.Errorf("服务端退出 %v", err)
			}
		case <-time.After(3 * time.Second):
			t.Error("服务端未退出")
		}
	}()
	var link proxyLink
	addr := link.relay(t, ln.Addr().(*net.UDPAddr).AddrPort())
	rx := &receiveTrace{times: make(map[qlog.PacketNumber]time.Time)}
	router, err := NewRouter(RouterConfig{Transport: "udp", Server: addr, Dest: "localhost", PublicKey: encode(pub), DialQUIC: func(ctx context.Context) (PathSession, error) {
		sess, err := protocol.DialQUIC(context.WithValue(ctx, quictrace.Key{}, rx), addr, "localhost", encode(pub), 0)
		if err != nil {
			return nil, err
		}
		return &quicPathAdapter{sess: sess}, nil
	}})
	must(t, err)
	defer func() { must(t, router.Close()) }()
	const streams = 4
	var downloads [streams + 1]download
	for i := range downloads {
		d := &downloads[i]
		socks := start(t, testUp{dial: func(ctx context.Context, addr string) (net.Conn, error) {
			conn, err := router.DialTCP(ctx, addr)
			if err == nil {
				d.id.Store(int64(conn.(interface{ StreamID() quic.StreamID }).StreamID()))
			}
			return conn, err
		}}, false)
		d.tr = &http.Transport{Proxy: http.ProxyURL(&url.URL{Scheme: "socks5", Host: socks}), DisableKeepAlives: true, DisableCompression: true}
		defer d.tr.CloseIdleConnections()
	}
	body := make([]byte, 10<<20)
	rng := rand.NewChaCha8([32]byte{42})
	_, err = rng.Read(body)
	must(t, err)
	var written, received atomic.Int64
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/warmup" {
			if _, err := w.Write(body[:64<<10]); err != nil {
				t.Errorf("预热写入失败 %v", err)
			}
			return
		}
		for i := 0; i < len(body); i += 32 << 10 {
			n, err := w.Write(body[i : i+(32<<10)])
			written.Add(int64(n))
			if err != nil {
				t.Errorf("目标写入失败 %v", err)
				return
			}
		}
	}))
	defer target.Close()
	fetch := func(d *download, path string, want []byte) error {
		begin := time.Now()
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, target.URL+path, nil)
		if err != nil {
			return err
		}
		resp, err := d.tr.RoundTrip(req)
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		first := time.Since(begin)
		buf := make([]byte, 32<<10)
		total := 0
		lastRead := time.Now()
		var gap, gapEnd time.Duration
		for {
			n, err := resp.Body.Read(buf)
			if n > 0 {
				now := time.Now()
				if d := now.Sub(lastRead); d > gap {
					gap, gapEnd = d, now.Sub(begin)
				}
				if now.Sub(lastRead) >= 20*time.Millisecond {
					d.gaps = append(d.gaps, readGap{lastRead, now})
				}
				lastRead = now
			}
			if total+n > len(want) || !bytes.Equal(buf[:n], want[total:total+n]) {
				return fmt.Errorf("偏移 %d 处内容不符", total)
			}
			total += n
			if path != "/warmup" {
				received.Add(int64(n))
			}
			if err == io.EOF {
				break
			}
			if err != nil {
				return err
			}
		}
		if total != len(want) || resp.StatusCode != 200 {
			return fmt.Errorf("HTTP %d，收到 %d 字节，期望 %d", resp.StatusCode, total, len(want))
		}
		t.Logf("%s 响应头 %v，完成 %v，最长读取间隔 %v（%v 至 %v），校验 %d 字节", path, first, time.Since(begin), gap, gapEnd-gap, gapEnd, total)
		return nil
	}
	must(t, fetch(&downloads[streams], "/warmup", body[:64<<10]))
	before := trace.snapshot()
	link.active.Store(true)
	begin := time.Now()
	results := make(chan error, streams)
	for i := range streams {
		go func() { results <- fetch(&downloads[i], fmt.Sprintf("/download/%d", i), body) }()
	}
	tick := time.NewTicker(500 * time.Millisecond)
	defer tick.Stop()
	last, prev := begin, int64(0)
	report := func() {
		now, n, s := time.Now(), received.Load(), trace.snapshot()
		t.Logf("%.3fs 目标已写 %.2f MiB，QUIC 已发 %.2f MiB，应用已读 %.2f MiB，本段 %.2f Mbps，窗口/在途 %d/%d KiB，SRTT %v，丢包 %d，阻塞(连接/流) %d/%d，窗口更新 %d/%d", now.Sub(begin).Seconds(), float64(written.Load())/(1<<20), float64(s.sent-before.sent)/(1<<20), float64(n)/(1<<20), float64(n-prev)*8e-6/now.Sub(last).Seconds(), s.window/1024, s.flight/1024, s.rtt, s.lost-before.lost, s.connBlocked, s.streamBlocked, s.connUpdates, s.streamUpdates)
		t.Logf("累计等待连接窗口更新 %d 次，共 %v，最长 %v，重复发送流数据 %d 字节", s.waits-before.waits, s.wait-before.wait, s.peakWait, s.repeated-before.repeated)
		last, prev = now, n
	}
	for left := streams; left > 0; {
		select {
		case err := <-results:
			if err != nil {
				t.Error(err)
			}
			left--
		case <-tick.C:
			report()
		}
	}
	report()
	s := trace.snapshot()
	t.Logf("QUIC 会话 %d，注入丢包 %d/%d，峰值排队 %v，最大发送调度延迟 %v，峰值 SRTT %v，PTO %d，QUIC 发出/中继收到 %d/%d 字节", s.sessions, link.dropped.Load(), link.packets.Load(), time.Duration(link.peakQueue.Load()), time.Duration(link.peakLate.Load()), s.peakRTT, s.probes, s.sent, link.wire.Load())
	trace.analyze(t, begin, rx, downloads[:streams])
	if s.sessions != 1 || received.Load() != streams*int64(len(body)) || s.connUpdates == 0 || s.streamUpdates == 0 {
		t.Fatal("未完成单连接多流下载和窗口更新")
	}
}

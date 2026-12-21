package bench

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"runtime"
	"slices"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/apernet/quic-go"

	"github.com/orgmio/mio/client"
	"github.com/orgmio/mio/protocol"
	"github.com/orgmio/mio/server"
)

func isFullMode() bool {
	return os.Getenv("MIO_BENCH_FULL") == "1"
}

type resUsage struct {
	cpuSec     float64
	peakRSS    uint64
	totalAlloc uint64
}

func takeUsage() resUsage {
	var ru syscall.Rusage
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	if err := syscall.Getrusage(syscall.RUSAGE_SELF, &ru); err != nil {
		return resUsage{totalAlloc: ms.TotalAlloc}
	}
	cpu := float64(ru.Utime.Sec) + float64(ru.Utime.Usec)/1e6 +
		float64(ru.Stime.Sec) + float64(ru.Stime.Usec)/1e6
	rss := uint64(ru.Maxrss)
	if runtime.GOOS != "darwin" {
		// Linux Maxrss 单位为 KiB，统一换算为字节。
		rss *= 1024
	}
	return resUsage{cpuSec: cpu, peakRSS: rss, totalAlloc: ms.TotalAlloc}
}

func allocMBPerSec(before, after resUsage, d time.Duration) float64 {
	if d <= 0 || after.totalAlloc < before.totalAlloc {
		return 0
	}
	return float64(after.totalAlloc-before.totalAlloc) / (1 << 20) / d.Seconds()
}

func cpuSecPerGiB(before, after resUsage, bytes int64) float64 {
	if bytes <= 0 {
		return 0
	}
	delta := max(after.cpuSec-before.cpuSec, 0)
	gib := float64(bytes) / float64(1<<30)
	return delta / gib
}

func mbps(bytes int64, d time.Duration) float64 {
	if d <= 0 {
		return 0
	}
	return float64(bytes*8) / d.Seconds() / 1e6
}

func percentile(samples []time.Duration, p float64) time.Duration {
	if len(samples) == 0 {
		return 0
	}
	cp := slices.Clone(samples)
	slices.Sort(cp)
	idx := int(float64(len(cp)-1) * p)
	return cp[idx]
}

// benchEnv 提供本地回环测试台：明文目标服务、UDP 回声服务、真实 MIO TCP/QUIC 服务端。
type benchEnv struct {
	ctx    context.Context
	cancel context.CancelFunc

	targetTCPAddr string
	targetUDPAddr string

	tcpServerAddr  string
	quicServerAddr string
	pubKey         string
	privKey        string

	sharedKey [32]byte
	ivC2S     [12]byte
	ivS2C     [12]byte

	cleanups []func()
}

func newBenchEnv(t testing.TB) *benchEnv {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	e := &benchEnv{ctx: ctx, cancel: cancel}
	t.Cleanup(e.close)

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	e.pubKey = base64.RawURLEncoding.EncodeToString(pub)
	e.privKey = base64.RawURLEncoding.EncodeToString(priv.Seed())
	_, _ = rand.Read(e.sharedKey[:])
	_, _ = rand.Read(e.ivC2S[:])
	_, _ = rand.Read(e.ivS2C[:])

	// 1. 测速 TCP 目标服务：首字节决定模式（'D' 下载 / 'U' 上传 / 'B' 双向 / 'E' 回声流）
	tcpTarget, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	e.targetTCPAddr = tcpTarget.Addr().String()
	e.cleanups = append(e.cleanups, func() { _ = tcpTarget.Close() })
	go serveBulkTarget(tcpTarget)

	// 2. UDP 回声目标
	udpTarget, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	e.targetUDPAddr = udpTarget.LocalAddr().String()
	e.cleanups = append(e.cleanups, func() { _ = udpTarget.Close() })
	go func() {
		buf := make([]byte, 65535)
		for {
			n, addr, err := udpTarget.ReadFromUDPAddrPort(buf)
			if err != nil {
				return
			}
			_, _ = udpTarget.WriteToUDPAddrPort(buf[:n], addr)
		}
	}()

	// 3. 伪装站（供 QUIC 回落使用）
	camo := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	e.cleanups = append(e.cleanups, camo.Close)

	// 4. MIO TCP 服务端（单层 AEAD + ServeH2）
	tcpSrvLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	e.tcpServerAddr = tcpSrvLn.Addr().String()
	e.cleanups = append(e.cleanups, func() { _ = tcpSrvLn.Close() })
	go func() {
		for {
			raw, err := tcpSrvLn.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				tc, err := protocol.NewTunnel(c, e.sharedKey[:], e.ivC2S, e.sharedKey[:], e.ivS2C, nil)
				if err != nil {
					return
				}
				_ = protocol.ServeH2(ctx, tc, nil)
			}(raw)
		}
	}()

	// 5. MIO QUIC 服务端（Ed25519 自签证书 + HTTP/3 /auth + Hysteria 2 + cubo）
	tlsConf, err := protocol.QUICServerTLS(e.privKey, "example.com")
	if err != nil {
		t.Fatal(err)
	}
	quicLn, err := quic.ListenAddr("127.0.0.1:0", tlsConf, protocol.DefaultQUICConfig())
	if err != nil {
		t.Fatal(err)
	}
	e.quicServerAddr = quicLn.Addr().String()
	e.cleanups = append(e.cleanups, func() { _ = quicLn.Close() })
	go func() {
		_ = server.ServeQUIC(ctx, quicLn, "example.com", camo.Listener.Addr().String(), nil)
	}()

	return e
}

func (e *benchEnv) close() {
	e.cancel()
	for i := len(e.cleanups) - 1; i >= 0; i-- {
		e.cleanups[i]()
	}
}

func (e *benchEnv) newTCPPool(pad *protocol.PaddingScheme) *protocol.H2Pool {
	return protocol.NewH2Pool(func(ctx context.Context) (*protocol.TunnelConn, error) {
		raw, err := (&net.Dialer{}).DialContext(ctx, "tcp", e.tcpServerAddr)
		if err != nil {
			return nil, err
		}
		return protocol.NewTunnel(raw, e.sharedKey[:], e.ivS2C, e.sharedKey[:], e.ivC2S, pad)
	}, "example.com", protocol.H2PoolSize)
}

func (e *benchEnv) dialQUIC(ctx context.Context, addr string) (*protocol.QUICSession, error) {
	if addr == "" {
		addr = e.quicServerAddr
	}
	return protocol.DialQUIC(ctx, addr, "example.com", e.pubKey, 0)
}

func serveBulkTarget(ln net.Listener) {
	chunk := make([]byte, 32<<10)
	for i := range chunk {
		chunk[i] = byte(i)
	}
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		go func(conn net.Conn) {
			defer conn.Close()
			var head [9]byte
			if _, err := io.ReadFull(conn, head[:1]); err != nil {
				return
			}
			switch head[0] {
			case 'D':
				if _, err := io.ReadFull(conn, head[1:9]); err != nil {
					return
				}
				rem := int64(binary.BigEndian.Uint64(head[1:9]))
				for rem > 0 {
					n := int(min(rem, int64(len(chunk))))
					if _, err := conn.Write(chunk[:n]); err != nil {
						return
					}
					rem -= int64(n)
				}
			case 'U':
				if _, err := io.ReadFull(conn, head[1:9]); err != nil {
					return
				}
				want := int64(binary.BigEndian.Uint64(head[1:9]))
				if _, err := io.CopyN(io.Discard, conn, want); err != nil {
					return
				}
				_, _ = conn.Write([]byte{'K'})
			case 'B':
				if _, err := io.ReadFull(conn, head[1:9]); err != nil {
					return
				}
				want := int64(binary.BigEndian.Uint64(head[1:9]))
				var wg sync.WaitGroup
				wg.Go(func() {
					rem := want
					for rem > 0 {
						n := int(min(rem, int64(len(chunk))))
						if _, err := conn.Write(chunk[:n]); err != nil {
							return
						}
						rem -= int64(n)
					}
				})
				_, _ = io.CopyN(io.Discard, conn, want)
				wg.Wait()
			case 'E':
				_, _ = io.Copy(conn, conn)
			}
		}(c)
	}
}

func runDownload(dial func(context.Context, string) (net.Conn, error), target string, totalBytes int64) (time.Duration, time.Duration, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	start := time.Now()
	c, err := dial(ctx, target)
	if err != nil {
		return 0, 0, err
	}
	defer c.Close()

	var req [9]byte
	req[0] = 'D'
	binary.BigEndian.PutUint64(req[1:9], uint64(totalBytes))
	if _, err := c.Write(req[:]); err != nil {
		return 0, 0, err
	}

	buf := make([]byte, 32<<10)
	var got int64
	var ttfb time.Duration
	for got < totalBytes {
		n, err := c.Read(buf)
		if n > 0 {
			if ttfb == 0 {
				ttfb = time.Since(start)
			}
			got += int64(n)
		}
		if err != nil {
			if errors.Is(err, io.EOF) && got >= totalBytes {
				break
			}
			return ttfb, time.Since(start), err
		}
	}
	return ttfb, time.Since(start), nil
}

func runUpload(dial func(context.Context, string) (net.Conn, error), target string, totalBytes int64) (time.Duration, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	start := time.Now()
	c, err := dial(ctx, target)
	if err != nil {
		return 0, err
	}
	defer c.Close()

	var req [9]byte
	req[0] = 'U'
	binary.BigEndian.PutUint64(req[1:9], uint64(totalBytes))
	if _, err := c.Write(req[:]); err != nil {
		return 0, err
	}
	chunk := make([]byte, 32<<10)
	rem := totalBytes
	for rem > 0 {
		n := int(min(rem, int64(len(chunk))))
		if _, err := c.Write(chunk[:n]); err != nil {
			return 0, err
		}
		rem -= int64(n)
	}
	var ack [1]byte
	if _, err := io.ReadFull(c, ack[:]); err != nil {
		return 0, err
	}
	if ack[0] != 'K' {
		return 0, errors.New("上传确认错误")
	}
	return time.Since(start), nil
}

func runBidi(dial func(context.Context, string) (net.Conn, error), target string, perDirBytes int64) (time.Duration, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	start := time.Now()
	c, err := dial(ctx, target)
	if err != nil {
		return 0, err
	}
	defer c.Close()

	var req [9]byte
	req[0] = 'B'
	binary.BigEndian.PutUint64(req[1:9], uint64(perDirBytes))
	if _, err := c.Write(req[:]); err != nil {
		return 0, err
	}

	errCh := make(chan error, 1)
	go func() {
		chunk := make([]byte, 32<<10)
		rem := perDirBytes
		for rem > 0 {
			n := int(min(rem, int64(len(chunk))))
			if _, err := c.Write(chunk[:n]); err != nil {
				errCh <- err
				return
			}
			rem -= int64(n)
		}
		errCh <- nil
	}()
	if _, err := io.CopyN(io.Discard, c, perDirBytes); err != nil {
		return 0, err
	}
	if err := <-errCh; err != nil {
		return 0, err
	}
	return time.Since(start), nil
}

// 适配 protocol.H2Pool 与 protocol.QUICSession 为 client.PathSession。
type tcpPathWrap struct{ p *protocol.H2Pool }

func (w tcpPathWrap) DialTCP(ctx context.Context, addr string) (net.Conn, error) {
	return w.p.DialTCP(ctx, addr)
}
func (w tcpPathWrap) OpenUDP(ctx context.Context) (client.Association, error) {
	return w.p.OpenUDP(ctx)
}
func (w tcpPathWrap) Closed() bool { return false }
func (w tcpPathWrap) Close() error { return w.p.Close() }

type quicPathWrap struct{ s *protocol.QUICSession }

func (w quicPathWrap) DialTCP(ctx context.Context, addr string) (net.Conn, error) {
	return w.s.DialTCP(ctx, addr)
}
func (w quicPathWrap) OpenUDP(ctx context.Context) (client.Association, error) {
	return w.s.OpenUDP(ctx)
}
func (w quicPathWrap) Closed() bool { return w.s.Closed() }
func (w quicPathWrap) Close() error { return w.s.Close() }

func (w quicPathWrap) LinkStats() client.LinkStats {
	s := w.s.Stats()
	return client.LinkStats{Acked: s.Acked, Lost: s.Lost, SRTT: s.SRTT, MinRTT: s.MinRTT}
}

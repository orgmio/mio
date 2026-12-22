package protocol_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/orgmio/mio/v2/protocol"
)

type customDialer struct {
	dialTCP func(ctx context.Context, addr string) (net.Conn, error)
}

func (d customDialer) DialTCP(ctx context.Context, addr string) (net.Conn, error) {
	return d.dialTCP(ctx, addr)
}

func (d customDialer) ListenUDP(context.Context) (*net.UDPConn, error) {
	return net.ListenUDP("udp", nil)
}

func startTestH2Pair(t *testing.T, poolSize int, dialDelay time.Duration, srvDialer protocol.ProxyDialer) (*protocol.H2Pool, *atomic.Int32) {
	t.Helper()
	var key [32]byte
	var ivC2S, ivS2C [12]byte
	_, _ = rand.Read(key[:])
	_, _ = rand.Read(ivC2S[:])
	_, _ = rand.Read(ivS2C[:])

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(func() {
		cancel()
		_ = ln.Close()
	})

	go func() {
		for {
			raw, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				tc, err := protocol.NewTunnel(c, key[:], ivC2S, key[:], ivS2C, nil)
				if err != nil {
					return
				}
				_ = protocol.ServeH2(ctx, tc, srvDialer)
			}(raw)
		}
	}()

	var dials atomic.Int32
	pool := protocol.NewH2Pool(func(dctx context.Context) (*protocol.TunnelConn, error) {
		dials.Add(1)
		if dialDelay > 0 {
			select {
			case <-time.After(dialDelay):
			case <-dctx.Done():
				return nil, dctx.Err()
			}
		}
		raw, err := (&net.Dialer{}).DialContext(dctx, "tcp", ln.Addr().String())
		if err != nil {
			return nil, err
		}
		return protocol.NewTunnel(raw, key[:], ivS2C, key[:], ivC2S, protocol.DefaultPadding())
	}, "example.com", poolSize)
	t.Cleanup(func() { _ = pool.Close() })
	return pool, &dials
}

// 回归测试：目标服务端先写完响应并关闭 TCP，客户端未先 CloseWrite 时，serveH2Connect 不得死锁。
func TestH2ConnectTargetClosesFirstNoDeadlock(t *testing.T) {
	targetLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer targetLn.Close()
	go func() {
		for {
			c, err := targetLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				// 立即回写并关闭连接，不等待客户端关闭写端。
				_, _ = conn.Write([]byte("server-finished-first"))
				_ = conn.Close()
			}(c)
		}
	}()

	pool, _ := startTestH2Pair(t, 1, 0, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	s, err := pool.DialTCP(ctx, targetLn.Addr().String())
	if err != nil {
		t.Fatalf("DialTCP: %v", err)
	}
	defer s.Close()

	done := make(chan struct{})
	var got []byte
	var rerr error
	go func() {
		got, rerr = io.ReadAll(s)
		close(done)
	}()

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("deadlock: serveH2Connect blocked waiting for client CloseWrite after target closed")
	}
	if rerr != nil {
		t.Fatalf("ReadAll: %v", rerr)
	}
	if !bytes.Equal(got, []byte("server-finished-first")) {
		t.Fatalf("got %q, want %q", got, "server-finished-first")
	}
}

// 回归测试：单个慢目标建连超时不得误杀健康的 HTTP/2 隧道及同连接上的在途流。
func TestH2SlowTargetDoesNotKillHealthyTunnel(t *testing.T) {
	echoLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echoLn.Close()
	go func() {
		for {
			c, err := echoLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	srvDialer := customDialer{
		dialTCP: func(ctx context.Context, addr string) (net.Conn, error) {
			if addr == "slow.invalid:443" {
				select {
				case <-time.After(2 * time.Second):
					return nil, context.DeadlineExceeded
				case <-ctx.Done():
					return nil, ctx.Err()
				}
			}
			return (&net.Dialer{}).DialContext(ctx, "tcp", addr)
		},
	}

	pool, dials := startTestH2Pair(t, 1, 0, srvDialer)
	pool.SetStreamTimeout(150 * time.Millisecond)

	// 先建立一条健康在途流
	healthy, err := pool.DialTCP(context.Background(), echoLn.Addr().String())
	if err != nil {
		t.Fatalf("healthy DialTCP: %v", err)
	}
	defer healthy.Close()

	// 触发慢目标超时
	if _, err := pool.DialTCP(context.Background(), "slow.invalid:443"); err == nil {
		t.Fatal("expected slow target to time out")
	}

	// 同条 H2 连接上的健康在途流必须完全存活
	msg := []byte("still-alive-after-slow-target")
	if _, err := healthy.Write(msg); err != nil {
		t.Fatalf("healthy stream write failed (tunnel killed by slow target!): %v", err)
	}
	buf := make([]byte, len(msg))
	if _, err := io.ReadFull(healthy, buf); err != nil || !bytes.Equal(buf, msg) {
		t.Fatalf("healthy stream read failed: %q err=%v", buf, err)
	}

	// 且没有因为误杀而重新建连
	if got := dials.Load(); got != 1 {
		t.Fatalf("healthy tunnel was unnecessarily replaced: dials=%d want 1", got)
	}
}

// 回归测试：冷启动并发 20 个流时，4 槽位连接池最多建连 4 次，不得并发重复建连。
func TestH2PoolConcurrentDialDedup(t *testing.T) {
	echoLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echoLn.Close()
	go func() {
		for {
			c, err := echoLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	pool, dials := startTestH2Pair(t, 4, 40*time.Millisecond, nil)

	var wg sync.WaitGroup
	for range 20 {
		wg.Go(func() {
			s, err := pool.DialTCP(context.Background(), echoLn.Addr().String())
			if err != nil {
				t.Errorf("DialTCP: %v", err)
				return
			}
			_ = s.Close()
		})
	}
	wg.Wait()

	if got := dials.Load(); got > 4 {
		t.Fatalf("duplicate concurrent dials: got %d, want <= 4", got)
	}
}

// 回归测试：达到提前轮换阈值后，新流无缝切到新连接，旧连接上的在途流零报错完成。
func TestH2PoolSmoothRotationOnSeqThreshold(t *testing.T) {
	echoLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echoLn.Close()
	go func() {
		for {
			c, err := echoLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	var key [32]byte
	var ivC2S, ivS2C [12]byte
	_, _ = rand.Read(key[:])
	_, _ = rand.Read(ivC2S[:])
	_, _ = rand.Read(ivS2C[:])

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	defer ln.Close()

	go func() {
		for {
			raw, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				tc, err := protocol.NewTunnel(c, key[:], ivC2S, key[:], ivS2C, nil)
				if err != nil {
					return
				}
				_ = protocol.ServeH2(ctx, tc, nil)
			}(raw)
		}
	}()

	var dials atomic.Int32
	pool := protocol.NewH2Pool(func(dctx context.Context) (*protocol.TunnelConn, error) {
		n := dials.Add(1)
		raw, err := (&net.Dialer{}).DialContext(dctx, "tcp", ln.Addr().String())
		if err != nil {
			return nil, err
		}
		tc, err := protocol.NewTunnel(raw, key[:], ivS2C, key[:], ivC2S, nil)
		if err != nil {
			_ = raw.Close()
			return nil, err
		}
		if n == 1 {
			// 第 1 条连接设极低轮换阈值，验证提前轮换不中断在途流。
			tc.SetRotateAt(20)
		}
		return tc, nil
	}, "example.com", 1)
	defer pool.Close()

	// 在连接 #1 上保持一条长流，发送超过 20 帧数据触发 NeedRotate()
	s1, err := pool.DialTCP(ctx, echoLn.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer s1.Close()

	chunk := bytes.Repeat([]byte("r"), 16384)
	buf := make([]byte, len(chunk))
	for range 25 {
		if _, err := s1.Write(chunk); err != nil {
			t.Fatalf("s1 write: %v", err)
		}
		if _, err := io.ReadFull(s1, buf); err != nil {
			t.Fatalf("s1 read: %v", err)
		}
	}

	// 打开新流 s2：连接 #1 已达轮换阈值，应平滑切到连接 #2
	s2, err := pool.DialTCP(ctx, echoLn.Addr().String())
	if err != nil {
		t.Fatalf("s2 DialTCP after rotation: %v", err)
	}
	defer s2.Close()

	if got := dials.Load(); got != 2 {
		t.Fatalf("expected pool to rotate to 2nd connection, dials=%d", got)
	}

	// 旧连接 #1 上的在途流 s1 仍须继续正常收发，0 错误
	tail := []byte("old-stream-still-healthy")
	if _, err := s1.Write(tail); err != nil {
		t.Fatalf("in-flight s1 write after rotation: %v", err)
	}
	gotTail := make([]byte, len(tail))
	if _, err := io.ReadFull(s1, gotTail); err != nil || !bytes.Equal(gotTail, tail) {
		t.Fatalf("in-flight s1 read after rotation: %q err=%v", gotTail, err)
	}
}

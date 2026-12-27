package protocol

import (
	"bytes"
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"sync"
	"testing"
	"time"
)

func TestHopConnReadDeadlineRecovery(t *testing.T) {
	echo, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer echo.Close()

	go func() {
		var buf [2048]byte
		for {
			n, from, err := echo.ReadFromUDPAddrPort(buf[:])
			if err != nil {
				return
			}
			_, _ = echo.WriteToUDPAddrPort(buf[:n], from)
		}
	}()

	target := echo.LocalAddr().(*net.UDPAddr)
	c, err := newHopConn(target, target.AddrPort(), PortJump{})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	// 1. 触发 ReadFrom 超时后，读协程不得退出，清除 deadline 后应恢复正常收包。
	if err := c.SetReadDeadline(time.Now().Add(20 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	var buf [64]byte
	if _, _, err := c.ReadFrom(buf[:]); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("期望读超时，实际得到 %v", err)
	}
	if err := c.SetReadDeadline(time.Time{}); err != nil {
		t.Fatal(err)
	}

	// 2. 第三方来源的伪造包应被忽略，仅接收来自目标端口的回包。
	foreign, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer foreign.Close()
	dstPort := c.LocalAddr().(*net.UDPAddr).AddrPort().Port()
	if _, err := foreign.WriteToUDPAddrPort([]byte("spoof"), netip.AddrPortFrom(netip.AddrFrom4([4]byte{127, 0, 0, 1}), dstPort)); err != nil {
		t.Fatal(err)
	}

	want := []byte("after-deadline")
	if _, err := c.WriteTo(want, target); err != nil {
		t.Fatal(err)
	}
	if err := c.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	n, _, err := c.ReadFrom(buf[:])
	if err != nil || !bytes.Equal(buf[:n], want) {
		t.Fatalf("超时恢复后收包异常: n=%d got=%q err=%v", n, buf[:n], err)
	}
}

func TestHopConnSurvivesClosedTargetPort(t *testing.T) {
	// 占用后立即关闭一个端口，模拟某跳跃目标端口未监听（可能触发 ICMP Port Unreachable）。
	closedSock, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	closedAddr := closedSock.LocalAddr().(*net.UDPAddr)
	_ = closedSock.Close()

	echo, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer echo.Close()
	go func() {
		var buf [2048]byte
		for {
			n, from, err := echo.ReadFromUDPAddrPort(buf[:])
			if err != nil {
				return
			}
			_, _ = echo.WriteToUDPAddrPort(buf[:n], from)
		}
	}()

	c, err := newHopConn(closedAddr, closedAddr.AddrPort(), PortJump{})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	if _, err := c.WriteTo([]byte("probe-closed"), closedAddr); err != nil {
		t.Fatal(err)
	}

	// 切到存活端口，验证连接未因前一跳发往关闭端口而损坏。
	liveTarget := echo.LocalAddr().(*net.UDPAddr)
	if err := c.switchTarget(liveTarget.AddrPort()); err != nil {
		t.Fatal(err)
	}

	want := []byte("alive-after-unreachable")
	if _, err := c.WriteTo(want, liveTarget); err != nil {
		t.Fatal(err)
	}
	if err := c.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	var buf [64]byte
	n, _, err := c.ReadFrom(buf[:])
	if err != nil || !bytes.Equal(buf[:n], want) {
		t.Fatalf("发往关闭端口后存活跳收包失败: n=%d got=%q err=%v", n, buf[:n], err)
	}
}

// 回归测试：高频并发交错调用 SetReadDeadline、ReadFrom、WriteTo、switchTarget 与 Close 不得 panic 或竞态。
func TestHopConnConcurrentDeadlineHopClose(t *testing.T) {
	echo, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer echo.Close()
	go func() {
		var buf [256]byte
		for {
			n, from, err := echo.ReadFromUDPAddrPort(buf[:])
			if err != nil {
				return
			}
			_, _ = echo.WriteToUDPAddrPort(buf[:n], from)
		}
	}()

	target := echo.LocalAddr().(*net.UDPAddr)
	for range 32 {
		c, err := newHopConn(target, target.AddrPort(), PortJump{})
		if err != nil {
			t.Fatal(err)
		}
		var wg sync.WaitGroup
		wg.Go(func() {
			for i := range 20 {
				switch i % 3 {
				case 0:
					_ = c.SetReadDeadline(time.Now().Add(time.Millisecond))
				case 1:
					_ = c.SetReadDeadline(time.Now())
				default:
					_ = c.SetReadDeadline(time.Time{})
				}
			}
		})
		wg.Go(func() {
			var buf [64]byte
			for range 10 {
				_, _, _ = c.ReadFrom(buf[:])
			}
		})
		wg.Go(func() {
			for range 5 {
				_, _ = c.WriteTo([]byte("ping"), target)
				_ = c.switchTarget(target.AddrPort())
			}
		})
		wg.Go(func() {
			time.Sleep(time.Millisecond)
			_ = c.Close()
			_ = c.Close()
		})
		wg.Wait()
		_ = c.Close()
	}
}

func TestHopConnQueueFullDropsWithoutBlocking(t *testing.T) {
	sender, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer sender.Close()

	peer := sender.LocalAddr().(*net.UDPAddr)
	c, err := newHopConn(peer, peer.AddrPort(), PortJump{})
	if err != nil {
		t.Fatal(err)
	}
	dst := c.LocalAddr().(*net.UDPAddr).AddrPort()
	for range hopPacketQueueSize + 128 {
		_, _ = sender.WriteToUDPAddrPort([]byte("x"), dst)
	}
	// 上层不读取时直接关闭，recvLoop 与 Close 不得死锁阻塞。
	if err := c.Close(); err != nil {
		t.Fatalf("Close failed: %v", err)
	}
}

func TestResolveUDPAddrRespectsContext(t *testing.T) {
	got, err := resolveUDPAddr(context.Background(), "127.0.0.1:443")
	if err != nil || got.Port != 443 || !got.IP.Equal(net.IPv4(127, 0, 0, 1)) {
		t.Fatalf("IPv4 parse = %v, %v", got, err)
	}
	got6, err := resolveUDPAddr(context.Background(), "[2001:db8::1]:8443")
	if err != nil || got6.Port != 8443 || !got6.IP.Equal(net.ParseIP("2001:db8::1")) {
		t.Fatalf("IPv6 parse = %v, %v", got6, err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := resolveUDPAddr(ctx, "example.invalid:443"); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled ctx err = %v, want context.Canceled", err)
	}
}

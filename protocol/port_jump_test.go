package protocol_test

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/apernet/quic-go"
	"github.com/apernet/quic-go/http3"
	"github.com/orgmio/mio/v2/protocol"
	"github.com/orgmio/mio/v2/protocol/cubo"
	"github.com/orgmio/mio/v2/server"
)

// 两个相邻入口分别转发到同一 QUIC 监听端口，模拟防火墙的双向映射。
func jumpRelay(t *testing.T, dst netip.AddrPort, changes *atomic.Int32) string {
	t.Helper()
	ip := net.IPv4(127, 0, 0, 1)
	for range 32 {
		a, err := net.ListenUDP("udp4", &net.UDPAddr{IP: ip})
		if err != nil {
			t.Fatal(err)
		}
		first := a.LocalAddr().(*net.UDPAddr).Port
		b, err := net.ListenUDP("udp4", &net.UDPAddr{IP: ip, Port: first + 1})
		if err != nil {
			if err := a.Close(); err != nil {
				t.Fatal(err)
			}
			continue
		}
		var lastPort atomic.Int32
		for _, s := range []*net.UDPConn{a, b} {
			port := int32(s.LocalAddr().(*net.UDPAddr).Port)
			t.Cleanup(func() {
				if err := s.Close(); err != nil {
					t.Error(err)
				}
			})
			go func() {
				var peer netip.AddrPort
				var buf [2048]byte
				for {
					n, from, err := s.ReadFromUDPAddrPort(buf[:])
					if err != nil {
						if !errors.Is(err, net.ErrClosed) {
							t.Error(err)
						}
						return
					}
					to := dst
					if from == dst {
						to = peer
					} else if from != peer {
						peer = from
						if lastPort.Swap(port) != port {
							changes.Add(1)
						}
					}
					if _, err := s.WriteToUDPAddrPort(buf[:n], to); err != nil {
						if !errors.Is(err, net.ErrClosed) {
							t.Error(err)
						}
						return
					}
				}
			}()
		}
		return fmt.Sprintf("%d-%d", first, first+1)
	}
	t.Fatal("无法绑定相邻 UDP 端口")
	return ""
}

func TestPortJumpStream(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	pub, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	encode := base64.RawURLEncoding.EncodeToString
	tls, err := protocol.QUICServerTLS(encode(key.Seed()), "localhost")
	if err != nil {
		t.Fatal(err)
	}
	ln, err := quic.ListenAddr("127.0.0.1:0", tls, protocol.DefaultQUICConfig())
	if err != nil {
		t.Fatal(err)
	}
	certHash, err := protocol.QUICServerCertHash(tls)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		done <- server.ServeQUIC(ctx, ln, "localhost", "127.0.0.1:1", encode(key.Seed()), certHash, nil)
	}()
	defer func() {
		cancel()
		if err := <-done; !errors.Is(err, context.Canceled) {
			t.Error(err)
		}
	}()
	var changes atomic.Int32
	ports := jumpRelay(t, ln.Addr().(*net.UDPAddr).AddrPort(), &changes)
	jump, err := protocol.ParsePortJump(ports, "3s-3.1s")
	if err != nil {
		t.Fatal(err)
	}
	dialCtx, stop := context.WithCancel(ctx)
	sess, err := jump.DialQUIC(dialCtx, "127.0.0.1:1", "localhost", encode(pub), 0)
	stop()
	if err != nil {
		t.Fatal(err)
	}
	defer sess.Close()
	echo, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echo.Close()
	go func() {
		c, err := echo.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		if _, err := io.Copy(c, c); err != nil && ctx.Err() == nil {
			t.Errorf("回声转发失败 %v", err)
		}
	}()
	stream, err := sess.DialTCP(ctx, echo.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Close()
	deadline, _ := ctx.Deadline()
	if err := stream.SetDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	ticker := time.NewTicker(50 * time.Millisecond)
	defer ticker.Stop()
	start := changes.Load()
	for i := byte(0); ; i++ {
		select {
		case <-ctx.Done():
			t.Fatalf("跳跃超时，观察到 %d 条映射", changes.Load())
		case <-ticker.C:
		}
		if _, err := stream.Write([]byte{i}); err != nil {
			t.Fatal(err)
		}
		var got [1]byte
		if _, err := io.ReadFull(stream, got[:]); err != nil || got[0] != i {
			t.Fatalf("回声 %v，期望 %d，错误 %v", got, i, err)
		}
		if changes.Load() >= start+2 {
			return
		}
	}
}

func TestPortJumpKeepsCongestionControl(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	pub, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	encode := base64.RawURLEncoding.EncodeToString
	privStr := encode(key.Seed())
	tlsConf, err := protocol.QUICServerTLS(privStr, "localhost")
	if err != nil {
		t.Fatal(err)
	}
	certHash, err := protocol.QUICServerCertHash(tlsConf)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := quic.ListenAddr("127.0.0.1:0", tlsConf, protocol.DefaultQUICConfig())
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	senderCh := make(chan *cubo.Sender, 1)
	srvDone := make(chan error, 1)
	go func() {
		conn, err := ln.Accept(ctx)
		if err != nil {
			srvDone <- err
			return
		}
		defer conn.CloseWithError(protocol.QUICCloseErrOK, "")
		sender := cubo.NewSender(conn.InitialPacketSize())
		conn.SetCongestionControl(sender)
		senderCh <- sender

		h3 := &http3.Server{
			EnableDatagrams: false,
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				nonce, err := protocol.DecodeQUICAuthNonce(r.Header.Get(protocol.HeaderAuthNonce))
				if err != nil {
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				sig, err := protocol.SignQUICAuthBinding(privStr, certHash, nonce)
				if err != nil {
					w.WriteHeader(http.StatusInternalServerError)
					return
				}
				w.Header().Set(protocol.HeaderAuthSig, sig)
				w.Header().Set(protocol.HeaderUDP, "true")
				w.Header().Set(protocol.HeaderCCRX, "0")
				w.Header().Set(protocol.HeaderPadding, protocol.RandomAuthPadding())
				w.WriteHeader(protocol.AuthStatus)
			}),
			StreamDispatcher: func(ft http3.FrameType, str *quic.Stream, err error) (bool, error) {
				if err != nil || uint64(ft) != protocol.QUICTCPFrameType {
					return false, err
				}
				defer str.Close()
				defer str.CancelRead(0)
				if _, err := protocol.ReadTCPRequest(str); err != nil {
					return true, nil
				}
				if err := protocol.WriteTCPResponse(str, true, ""); err != nil {
					return true, nil
				}
				_, _ = io.Copy(str, str)
				return true, nil
			},
		}
		srvDone <- h3.ServeQUICConn(conn)
	}()
	defer func() {
		cancel()
		_ = ln.Close()
		<-srvDone
	}()

	var changes atomic.Int32
	ports := jumpRelay(t, ln.Addr().(*net.UDPAddr).AddrPort(), &changes)
	jump, err := protocol.ParsePortJump(ports, "3s-3.1s")
	if err != nil {
		t.Fatal(err)
	}
	sess, err := jump.DialQUIC(ctx, "127.0.0.1:1", "localhost", encode(pub), 0)
	if err != nil {
		t.Fatal(err)
	}
	defer sess.Close()

	var sender *cubo.Sender
	select {
	case sender = <-senderCh:
	case <-ctx.Done():
		t.Fatal("服务端未接受连接")
	}

	stream, err := sess.DialTCP(ctx, "echo.test:80")
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Close()
	if dl, ok := ctx.Deadline(); ok {
		if err := stream.SetDeadline(dl); err != nil {
			t.Fatal(err)
		}
	}

	ticker := time.NewTicker(50 * time.Millisecond)
	defer ticker.Stop()
	start := changes.Load()
	for i := byte(0); changes.Load() < start+2; i++ {
		select {
		case <-ctx.Done():
			t.Fatalf("等待端口跳跃超时，观察到 %d 次切换", changes.Load())
		case <-ticker.C:
		}
		if _, err := stream.Write([]byte{i}); err != nil {
			t.Fatal(err)
		}
		var got [1]byte
		if _, err := io.ReadFull(stream, got[:]); err != nil || got[0] != i {
			t.Fatalf("跳跃期回声异常 got=%v want=%d err=%v", got, i, err)
		}
	}

	ackedBefore := sender.Stats().Acked
	payload := make([]byte, 64<<10)
	for i := range payload {
		payload[i] = byte(i)
	}
	writeErr := make(chan error, 1)
	go func() {
		_, err := stream.Write(payload)
		writeErr <- err
	}()
	reply := make([]byte, len(payload))
	if _, err := io.ReadFull(stream, reply); err != nil {
		t.Fatalf("跳跃后读取回声失败: %v", err)
	}
	if err := <-writeErr; err != nil {
		t.Fatalf("跳跃后写入回声失败: %v", err)
	}
	// 再做一次往返，确保服务端已经处理完前 64 KiB 下行包的 ACK。
	if _, err := stream.Write([]byte{0x5a}); err != nil {
		t.Fatal(err)
	}
	var tail [1]byte
	if _, err := io.ReadFull(stream, tail[:]); err != nil || tail[0] != 0x5a {
		t.Fatalf("收尾回声失败 got=%v err=%v", tail, err)
	}

	ackedAfter := sender.Stats().Acked
	if ackedAfter <= ackedBefore+10 {
		t.Fatalf("端口跳跃后服务端 Cubo 未再收到确认（可能已被路径迁移替换为 NewReno）：before=%d after=%d", ackedBefore, ackedAfter)
	}
}

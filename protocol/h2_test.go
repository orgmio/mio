package protocol_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"io"
	"math/big"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/orgmio/mio/protocol"
	"github.com/orgmio/mio/server"
)

func startTestCamoTLS(t testing.TB) (addr string, closeFn func()) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS13,
	})
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				tc := conn.(*tls.Conn)
				_ = tc.Handshake()
				_, _ = io.Copy(io.Discard, tc)
			}(c)
		}
	}()
	return ln.Addr().String(), func() { _ = ln.Close() }
}

func TestH2PoolTCPAndUDPEndToEnd(t *testing.T) {
	// 启动回声 TCP 目标与 UDP 目标
	tcpEchoLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tcpEchoLn.Close()
	go func() {
		for {
			c, err := tcpEchoLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	udpEcho, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer udpEcho.Close()
	go func() {
		buf := make([]byte, 4096)
		for {
			n, addr, err := udpEcho.ReadFromUDPAddrPort(buf)
			if err != nil {
				return
			}
			_, _ = udpEcho.WriteToUDPAddrPort(buf[:n], addr)
		}
	}()

	// 用预共享密钥建立 4 条 H2 隧道池（跳过外部伪装证书 CA 校验，直接测试记录层 + 填充 + H2 池全链路）
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	privStr := base64.RawURLEncoding.EncodeToString(priv.Seed())
	pubStr := base64.RawURLEncoding.EncodeToString(pub)
	_ = privStr
	_ = pubStr

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	var sharedKey [32]byte
	var ivC2S, ivS2C [12]byte
	_, _ = rand.Read(sharedKey[:])
	_, _ = rand.Read(ivC2S[:])
	_, _ = rand.Read(ivS2C[:])

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	go func() {
		for {
			raw, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				tc, err := protocol.NewTunnel(c, sharedKey[:], ivC2S, sharedKey[:], ivS2C, nil)
				if err != nil {
					return
				}
				_ = protocol.ServeH2(ctx, tc, nil)
			}(raw)
		}
	}()

	pool := protocol.NewH2Pool(func(ctx context.Context) (*protocol.TunnelConn, error) {
		raw, err := (&net.Dialer{}).DialContext(ctx, "tcp", ln.Addr().String())
		if err != nil {
			return nil, err
		}
		return protocol.NewTunnel(raw, sharedKey[:], ivS2C, sharedKey[:], ivC2S, protocol.DefaultPadding())
	}, "example.com", 4)
	defer pool.Close()

	// 并发 16 条 TCP 流分布到 4 条 HTTP/2 长连接
	var wg sync.WaitGroup
	for i := range 16 {
		wg.Go(func() {
			s, err := pool.DialTCP(ctx, tcpEchoLn.Addr().String())
			if err != nil {
				t.Errorf("stream %d DialTCP: %v", i, err)
				return
			}
			defer s.Close()
			msg := bytes.Repeat([]byte{byte('a' + i)}, 4096)
			go func() {
				_, _ = s.Write(msg)
				if cw, ok := s.(interface{ CloseWrite() error }); ok {
					_ = cw.CloseWrite()
				}
			}()
			got, err := io.ReadAll(s)
			if err != nil {
				t.Errorf("stream %d read: %v", i, err)
				return
			}
			if !bytes.Equal(got, msg) {
				t.Errorf("stream %d mismatch: got %d want %d", i, len(got), len(msg))
			}
		})
	}
	wg.Wait()

	// UDP-over-H2 测试
	assoc, err := pool.OpenUDP(ctx)
	if err != nil {
		t.Fatalf("OpenUDP: %v", err)
	}
	defer assoc.Close()

	payload := []byte("hello-mio-h2-udp")
	if err := assoc.Send(udpEcho.LocalAddr().String(), payload); err != nil {
		t.Fatalf("UDP Send: %v", err)
	}
	buf := make([]byte, 1024)
	n, src, err := assoc.Receive(buf)
	if err != nil {
		t.Fatalf("UDP Receive: %v", err)
	}
	if string(buf[:n]) != string(payload) {
		t.Fatalf("UDP payload = %q, want %q", buf[:n], payload)
	}
	if src.Port() != uint16(udpEcho.LocalAddr().(*net.UDPAddr).Port) {
		t.Fatalf("UDP src = %v, want port %d", src, udpEcho.LocalAddr().(*net.UDPAddr).Port)
	}
	_ = server.Listen // 确保 server 包可组合编译
}

func BenchmarkUDPFrame(b *testing.B) {
	payload := make([]byte, 1200)
	dst := make([]byte, 2048)
	recv := make([]byte, 2048)
	b.SetBytes(int64(len(payload)))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		n, err := protocol.EncodeUDPFrame(dst, "127.0.0.1:5353", payload)
		if err != nil {
			b.Fatal(err)
		}
		_, _, rn, err := protocol.ReadUDPFrame(bytes.NewReader(dst[:n]), recv)
		if err != nil || rn != len(payload) {
			b.Fatalf("read failed: %v %d", err, rn)
		}
	}
}

package server_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"testing"
	"time"

	"github.com/apernet/quic-go"
	"github.com/apernet/quic-go/http3"

	"github.com/orgmio/mio/v2/protocol"
	"github.com/orgmio/mio/v2/server"
)

func TestQUICWireAndDatagramFragmentation(t *testing.T) {
	var buf bytes.Buffer
	if err := protocol.WriteTCPRequest(&buf, "example.com:443"); err != nil {
		t.Fatal(err)
	}
	addr, err := protocol.ReadTCPRequest(&buf)
	if err != nil || addr != "example.com:443" {
		t.Fatalf("ReadTCPRequest = %q, %v", addr, err)
	}

	buf.Reset()
	if err := protocol.WriteTCPResponse(&buf, true, ""); err != nil {
		t.Fatal(err)
	}
	ok, msg, err := protocol.ReadTCPResponse(&buf)
	if err != nil || !ok || msg != "" {
		t.Fatalf("ReadTCPResponse = %v %q %v", ok, msg, err)
	}

	// 超 MTU 分片 + 乱序到达重组测试
	payload := make([]byte, 3500)
	_, _ = rand.Read(payload)
	var frags [][]byte
	err = protocol.SendFragmentedDatagram(func(b []byte) error {
		cp := make([]byte, len(b))
		copy(cp, b)
		frags = append(frags, cp)
		return nil
	}, 42, 7, "127.0.0.1:9999", payload, 1200)
	if err != nil {
		t.Fatal(err)
	}
	if len(frags) < 3 {
		t.Fatalf("expected >= 3 fragments, got %d", len(frags))
	}

	df := protocol.NewDefragger()
	var gotAddr string
	var gotPayload []byte
	var complete bool
	// 倒序投喂分片
	for i := len(frags) - 1; i >= 0; i-- {
		d, err := protocol.DecodeDatagram(frags[i])
		if err != nil {
			t.Fatalf("DecodeDatagram %d: %v", i, err)
		}
		gotAddr, gotPayload, complete = df.Feed(d)
	}
	if !complete {
		t.Fatal("expected reassembly complete")
	}
	if gotAddr != "127.0.0.1:9999" || !bytes.Equal(gotPayload, payload) {
		t.Fatalf("reassembled mismatch: addr=%q len=%d", gotAddr, len(gotPayload))
	}
}

func TestQUICEndToEndAuthProxyAndFallback(t *testing.T) {
	// 只在子进程信任回环站点，保留真实证书验证。
	if os.Getenv("MIO_QUIC_TEST_ROOTS") != "1" {
		cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestQUICEndToEndAuthProxyAndFallback$", "-test.timeout=30s")
		cmd.Env = append(os.Environ(), "MIO_QUIC_TEST_ROOTS=1", "GODEBUG="+os.Getenv("GODEBUG")+",x509usefallbackroots=1")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("回落测试失败 %v\n%s", err, out)
		}
		return
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	privStr := base64.RawURLEncoding.EncodeToString(priv.Seed())
	pubStr := base64.RawURLEncoding.EncodeToString(pub)

	// 伪装站（本地 HTTPS 服务）
	var leakedHeader string
	camo := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for _, h := range []string{protocol.HeaderAuth, protocol.HeaderAuthNonce, protocol.HeaderCCRX, protocol.HeaderPadding} {
			if r.Header.Get(h) != "" {
				leakedHeader = h
			}
		}
		w.WriteHeader(http.StatusTeapot)
		_, _ = w.Write([]byte("camo-site"))
	}))
	defer camo.Close()
	roots := x509.NewCertPool()
	roots.AddCert(camo.Certificate())
	x509.SetFallbackRoots(roots)

	// 本地 TCP / UDP 回声目标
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
		buf := make([]byte, 8192)
		for {
			n, addr, err := udpEcho.ReadFromUDPAddrPort(buf)
			if err != nil {
				return
			}
			_, _ = udpEcho.WriteToUDPAddrPort(buf[:n], addr)
		}
	}()

	tlsConf, err := protocol.QUICServerTLS(privStr, "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	ln, err := quic.ListenAddr("127.0.0.1:0", tlsConf, protocol.DefaultQUICConfig())
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	certHash, err := protocol.QUICServerCertHash(tlsConf)
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		_ = server.ServeQUIC(ctx, ln, "127.0.0.1", camo.Listener.Addr().String(), privStr, certHash, nil)
	}()

	// 1. 错误公钥必须被 TLS 校验拒绝
	otherPub, _, _ := ed25519.GenerateKey(rand.Reader)
	wrongPubStr := base64.RawURLEncoding.EncodeToString(otherPub)
	dialCtx, dialCancel := context.WithTimeout(ctx, 3*time.Second)
	if _, err := protocol.DialQUIC(dialCtx, ln.Addr().String(), "127.0.0.1", wrongPubStr, 0); err == nil {
		t.Fatal("expected mismatched public key to fail QUIC handshake")
	}
	dialCancel()

	// 2. 正确公钥认证通过，测试 TCP 原生双向流与超 MTU UDP Datagram 分片转发
	sess, err := protocol.DialQUIC(ctx, ln.Addr().String(), "127.0.0.1", pubStr, 0)
	if err != nil {
		t.Fatalf("DialQUIC: %v", err)
	}
	defer sess.Close()

	stream, err := sess.DialTCP(ctx, tcpEchoLn.Addr().String())
	if err != nil {
		t.Fatalf("QUIC DialTCP: %v", err)
	}
	tcpMsg := bytes.Repeat([]byte("mio-quic-tcp"), 1024)
	go func() {
		_, _ = stream.Write(tcpMsg)
		_ = stream.(interface{ CloseWrite() error }).CloseWrite()
	}()
	gotTCP, err := io.ReadAll(stream)
	_ = stream.Close()
	if err != nil {
		t.Fatalf("QUIC TCP read: %v", err)
	}
	if !bytes.Equal(gotTCP, tcpMsg) {
		t.Fatalf("QUIC TCP mismatch: got %d want %d", len(gotTCP), len(tcpMsg))
	}

	// UDP 小包与超 MTU 分片包（2600 字节）
	assoc, err := sess.OpenUDP(ctx)
	if err != nil {
		t.Fatalf("QUIC OpenUDP: %v", err)
	}
	defer assoc.Close()

	for _, sz := range []int{64, 2600} {
		msg := make([]byte, sz)
		_, _ = rand.Read(msg)
		if err := assoc.Send(udpEcho.LocalAddr().String(), msg); err != nil {
			t.Fatalf("QUIC UDP send (%dB): %v", sz, err)
		}
		buf := make([]byte, 4096)
		n, src, err := assoc.Receive(buf)
		if err != nil {
			t.Fatalf("QUIC UDP recv (%dB): %v", sz, err)
		}
		if !bytes.Equal(buf[:n], msg) {
			t.Fatalf("QUIC UDP mismatch (%dB): got %d", sz, n)
		}
		if src.Port() != uint16(udpEcho.LocalAddr().(*net.UDPAddr).Port) {
			t.Fatalf("QUIC UDP src = %v", src)
		}
	}

	// 3. 普通 HTTP/3 GET 请求（非 /auth）应走伪装回落而非返回 233
	rawConn, err := quic.DialAddr(ctx, ln.Addr().String(), &tls.Config{
		ServerName:         "127.0.0.1",
		NextProtos:         []string{"h3"},
		InsecureSkipVerify: true,
	}, protocol.DefaultQUICConfig())
	if err != nil {
		t.Fatalf("raw QUIC dial: %v", err)
	}
	defer rawConn.CloseWithError(0, "")

	h3cc := (&http3.Transport{EnableDatagrams: false}).NewClientConn(rawConn)
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://127.0.0.1/", nil)
	resp, err := h3cc.RoundTrip(req)
	if err != nil {
		t.Fatalf("fallback GET failed: %v", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil || resp.StatusCode != http.StatusTeapot || string(body) != "camo-site" {
		t.Fatalf("回落响应错误 status=%d body=%q err=%v", resp.StatusCode, body, err)
	}

	// 4. POST /auth 缺少或携带错误 MIO-Auth 时也必须回落至伪装站
	for _, tc := range []struct {
		name string
		auth string
	}{
		{name: "missing", auth: ""},
		{name: "wrong", auth: "invalid-token"},
	} {
		authReq, _ := http.NewRequestWithContext(ctx, http.MethodPost, "https://127.0.0.1"+protocol.AuthPath, nil)
		authReq.Host = "127.0.0.1"
		authReq.Header.Set(protocol.HeaderCCRX, "0")
		authReq.Header.Set(protocol.HeaderPadding, protocol.RandomAuthPadding())
		if tc.auth != "" {
			authReq.Header.Set(protocol.HeaderAuth, tc.auth)
		}
		authResp, err := h3cc.RoundTrip(authReq)
		if err != nil {
			t.Fatalf("unauthenticated /auth (%s) failed: %v", tc.name, err)
		}
		authBody, err := io.ReadAll(authResp.Body)
		_ = authResp.Body.Close()
		if err != nil || authResp.StatusCode != http.StatusTeapot || string(authBody) != "camo-site" {
			t.Fatalf("unauthenticated /auth (%s) expected fallback, got status=%d body=%q err=%v", tc.name, authResp.StatusCode, authBody, err)
		}
	}
	if leakedHeader != "" {
		t.Fatalf("回落反代向伪装站泄漏了内部请求头 %q", leakedHeader)
	}
}

func BenchmarkQUICDatagramCodec(b *testing.B) {
	payload := make([]byte, 1000)
	dst := make([]byte, 1200)
	d := protocol.QUICDatagram{
		SessionID: 1,
		PacketID:  2,
		FragID:    0,
		FragCount: 1,
		Addr:      "127.0.0.1:5353",
		Payload:   payload,
	}
	b.SetBytes(int64(len(payload)))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		n, err := protocol.EncodeDatagram(dst, d)
		if err != nil {
			b.Fatal(err)
		}
		if _, err := protocol.DecodeDatagram(dst[:n]); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkQUICDatagramZeroAlloc(b *testing.B) {
	payload := make([]byte, 1000)
	addr := []byte("127.0.0.1:5353")
	var last []byte
	send := func(p []byte) error {
		last = p
		return nil
	}
	b.SetBytes(int64(len(payload)))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if err := protocol.SendFragmentedDatagramBytes(send, 1, uint16(i), addr, payload, 1200); err != nil {
			b.Fatal(err)
		}
		if _, err := protocol.DecodeDatagramRaw(last); err != nil {
			b.Fatal(err)
		}
	}
}

func TestQUICListenerFailure(t *testing.T) {
	conf, err := protocol.QUICServerTLS(base64.RawURLEncoding.EncodeToString(make([]byte, 32)), "localhost")
	if err != nil {
		t.Fatal(err)
	}
	ln, err := quic.ListenAddr("127.0.0.1:0", conf, protocol.DefaultQUICConfig())
	if err != nil {
		t.Fatal(err)
	}
	if err := ln.Close(); err != nil {
		t.Fatal(err)
	}
	certHash, err := protocol.QUICServerCertHash(conf)
	if err != nil {
		t.Fatal(err)
	}
	err = server.ServeQUIC(t.Context(), ln, "localhost", "localhost:443", base64.RawURLEncoding.EncodeToString(make([]byte, 32)), certHash, nil)
	if err == nil || errors.Is(err, context.Canceled) {
		t.Fatalf("监听失败被覆盖 %v", err)
	}
}

func TestQUICIPv6DestAuth(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	privStr := base64.RawURLEncoding.EncodeToString(priv.Seed())
	pubStr := base64.RawURLEncoding.EncodeToString(pub)

	tlsConf, err := protocol.QUICServerTLS(privStr, "::1")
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

	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() {
		done <- server.ServeQUIC(ctx, ln, "::1", "127.0.0.1:1", privStr, certHash, nil)
	}()

	sess, err := protocol.DialQUIC(ctx, ln.Addr().String(), "::1", pubStr, 0)
	if err != nil {
		t.Fatalf("裸 IPv6 dest DialQUIC 失败: %v", err)
	}
	_ = sess.Close()
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatalf("ServeQUIC 返回异常: %v", err)
	}
}

type blockingUDPDialer struct {
	called chan struct{}
}

func (blockingUDPDialer) DialTCP(ctx context.Context, addr string) (net.Conn, error) {
	return (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, "tcp", addr)
}

func (d blockingUDPDialer) ListenUDP(ctx context.Context) (*net.UDPConn, error) {
	select {
	case d.called <- struct{}{}:
	default:
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return net.ListenUDP("udp", nil)
}

// 回归测试：QUIC 连接关闭时若仍有异步 UDP 域名解析在进行，ServeQUIC 必须迅速退出，不得新建泄漏的 60 秒 UDP 读协程。
func TestQUICDatagramCloseDuringAsyncDNS(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	privStr := base64.RawURLEncoding.EncodeToString(priv.Seed())
	pubStr := base64.RawURLEncoding.EncodeToString(pub)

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

	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	dialer := blockingUDPDialer{called: make(chan struct{}, 16)}
	done := make(chan error, 1)
	go func() {
		done <- server.ServeQUIC(ctx, ln, "localhost", "127.0.0.1:1", privStr, certHash, dialer)
	}()

	sess, err := protocol.DialQUIC(ctx, ln.Addr().String(), "localhost", pubStr, 0)
	if err != nil {
		t.Fatal(err)
	}
	assoc, err := sess.OpenUDP(ctx)
	if err != nil {
		t.Fatal(err)
	}
	// 发送指向 localhost 域名的包触发服务端异步 DNS，并发送非法端口 0 包验证被忽略。
	_ = assoc.Send("127.0.0.1:0", []byte("zero-port"))
	for range 8 {
		_ = assoc.Send("localhost:53", []byte("dns-race"))
	}
	_ = assoc.Close()
	_ = sess.Close()
	cancel()

	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("ServeQUIC 返回异常: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("ServeQUIC 关闭卡死（可能泄漏了未关闭的 UDP 读协程）")
	}
}

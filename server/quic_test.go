package server_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/apernet/quic-go"
	"github.com/apernet/quic-go/http3"

	"github.com/orgmio/mio/protocol"
	"github.com/orgmio/mio/server"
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
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	privStr := base64.RawURLEncoding.EncodeToString(priv.Seed())
	pubStr := base64.RawURLEncoding.EncodeToString(pub)

	// 伪装站（本地 HTTPS 服务）
	camo := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusTeapot)
		_, _ = w.Write([]byte("camo-site"))
	}))
	defer camo.Close()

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

	tlsConf, err := protocol.QUICServerTLS(privStr, "example.com")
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

	go func() {
		_ = server.ServeQUIC(ctx, ln, "example.com", camo.Listener.Addr().String(), nil)
	}()

	// 1. 错误公钥必须被 TLS 校验拒绝
	otherPub, _, _ := ed25519.GenerateKey(rand.Reader)
	wrongPubStr := base64.RawURLEncoding.EncodeToString(otherPub)
	dialCtx, dialCancel := context.WithTimeout(ctx, 3*time.Second)
	if _, err := protocol.DialQUIC(dialCtx, ln.Addr().String(), "example.com", wrongPubStr, 0); err == nil {
		t.Fatal("expected mismatched public key to fail QUIC handshake")
	}
	dialCancel()

	// 2. 正确公钥认证通过，测试 TCP 原生双向流与超 MTU UDP Datagram 分片转发
	sess, err := protocol.DialQUIC(ctx, ln.Addr().String(), "example.com", pubStr, 0)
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
		ServerName:         "example.com",
		NextProtos:         []string{"h3"},
		InsecureSkipVerify: true,
	}, protocol.DefaultQUICConfig())
	if err != nil {
		t.Fatalf("raw QUIC dial: %v", err)
	}
	defer rawConn.CloseWithError(0, "")

	h3cc := (&http3.Transport{EnableDatagrams: false}).NewClientConn(rawConn)
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://example.com/", nil)
	resp, err := h3cc.RoundTrip(req)
	if err != nil {
		t.Fatalf("fallback GET failed: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode == protocol.AuthStatus {
		t.Fatalf("ordinary HTTP/3 GET must not return auth status %d", protocol.AuthStatus)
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

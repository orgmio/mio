package protocol

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"io"
	"log"
	"math/big"
	"net"
	"os"
	"os/exec"
	"testing"
	"time"
)

// 在回环连接上由测试站点直接完成 TLS，记录双方的握手字节供 Session 判定。
type testSite struct {
	net.Conn
	up, down bytes.Buffer
}

func (s *testSite) Read(p []byte) (int, error) {
	return io.TeeReader(s.Conn, &s.up).Read(p)
}

func (s *testSite) Write(p []byte) (int, error) {
	return io.MultiWriter(s.Conn, &s.down).Write(p)
}

func TestDial(t *testing.T) {
	// 测试根证书只在子进程生效，避免改变其他测试的系统信任库。
	if os.Getenv("MIO_TEST_ROOTS") != "1" {
		cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestDial$", "-test.timeout=20s")
		cmd.Env = append(os.Environ(), "MIO_TEST_ROOTS=1", "GODEBUG="+os.Getenv("GODEBUG")+",x509usefallbackroots=1")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("回环握手失败 %v\n%s", err, out)
		}
		return
	}
	var logs bytes.Buffer
	defer log.SetOutput(log.Writer())
	log.SetOutput(&logs)
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	requireOK(t, err)
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		IPAddresses:  []net.IP{net.IPv4(127, 0, 0, 1)},
		NotBefore:    now.Add(-time.Minute),
		NotAfter:     now.Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &priv.PublicKey, priv)
	requireOK(t, err)
	cert, err := x509.ParseCertificate(der)
	requireOK(t, err)
	config := &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: priv}}}
	roots := x509.NewCertPool()
	roots.AddCert(cert)
	x509.SetFallbackRoots(roots)
	for _, bad := range []bool{false, true} {
		name := "success"
		if bad {
			name = "bad-signature"
		}
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			l, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
			requireOK(t, err)
			defer l.Close()
			deadline, _ := ctx.Deadline()
			requireOK(t, l.SetDeadline(deadline))
			var peer *Conn
			server := testServer(t, func(_ context.Context, c *Conn) error {
				peer = c
				_, err := c.reader.ReadByte()
				if errors.Is(err, io.EOF) {
					return nil
				}
				if err != nil {
					return err
				}
				return errors.New("客户端意外发送了业务数据")
			})
			client, err := NewClient(base64.RawURLEncoding.EncodeToString(server.pub))
			requireOK(t, err)
			type result struct {
				conn *Conn
				err  error
			}
			done := make(chan result, 1)
			go func() {
				c, err := client.Dial(ctx, l.Addr().String(), "127.0.0.1")
				if c != nil {
					err = errors.Join(err, c.Close())
				}
				done <- result{c, err}
			}()
			tcp, err := l.AcceptTCP()
			requireOK(t, err)
			defer tcp.Close()
			requireOK(t, tcp.SetDeadline(deadline))
			wire := &testSite{Conn: tcp}
			requireOK(t, tls.Server(wire, config).HandshakeContext(ctx))
			s := server.Session()
			if s.Observe(wire.down.Bytes()) {
				t.Fatal("未观察到 ServerHello")
			}
			r := bufio.NewReaderSize(io.MultiReader(&wire.up, tcp), 32<<10)
			for {
				n, take, err := s.Inspect(r)
				requireOK(t, err)
				if n == 0 {
					t.Fatal("握手意外回落")
				}
				_, err = r.Discard(n)
				requireOK(t, err)
				if take {
					break
				}
			}
			if bad {
				k, err := boot(server.pub, saltFor(s.up.random(), s.down.random()))
				requireOK(t, err)
				resp, err := openSwitch(k, 1, s.response)
				requireOK(t, err)
				resp[ephEnd] ^= 1
				s.response = sealSwitch(k, 1, resp)
			}
			requireOK(t, s.Handle(ctx, tcp, r))
			res := <-done
			for _, secret := range [][]byte{server.private.Seed(), server.private, wire.down.Bytes(), s.up.prefix[:], s.down.prefix[:]} {
				if bytes.Contains(logs.Bytes(), secret) || bytes.Contains(logs.Bytes(), []byte(base64.RawURLEncoding.EncodeToString(secret))) {
					t.Fatal("日志包含密钥或原始握手数据")
				}
			}
			if bad {
				if res.conn != nil || res.err == nil || res.err.Error() != "invalid MIO server signature" {
					t.Fatalf("签名错误时返回 %v", res.err)
				}
				return
			}
			requireOK(t, res.err)
			if peer == nil || res.conn == nil || peer.rx.iv != res.conn.tx.iv || peer.tx.iv != res.conn.rx.iv {
				t.Fatal("收发方向不匹配")
			}
			if s.keys != (keys{}) || s.response != nil {
				t.Fatal("接管后仍保留握手状态")
			}
		})
	}
}

func TestReadResponseRejectsRecordFlood(t *testing.T) {
	var raw bytes.Buffer
	rec := append([]byte{0x17, 0x03, 0x03, 0x00, 0x20}, bytes.Repeat([]byte{0xaa}, 32)...)
	for range maxPostHandshakeRecords + 2 {
		raw.Write(rec)
	}
	var salt [64]byte
	pub := make([]byte, 32)
	k, err := boot(pub, salt)
	requireOK(t, err)
	_, err = readResponse(bufio.NewReaderSize(&raw, 32<<10), k)
	if err == nil || !bytes.Contains([]byte(err.Error()), []byte("too many")) {
		t.Fatalf("期望拒绝超限握手后记录，实际为 %v", err)
	}
}

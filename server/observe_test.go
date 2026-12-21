package server

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http/httptest"
	"testing"
	"time"
)

type observedSession struct {
	testSession
	data []byte
}

func (s *observedSession) Observe(p []byte) bool {
	s.data = append(s.data, p...)
	return len(s.data) < 5
}

func (s *observedSession) Handle(ctx context.Context, c *net.TCPConn, r *bufio.Reader) error {
	if _, err := c.Write(s.data); err != nil {
		return err
	}
	return s.testSession.Handle(ctx, c, r)
}

func TestObserve(t *testing.T) {
	dest := listen(t)
	addr, stop := startListener(t, dest, func() Session { return &observedSession{} })
	app, site := connect(t, addr, dest)
	_, err := app.Write([]byte("a"))
	must(t, err)
	read(t, site, "a")
	for _, part := range []string{"he", "llo", "tail"} {
		_, err = site.Write([]byte(part))
		must(t, err)
		read(t, app, part)
	}
	_, err = app.Write([]byte("+data"))
	must(t, err)
	eof(t, site)
	read(t, app, "hellodata")
	stop()
	eof(t, app)
}

type passSession struct {
	testSession
	seen chan struct{}
}

func (s *passSession) Inspect(r *bufio.Reader) (int, bool, error) {
	_, err := r.Peek(1)
	return 0, false, err
}

func (s *passSession) Observe([]byte) bool {
	select {
	case s.seen <- struct{}{}:
	default:
	}
	return true
}

func TestObservePass(t *testing.T) {
	dest := listen(t)
	seen := make(chan struct{}, 1)
	addr, stop := startListener(t, dest, func() Session { return &passSession{seen: seen} })
	app, site := connect(t, addr, dest)
	_, err := app.Write([]byte("pass"))
	must(t, err)
	read(t, site, "pass")
	_, err = site.Write([]byte("plain"))
	must(t, err)
	read(t, app, "plain")
	stop()
	select {
	case <-seen:
		t.Fatal("永久透传后仍观察下行")
	default:
	}
}

func TestObserveCancel(t *testing.T) {
	dest := listen(t)
	addr, stop := startListener(t, dest, func() Session { return &observedSession{} })
	app, site := connect(t, addr, dest)
	_, err := site.Write([]byte("he"))
	must(t, err)
	read(t, app, "he")
	stop()
	eof(t, app)
	eof(t, site)
}

func BenchmarkObserve(b *testing.B) {
	for _, name := range []string{"first", "download"} {
		b.Run(name, func(b *testing.B) {
			dest := listen(b)
			addr, _ := startListener(b, dest, func() Session { return &observedSession{} })
			open := func() (*net.TCPConn, *net.TCPConn) {
				app, err := net.DialTCP("tcp4", nil, addr)
				must(b, err)
				must(b, app.SetDeadline(time.Now().Add(15*time.Second)))
				site := accept(b, dest)
				_, err = site.Write([]byte("hello"))
				must(b, err)
				read(b, app, "hello")
				return app, site
			}
			closePair := func(app, site *net.TCPConn) {
				must(b, site.CloseWrite())
				eof(b, app)
				must(b, app.CloseWrite())
				eof(b, site)
				must(b, errors.Join(app.Close(), site.Close()))
			}
			if name == "first" {
				for b.Loop() {
					closePair(open())
				}
				return
			}
			app, site := open()
			data := make([]byte, 32<<10)
			buf := make([]byte, len(data))
			b.SetBytes(int64(len(data)))
			for b.Loop() {
				if _, err := site.Write(data); err != nil {
					b.Fatal(err)
				}
				if _, err := io.ReadFull(app, buf); err != nil {
					b.Fatal(err)
				}
			}
			closePair(app, site)
		})
	}
}

type helloSession struct {
	testSession
	hello []byte
}

func (s *helloSession) Inspect(r *bufio.Reader) (int, bool, error) {
	_, err := r.Peek(1)
	return r.Buffered(), false, err
}

func (s *helloSession) Observe(p []byte) bool {
	s.hello = append(s.hello, p...)
	return len(s.hello) < 43
}

func TestObserveTLS(t *testing.T) {
	target := httptest.NewTLSServer(nil)
	defer target.Close()
	app, client := pair(t)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	s := &helloSession{}
	done := make(chan error, 1)
	go func() { done <- handle(ctx, client, target.Listener.Addr().String(), func() Session { return s }) }()
	roots := x509.NewCertPool()
	roots.AddCert(target.Certificate())
	conn := tls.Client(app, &tls.Config{RootCAs: roots, ServerName: "127.0.0.1", MinVersion: tls.VersionTLS13})
	must(t, conn.Handshake())
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatalf("取消转发返回 %v", err)
	}
	// 本地 TLS 服务端的首条记录应包含 ServerHello 及完整随机数。
	if len(s.hello) < 43 || s.hello[0] != 22 || s.hello[5] != 2 {
		t.Fatal("下行未观察到 ServerHello")
	}
}

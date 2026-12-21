package server

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"syscall"
	"testing"
	"time"
)

func startListener(t testing.TB, dest *net.TCPListener, newSession func() Session) (*net.TCPAddr, func()) {
	t.Helper()
	l, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	must(t, err)
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() {
		err = serve(ctx, l, dest.Addr().String(), newSession)
		close(done)
	}()
	stop := func() {
		t.Helper()
		cancel()
		select {
		case <-done:
			if !errors.Is(err, context.Canceled) {
				t.Errorf("取消监听时返回 %v", err)
			}
		case <-time.After(3 * time.Second):
			t.Fatal("监听器未退出")
		}
	}
	t.Cleanup(stop)
	return l.Addr().(*net.TCPAddr), stop
}

func connect(t *testing.T, addr *net.TCPAddr, dest *net.TCPListener) (*net.TCPConn, *net.TCPConn) {
	t.Helper()
	app, err := net.DialTCP("tcp4", nil, addr)
	must(t, err)
	t.Cleanup(func() { must(t, app.Close()) })
	must(t, app.SetDeadline(time.Now().Add(5*time.Second)))
	site := accept(t, dest)
	t.Cleanup(func() { must(t, site.Close()) })
	return app, site
}

func TestListen(t *testing.T) {
	dest := listen(t)
	addr, stop := startListener(t, dest, nil)
	first, a := connect(t, addr, dest)
	second, b := connect(t, addr, dest)
	_, err := second.Write([]byte("request"))
	must(t, err)
	must(t, second.CloseWrite())
	read(t, b, "request")
	eof(t, b)
	_, err = b.Write([]byte("reply"))
	must(t, err)
	must(t, b.CloseWrite())
	read(t, second, "reply")
	eof(t, second)

	_, err = a.Write([]byte("still open"))
	must(t, err)
	read(t, first, "still open")
	stop()
	eof(t, first)
	eof(t, a)
	l, err := net.ListenTCP("tcp4", addr)
	must(t, err)
	must(t, l.Close())
}

func TestListenErrors(t *testing.T) {
	addr := listen(t).Addr().String()
	if err := Listen(t.Context(), addr, addr, nil); !errors.Is(err, syscall.EADDRINUSE) {
		t.Fatalf("端口冲突时返回 %v", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := Listen(ctx, addr, addr, nil); !errors.Is(err, context.Canceled) {
		t.Fatalf("启动前取消时返回 %v", err)
	}
	var bad *net.AddrError
	if err := Listen(t.Context(), addr, "missing-port", nil); !errors.As(err, &bad) {
		t.Fatalf("目标缺少端口时返回 %v", err)
	}
}

type testSession struct {
	seen bool
}

func (s *testSession) Inspect(r *bufio.Reader) (int, bool, error) {
	if !s.seen {
		p, err := r.Peek(1)
		if err != nil {
			return 0, false, err
		}
		s.seen = true
		if p[0] == '!' {
			return 0, false, errors.New("inspection failed")
		}
		return 1, false, nil
	}
	_, err := r.Peek(5)
	return 1, true, err
}

func (s *testSession) Handle(ctx context.Context, client *net.TCPConn, r *bufio.Reader) error {
	_, err := io.CopyN(client, r, 4)
	if err != nil {
		return err
	}
	_, err = r.ReadByte()
	if errors.Is(err, io.EOF) {
		return nil
	}
	return err
}

func TestListenSession(t *testing.T) {
	dest := listen(t)
	addr, stop := startListener(t, dest, func() Session { return &testSession{} })
	bad, site := connect(t, addr, dest)
	_, err := bad.Write([]byte("!"))
	must(t, err)
	eof(t, bad)
	eof(t, site)

	first, a := connect(t, addr, dest)
	_, err = first.Write([]byte("a"))
	must(t, err)
	read(t, a, "a")
	second, b := connect(t, addr, dest)
	_, err = second.Write([]byte("b+data"))
	must(t, err)
	read(t, b, "b")
	eof(t, b)
	read(t, second, "data")
	must(t, second.CloseWrite())
	eof(t, second)

	_, err = first.Write([]byte("+more"))
	must(t, err)
	eof(t, a)
	read(t, first, "more")
	stop()
	eof(t, first)
}

func BenchmarkListen(b *testing.B) {
	dest := listen(b)
	addr, _ := startListener(b, dest, nil)
	buf := []byte{1}
	for b.Loop() {
		app, err := net.DialTCP("tcp4", nil, addr)
		must(b, err)
		site := accept(b, dest)
		must(b, app.SetDeadline(time.Now().Add(5*time.Second)))
		_, err = app.Write(buf)
		must(b, err)
		_, err = io.ReadFull(site, buf)
		must(b, err)
		_, err = site.Write(buf)
		must(b, err)
		_, err = io.ReadFull(app, buf)
		must(b, err)
		// 由站点先发 FIN，让 TIME_WAIT 留在监听端，避免连续拨号耗尽临时端口。
		must(b, site.CloseWrite())
		eof(b, app)
		must(b, app.CloseWrite())
		eof(b, site)
		must(b, errors.Join(app.Close(), site.Close()))
	}
}

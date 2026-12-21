package server

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"syscall"
	"testing"
	"time"
)

func must(t testing.TB, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func listen(t testing.TB) *net.TCPListener {
	t.Helper()
	l, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	must(t, err)
	t.Cleanup(func() { must(t, l.Close()) })
	must(t, l.SetDeadline(time.Now().Add(5*time.Second)))
	return l
}

func accept(t testing.TB, l *net.TCPListener) *net.TCPConn {
	t.Helper()
	c, err := l.AcceptTCP()
	must(t, err)
	must(t, c.SetDeadline(time.Now().Add(15*time.Second)))
	return c
}

func pair(t testing.TB) (*net.TCPConn, *net.TCPConn) {
	t.Helper()
	l := listen(t)
	c, err := net.DialTCP("tcp4", nil, l.Addr().(*net.TCPAddr))
	must(t, err)
	t.Cleanup(func() {
		if err := c.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
			t.Error(err)
		}
	})
	must(t, c.SetDeadline(time.Now().Add(15*time.Second)))
	return c, accept(t, l)
}

type result struct {
	next *bufio.Reader
	err  error
}

func start(t testing.TB, ctx context.Context, inspect Inspect) (*net.TCPConn, *net.TCPConn, *net.TCPConn, <-chan result) {
	t.Helper()
	app, client := pair(t)
	dest := listen(t)
	done := make(chan result, 1)
	go func() {
		r, err := Forward(ctx, client, dest.Addr().String(), inspect)
		done <- result{r, err}
	}()
	site := accept(t, dest)
	t.Cleanup(func() { must(t, site.Close()) })
	return app, client, site, done
}

func wait(t testing.TB, done <-chan result) result {
	t.Helper()
	select {
	case r := <-done:
		return r
	case <-time.After(3 * time.Second):
		t.Fatal("转发协程未退出")
		return result{}
	}
}

func read(t testing.TB, r io.Reader, want string) {
	t.Helper()
	buf := make([]byte, len(want))
	_, err := io.ReadFull(r, buf)
	must(t, err)
	if string(buf) != want {
		t.Fatalf("收到 %q，预期 %q", buf, want)
	}
}

func eof(t testing.TB, r io.Reader) {
	t.Helper()
	var b [1]byte
	if n, err := r.Read(b[:]); n != 0 || !errors.Is(err, io.EOF) {
		t.Fatalf("预期 EOF，实际 n=%d err=%v", n, err)
	}
}

func TestForward(t *testing.T) {
	for _, reverse := range []bool{false, true} {
		app, _, site, done := start(t, t.Context(), nil)
		if reverse {
			app, site = site, app
		}
		_, err := app.Write([]byte("request"))
		must(t, err)
		must(t, app.CloseWrite())
		read(t, site, "request")
		eof(t, site)
		_, err = site.Write([]byte("reply"))
		must(t, err)
		must(t, site.CloseWrite())
		read(t, app, "reply")
		eof(t, app)
		must(t, wait(t, done).err)
	}
}

func TestTakeover(t *testing.T) {
	partial := make(chan struct{})
	inspect := func(r *bufio.Reader) (int, bool, error) {
		p, err := r.Peek(2)
		if err != nil || string(p) != "go" {
			return 2, false, err
		}
		close(partial)
		// 强制预读握手后的五个字节。
		_, err = r.Peek(9)
		return 4, true, err
	}
	app, client, site, done := start(t, t.Context(), inspect)
	_, err := app.Write([]byte("okgo"))
	must(t, err)
	read(t, site, "ok")
	select {
	case <-partial:
	case <-time.After(3 * time.Second):
		t.Fatal("未收到握手前缀")
	}
	_, err = site.Write([]byte("response"))
	must(t, err)
	read(t, app, "response")
	_, err = app.Write([]byte("!!first"))
	must(t, err)
	res := wait(t, done)
	must(t, res.err)
	if res.next == nil {
		t.Fatal("未接管连接")
	}
	t.Cleanup(func() { must(t, client.Close()) })
	eof(t, site)
	read(t, res.next, "first")
	_, err = app.Write([]byte("second"))
	must(t, err)
	read(t, res.next, "second")
	_, err = client.Write([]byte("ready"))
	must(t, err)
	read(t, app, "ready")
}

func TestPass(t *testing.T) {
	for _, size := range []int{4, 16, 65536} {
		inspect := func(r *bufio.Reader) (int, bool, error) {
			_, err := r.Peek(size)
			return 0, false, err
		}
		app, _, site, done := start(t, t.Context(), inspect)
		_, err := app.Write([]byte("ordinary"))
		must(t, err)
		must(t, app.CloseWrite())
		read(t, site, "ordinary")
		eof(t, site)
		must(t, site.CloseWrite())
		must(t, wait(t, done).err)
	}
}

func TestCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	app, _, site, done := start(t, ctx, func(r *bufio.Reader) (int, bool, error) {
		_, err := r.Peek(5)
		return 5, true, err
	})
	cancel()
	if err := wait(t, done).err; !errors.Is(err, context.Canceled) {
		t.Fatalf("取消连接时返回 %v", err)
	}
	eof(t, app)
	eof(t, site)
}

func TestDialError(t *testing.T) {
	app, client := pair(t)
	next, err := Forward(t.Context(), client, "missing-port", nil)
	var addrErr *net.AddrError
	if next != nil || !errors.As(err, &addrErr) {
		t.Fatalf("应返回目标地址错误，实际为 %v", err)
	}
	eof(t, app)
}

func TestInspectError(t *testing.T) {
	failure := errors.New("inspection failed")
	for _, cause := range []error{failure, nil} {
		app, _, site, done := start(t, t.Context(), func(*bufio.Reader) (int, bool, error) {
			return 1, true, cause
		})
		res := wait(t, done)
		if res.next != nil || res.err == nil || (cause != nil && !errors.Is(res.err, cause)) {
			t.Fatalf("判定异常后应关闭连接，实际为 %v", res.err)
		}
		eof(t, app)
		eof(t, site)
	}
}

func TestReset(t *testing.T) {
	app, _, site, done := start(t, t.Context(), nil)
	_, err := site.Write([]byte("ready"))
	must(t, err)
	read(t, app, "ready")
	must(t, app.SetLinger(0))
	must(t, app.Close())
	if err := wait(t, done).err; !errors.Is(err, syscall.ECONNRESET) {
		t.Fatalf("应报告对端重置，实际为 %v", err)
	}
}

func TestTLS(t *testing.T) {
	target := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, err := io.Copy(w, r.Body); err != nil {
			t.Error(err)
		}
	}))
	defer target.Close()
	app, client := pair(t)
	done := make(chan result, 1)
	go func() {
		r, err := Forward(t.Context(), client, target.Listener.Addr().String(), nil)
		done <- result{r, err}
	}()

	roots := x509.NewCertPool()
	roots.AddCert(target.Certificate())
	conn := tls.Client(app, &tls.Config{RootCAs: roots, ServerName: "127.0.0.1"})
	body := bytes.Repeat([]byte("mio"), 64<<10)
	req, err := http.NewRequest(http.MethodPost, target.URL, bytes.NewReader(body))
	must(t, err)
	req.Close = true
	must(t, req.Write(conn))
	reader := bufio.NewReader(conn)
	resp, err := http.ReadResponse(reader, req)
	must(t, err)
	data, err := io.ReadAll(resp.Body)
	must(t, errors.Join(err, resp.Body.Close()))
	if !bytes.Equal(body, data) {
		t.Fatal("TLS 双向转发内容不一致")
	}
	// 读完 TLS 关闭通知和 TCP FIN，避免 HTTP 客户端提前关连接导致 RST。
	eof(t, reader)
	eof(t, app)
	must(t, app.CloseWrite())
	must(t, wait(t, done).err)
}

func BenchmarkForward(b *testing.B) {
	for _, test := range []struct {
		name    string
		reverse bool
	}{
		{"upload", false},
		{"download", true},
	} {
		b.Run(test.name, func(b *testing.B) {
			src, _, dst, done := start(b, b.Context(), nil)
			if test.reverse {
				src, dst = dst, src
			}
			data := make([]byte, 32<<10)
			buf := make([]byte, len(data))
			b.SetBytes(int64(len(data)))
			for b.Loop() {
				if _, err := src.Write(data); err != nil {
					b.Fatal(err)
				}
				if _, err := io.ReadFull(dst, buf); err != nil {
					b.Fatal(err)
				}
			}
			must(b, src.CloseWrite())
			must(b, dst.CloseWrite())
			must(b, wait(b, done).err)
		})
	}
}

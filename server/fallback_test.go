package server

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"testing"
	"time"

	"github.com/orgmio/mio/v2/protocol"
)

func TestFallback(t *testing.T) {
	for _, tc := range []struct {
		name  string
		cause error
	}{
		{"truncated", io.ErrUnexpectedEOF},
		{"version", protocol.CheckVersion(5)},
		{"invalid", fmt.Errorf("format: %w", protocol.ErrInvalidRequest)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			first := true
			inspect := func(r *bufio.Reader) (int, bool, error) {
				if first {
					first = false
					_, err := r.Peek(2)
					return 2, false, err
				}
				if _, err := r.Peek(3); err != nil {
					return 0, false, err
				}
				return 0, false, tc.cause
			}
			app, _, site, done := start(t, t.Context(), inspect)
			_, err := app.Write([]byte("okbad-tail"))
			must(t, err)
			read(t, site, "okbad-tail")
			_, err = app.Write([]byte("more"))
			must(t, err)
			must(t, app.CloseWrite())
			read(t, site, "more")
			eof(t, site)
			_, err = site.Write([]byte("reply"))
			must(t, err)
			must(t, site.CloseWrite())
			read(t, app, "reply")
			eof(t, app)
			res := wait(t, done)
			if res.next != nil || res.err != nil {
				t.Fatalf("回落失败 %v", res.err)
			}
		})
	}
}

func TestInspectTimeout(t *testing.T) {
	started := time.Now()
	app, _, site, done := start(t, t.Context(), func(r *bufio.Reader) (int, bool, error) {
		_, err := r.Peek(16)
		return 16, true, err
	})
	_, err := app.Write([]byte("partial"))
	must(t, err)
	read(t, site, "partial")
	if time.Since(started) < 10*time.Second {
		t.Fatal("检测窗口提前结束")
	}
	_, err = app.Write([]byte("later"))
	must(t, err)
	read(t, site, "later")
	must(t, app.CloseWrite())
	must(t, site.CloseWrite())
	must(t, wait(t, done).err)
}

func TestFallbackDestClosed(t *testing.T) {
	ready := make(chan struct{})
	resume := make(chan struct{})
	app, client := pair(t)
	dest := listen(t)
	done := make(chan result, 1)
	go func() {
		r, err := Forward(t.Context(), client, dest.Addr().String(), func(r *bufio.Reader) (int, bool, error) {
			if _, err := r.Peek(1); err != nil {
				return 0, false, err
			}
			close(ready)
			select {
			case <-resume:
				return 0, false, protocol.ErrInvalidRequest
			case <-t.Context().Done():
				return 0, false, t.Context().Err()
			}
		})
		done <- result{r, err}
	}()
	site := accept(t, dest)
	_, err := app.Write([]byte("raw"))
	must(t, err)
	select {
	case <-ready:
	case <-time.After(3 * time.Second):
		t.Fatal("未进入检测")
	}
	must(t, site.SetLinger(0))
	must(t, site.Close())
	close(resume)
	res := wait(t, done)
	if res.next != nil || res.err == nil {
		t.Fatal("目标断开后未结束转发")
	}
	eof(t, app)
}

type failedSession struct{ testSession }

func (*failedSession) Handle(context.Context, *net.TCPConn, *bufio.Reader) error {
	return errors.New("session failed")
}

func TestNoFallbackAfterTakeover(t *testing.T) {
	dest := listen(t)
	addr, _ := startListener(t, dest, func() Session { return &failedSession{} })
	app, site := connect(t, addr, dest)
	_, err := app.Write([]byte("a+data"))
	must(t, err)
	read(t, site, "a")
	eof(t, site)
	eof(t, app)
}

func TestFailure(t *testing.T) {
	secret := errors.New("private material")
	for _, tc := range []struct {
		err  error
		want string
	}{
		{secret, "connection failed"},
		{errors.Join(secret, context.DeadlineExceeded), "timeout"},
		{&net.OpError{Op: "write", Err: secret}, "write failed"},
		{&net.OpError{Op: "private material", Err: secret}, "network error"},
	} {
		if got := failure(tc.err); got != tc.want {
			t.Fatalf("错误分类不符合预期 %q", got)
		}
	}
}

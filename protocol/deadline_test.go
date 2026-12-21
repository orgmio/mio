package protocol_test

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"testing"
	"time"
)

func TestH2StreamDeadlines(t *testing.T) {
	pool, dials := startTestH2Pair(t, 1, 0, customDialer{dialTCP: func(context.Context, string) (net.Conn, error) {
		c, peer := net.Pipe()
		go func() { defer peer.Close(); io.Copy(peer, peer) }()
		return c, nil
	}})
	open := func() net.Conn {
		c, err := pool.DialTCP(t.Context(), "localhost:80")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		return c
	}
	c, other := open(), open()
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	echo := func(conn net.Conn) {
		check(conn.SetDeadline(time.Now().Add(2 * time.Second)))
		_, err := conn.Write([]byte("ok"))
		check(err)
		var b [2]byte
		_, err = io.ReadFull(conn, b[:])
		check(err)
		if string(b[:]) != "ok" {
			t.Fatal("回声不匹配")
		}
	}
	pending := make(chan error, 1)
	go func() { _, err := c.Read(make([]byte, 1)); pending <- err }()
	check(c.SetReadDeadline(time.Now().Add(20 * time.Millisecond)))
	select {
	case err := <-pending:
		if !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("读取未按期超时 %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("阻塞读取没有退出")
	}
	check(c.SetWriteDeadline(time.Now().Add(-time.Second)))
	if n, err := c.Write([]byte("late")); n != 0 || !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("过期写入 %d %v", n, err)
	}
	echo(other)
	check(c.SetDeadline(time.Time{}))
	echo(c)
	if dials.Load() != 1 {
		t.Fatal("子流超时导致底层重连")
	}
}

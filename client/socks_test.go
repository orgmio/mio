package client

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"testing"
	"time"

	"github.com/things-go/go-socks5/statute"
)

type testUp struct {
	dial func(context.Context, string) (net.Conn, error)
	open func() (Association, error)
}

func (u testUp) DialTCP(ctx context.Context, addr string) (net.Conn, error) {
	return u.dial(ctx, addr)
}

func (u testUp) OpenUDP(context.Context) (Association, error) {
	return u.open()
}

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
	return l
}

func start(t testing.TB, up testUp, udp bool) string {
	t.Helper()
	srv, err := NewSOCKS(up, udp)
	must(t, err)
	l := listen(t)
	done := make(chan error, 1)
	go func() { done <- srv.Serve(l) }()
	t.Cleanup(func() {
		must(t, l.Close())
		if err := <-done; !errors.Is(err, net.ErrClosed) {
			t.Errorf("Serve: %v", err)
		}
	})
	return l.Addr().String()
}

func dial(t testing.TB, addr string) *net.TCPConn {
	t.Helper()
	c, err := net.DialTimeout("tcp", addr, 3*time.Second)
	must(t, err)
	t.Cleanup(func() {
		if err := c.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
			t.Errorf("Close: %v", err)
		}
	})
	must(t, c.SetDeadline(time.Now().Add(10*time.Second)))
	return c.(*net.TCPConn)
}

func request(t testing.TB, c net.Conn, cmd byte, addr string, extra string) statute.Reply {
	t.Helper()
	dest, err := statute.ParseAddrSpec(addr)
	must(t, err)
	req := statute.Request{Version: 5, Command: cmd, DstAddr: dest}
	data := append([]byte{5, 1, 0}, req.Bytes()...)
	_, err = c.Write(append(data, extra...))
	must(t, err)
	var auth [2]byte
	_, err = io.ReadFull(c, auth[:])
	must(t, err)
	if auth != [2]byte{5, 0} {
		t.Fatalf("认证应答 %v", auth)
	}
	reply, err := statute.ParseReply(c)
	must(t, err)
	return reply
}

func TestConnect(t *testing.T) {
	for _, target := range []string{"site.invalid:443", "192.0.2.1:80", "[2001:db8::1]:443"} {
		t.Run(target, func(t *testing.T) {
			l := listen(t)
			t.Cleanup(func() { must(t, l.Close()) })
			up := testUp{dial: func(ctx context.Context, addr string) (net.Conn, error) {
				if addr != target {
					return nil, errors.New("目标地址被改写")
				}
				return new(net.Dialer).DialContext(ctx, "tcp", l.Addr().String())
			}}
			c := dial(t, start(t, up, false))
			reply := request(t, c, statute.CommandConnect, target, "first")
			if reply.Response != statute.RepSuccess {
				t.Fatalf("CONNECT 应答 %d", reply.Response)
			}
			must(t, c.CloseWrite())
			remote, err := l.AcceptTCP()
			must(t, err)
			t.Cleanup(func() { must(t, remote.Close()) })
			must(t, remote.SetDeadline(time.Now().Add(3*time.Second)))
			data, err := io.ReadAll(remote)
			must(t, err)
			if string(data) != "first" {
				t.Fatalf("首段数据 %q", data)
			}
			_, err = remote.Write([]byte("last"))
			must(t, err)
			must(t, remote.CloseWrite())
			data, err = io.ReadAll(c)
			must(t, err)
			if string(data) != "last" {
				t.Fatalf("半关闭后的回包 %q", data)
			}
		})
	}
}

func TestReject(t *testing.T) {
	if _, err := NewSOCKS(nil, false); err == nil {
		t.Fatal("未提供上游")
	}
	up := testUp{
		dial: func(context.Context, string) (net.Conn, error) { return nil, errors.New("connection refused") },
		open: func() (Association, error) { return nil, errors.New("unavailable") },
	}
	for _, tc := range []struct {
		cmd, want byte
		udp       bool
	}{
		{statute.CommandBind, statute.RepCommandNotSupported, true},
		{statute.CommandAssociate, statute.RepCommandNotSupported, false},
		{statute.CommandAssociate, statute.RepServerFailure, true},
		{statute.CommandConnect, statute.RepConnectionRefused, false},
	} {
		c := dial(t, start(t, up, tc.udp))
		reply := request(t, c, tc.cmd, "site.invalid:443", "")
		if reply.Response != tc.want {
			t.Fatalf("命令 %d 应答 %d，预期 %d", tc.cmd, reply.Response, tc.want)
		}
	}
}

func TestStream(t *testing.T) {
	local, remote := net.Pipe()
	t.Cleanup(func() { must(t, remote.Close()) })
	must(t, remote.SetDeadline(time.Now().Add(3*time.Second)))
	up := testUp{dial: func(context.Context, string) (net.Conn, error) { return local, nil }}
	c := dial(t, start(t, up, true))
	reply := request(t, c, statute.CommandConnect, "example.invalid:80", "data")
	if reply.Response != statute.RepSuccess || reply.BndAddr.String() != "0.0.0.0:0" {
		t.Fatalf("无绑定地址的隧道流应答 %v", reply)
	}
	var buf [4]byte
	_, err := io.ReadFull(remote, buf[:])
	must(t, err)
	if !bytes.Equal(buf[:], []byte("data")) {
		t.Fatal("隧道数据错误")
	}
	must(t, remote.Close())
	if _, err := c.Read(buf[:]); !errors.Is(err, io.EOF) {
		t.Fatalf("上游结束后应收到 EOF，实际为 %v", err)
	}
}

func BenchmarkSOCKSConnect(b *testing.B) {
	up := testUp{dial: func(context.Context, string) (net.Conn, error) {
		c, peer := net.Pipe()
		return c, peer.Close()
	}}
	addr := start(b, up, false)
	for b.Loop() {
		c, err := net.DialTimeout("tcp", addr, 3*time.Second)
		must(b, err)
		reply := request(b, c, statute.CommandConnect, "site.invalid:443", "")
		var end [1]byte
		if _, err := c.Read(end[:]); !errors.Is(err, io.EOF) {
			b.Fatalf("未收到上游 EOF: %v", err)
		}
		must(b, c.Close())
		if reply.Response != statute.RepSuccess {
			b.Fatal(reply.Response)
		}
	}
}

package client

import (
	"bytes"
	"errors"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/things-go/go-socks5/statute"
)

type packet struct {
	addr string
	data []byte
}

type testAssoc struct {
	sent    chan packet
	replies chan packet
	closed  chan struct{}
}

func (a *testAssoc) Send(addr string, data []byte) error {
	if addr == "large.invalid:53" {
		return ErrTooLarge
	}
	select {
	case a.sent <- packet{addr, bytes.Clone(data)}:
		return nil
	case <-a.closed:
		return net.ErrClosed
	}
}

func (a *testAssoc) Receive(buf []byte) (int, netip.AddrPort, error) {
	select {
	case p, ok := <-a.replies:
		if !ok {
			return 0, netip.AddrPort{}, io.EOF
		}
		return copy(buf, p.data), netip.MustParseAddrPort(p.addr), nil
	case <-a.closed:
		return 0, netip.AddrPort{}, net.ErrClosed
	}
}

func (a *testAssoc) Close() error {
	close(a.closed)
	return nil
}

func bindUDP(t testing.TB) *net.UDPConn {
	t.Helper()
	c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	must(t, err)
	t.Cleanup(func() { must(t, c.Close()) })
	must(t, c.SetDeadline(time.Now().Add(10*time.Second)))
	return c
}

func associate(t testing.TB, src string, a Association) (*net.TCPConn, netip.AddrPort) {
	t.Helper()
	up := testUp{open: func() (Association, error) { return a, nil }}
	ctrl := dial(t, start(t, up, true))
	reply := request(t, ctrl, statute.CommandAssociate, src, "")
	if reply.Response != statute.RepSuccess {
		t.Fatalf("UDP ASSOCIATE 应答 %d", reply.Response)
	}
	return ctrl, netip.MustParseAddrPort(reply.BndAddr.String())
}

func datagram(t testing.TB, addr string, data []byte) []byte {
	t.Helper()
	d, err := statute.NewDatagram(addr, data)
	must(t, err)
	return d.Bytes()
}

func send(t testing.TB, c *net.UDPConn, dst netip.AddrPort, data []byte) {
	t.Helper()
	_, err := c.WriteToUDPAddrPort(data, dst)
	must(t, err)
}

func waitClosed(t *testing.T, a *testAssoc) {
	t.Helper()
	select {
	case <-a.closed:
	case <-time.After(2 * time.Second):
		t.Fatal("上游关联未释放")
	}
}

func TestUDP(t *testing.T) {
	for _, fixed := range []bool{false, true} {
		a := &testAssoc{make(chan packet, 8), make(chan packet, 1), make(chan struct{})}
		c, other := bindUDP(t), bindUDP(t)
		source := "0.0.0.0:0"
		if fixed {
			source = c.LocalAddr().String()
		}
		ctrl, dst := associate(t, source, a)
		bad := datagram(t, "bad.invalid:53", []byte("drop"))
		bad[2] = 1
		send(t, other, dst, bad)
		send(t, other, dst, []byte{0, 0, 0, 3, 20})
		bad[2] = 0
		if fixed {
			send(t, other, dst, bad)
		}

		for i, tc := range []struct{ addr, src, payload string }{
			{"site.invalid:53", "192.0.2.10:53", "query"},
			{"site.invalid:53", "192.0.2.11:53", "second"},
			{"site.invalid:54", "192.0.2.10:54", "port"},
			{"[2001:db8::1]:443", "[2001:db8::2]:443", "v6"},
			{"192.0.2.1:123", "192.0.2.1:123", ""},
		} {
			if i > 0 {
				send(t, other, dst, bad)
				frag := datagram(t, tc.addr, []byte("fragment"))
				frag[2] = 1
				send(t, c, dst, frag)
			}
			if i == 3 {
				send(t, c, dst, datagram(t, "large.invalid:53", nil))
			}
			data := []byte(tc.payload)
			send(t, c, dst, datagram(t, tc.addr, data))
			select {
			case p := <-a.sent:
				if p.addr != tc.addr || !bytes.Equal(p.data, data) {
					t.Fatalf("上游收到了错误数据报 %q %q", p.addr, p.data)
				}
			case <-time.After(2 * time.Second):
				t.Fatal("上游未收到数据报")
			}
			if i == 0 {
				a.replies <- packet{tc.src, make([]byte, maxPacket)}
			}
			a.replies <- packet{tc.src, data}
			var buf [128]byte
			n, from, err := c.ReadFromUDPAddrPort(buf[:])
			must(t, err)
			if from != dst || !bytes.Equal(buf[:n], datagram(t, tc.src, data)) {
				t.Fatal("回包来源或内容错误")
			}
		}
		must(t, ctrl.Close())
		waitClosed(t, a)
	}
}

func TestUDPClose(t *testing.T) {
	for _, reason := range []string{"remote", "idle"} {
		t.Run(reason, func(t *testing.T) {
			a := &testAssoc{replies: make(chan packet), closed: make(chan struct{})}
			ctrl, _ := associate(t, "0.0.0.0:0", a)
			start := time.Now()
			if reason == "remote" {
				close(a.replies)
			}
			var b [1]byte
			if _, err := ctrl.Read(b[:]); !errors.Is(err, io.EOF) {
				t.Fatalf("控制连接应正常关闭，实际为 %v", err)
			}
			if reason == "idle" && time.Since(start) < udpIdle-100*time.Millisecond {
				t.Fatal("关联提前关闭")
			}
			waitClosed(t, a)
		})
	}
}

// 回环基准复用单个缓冲区，串行请求应答时上游不额外分配。
type echo struct {
	buf    [1200]byte
	ready  chan struct{}
	closed chan struct{}
}

func (e *echo) Send(_ string, p []byte) error {
	copy(e.buf[:], p)
	select {
	case e.ready <- struct{}{}:
		return nil
	case <-e.closed:
		return net.ErrClosed
	}
}

func (e *echo) Receive(p []byte) (int, netip.AddrPort, error) {
	select {
	case <-e.ready:
		return copy(p, e.buf[:]), netip.MustParseAddrPort("192.0.2.1:443"), nil
	case <-e.closed:
		return 0, netip.AddrPort{}, net.ErrClosed
	}
}

func (e *echo) Close() error {
	close(e.closed)
	return nil
}

func BenchmarkSOCKSUDP(b *testing.B) {
	e := &echo{ready: make(chan struct{}), closed: make(chan struct{})}
	_, dst := associate(b, "0.0.0.0:0", e)
	c := bindUDP(b)
	p := datagram(b, "192.0.2.1:443", make([]byte, 1200))
	var buf [1500]byte
	b.SetBytes(1200)
	for b.Loop() {
		_, err := c.WriteToUDPAddrPort(p, dst)
		if err != nil {
			b.Fatal(err)
		}
		n, _, err := c.ReadFromUDPAddrPort(buf[:])
		if err != nil || !bytes.Equal(buf[:n], p) {
			b.Fatalf("UDP 回包错误 n=%d err=%v", n, err)
		}
	}
}

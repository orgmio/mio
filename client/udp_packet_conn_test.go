package client

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/orgmio/mio/config"
	"github.com/orgmio/mio/protocol"
	"github.com/orgmio/mio/server"
)

type packetTransport struct {
	incoming chan []byte
	outgoing chan []byte
}

func (p *packetTransport) ReceiveDatagram(ctx context.Context) ([]byte, error) {
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case b, ok := <-p.incoming:
		if !ok {
			return nil, io.EOF
		}
		return b, nil
	}
}

func (p *packetTransport) SendDatagram(b []byte) error { p.outgoing <- b; return nil }

type countedConn struct {
	net.Conn
	closes atomic.Int32
}

func (c *countedConn) Close() error { c.closes.Add(1); return c.Conn.Close() }

func newPacketTest(t *testing.T) (*udpPacketConn, *packetTransport) {
	t.Helper()
	tr := &packetTransport{make(chan []byte), make(chan []byte)}
	mux := protocol.NewDatagramMux(tr)
	ctx, cancel := context.WithCancel(t.Context())
	go mux.Run(ctx)
	a, b := net.Pipe()
	id, rx, unreg := mux.Allocate()
	c := &udpPacketConn{stream: &countedConn{Conn: a}, mux: mux, assocID: id, rx: rx, unregister: unreg, closed: make(chan struct{})}
	t.Cleanup(func() { cancel(); c.Close(); b.Close() })
	return c, tr
}

var packetAddr = &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 53}

func TestPacketDeadlines(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c, tr := newPacketTest(t)
		if err := c.SetDeadline(time.Now().Add(-time.Second)); err != nil {
			t.Fatal(err)
		}
		if _, _, err := c.ReadFrom(make([]byte, 4)); !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatal(err)
		}
		if _, err := c.WriteTo([]byte{1}, packetAddr); !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatal(err)
		}
		c.SetReadDeadline(time.Time{})
		result := make(chan error, 1)
		go func() { _, _, err := c.ReadFrom(make([]byte, 4)); result <- err }()
		synctest.Wait()
		c.SetReadDeadline(time.Now().Add(2 * time.Second))
		c.SetReadDeadline(time.Now().Add(time.Second))
		if err := <-result; !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatal(err)
		}
		c.SetReadDeadline(time.Time{})
		tr.incoming <- []byte{0, 0, 0, 1, 1, 192, 0, 2, 1, 0, 53, 42}
		var b [1]byte
		if n, addr, err := c.ReadFrom(b[:]); err != nil || n != 1 || b[0] != 42 || addr.String() != packetAddr.String() {
			t.Fatalf("read %d %v %v", n, addr, err)
		}
		if _, err := c.WriteTo(b[:], packetAddr); !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatal("read reset write deadline", err)
		}
	})
}

func TestPacketBlockedWrite(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c, tr := newPacketTest(t)
		result := make(chan error, 1)
		write := func(b byte) { _, err := c.WriteTo([]byte{b}, packetAddr); result <- err }
		go write(1)
		synctest.Wait()
		c.SetWriteDeadline(time.Now())
		if err := <-result; !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatal(err)
		}
		c.SetWriteDeadline(time.Time{})
		go write(2)
		synctest.Wait()
		for _, want := range []byte{1, 2} {
			b := <-tr.outgoing
			if b[len(b)-1] != want {
				t.Fatal("overwritten packet")
			}
			if want == 1 {
				synctest.Wait()
				select {
				case <-result:
					t.Fatal("second write consumed the timed-out write's result")
				default:
				}
			}
		}
		if err := <-result; err != nil {
			t.Fatal(err)
		}
		go write(3)
		synctest.Wait()
		c.Close()
		if err := <-result; !errors.Is(err, net.ErrClosed) {
			t.Fatal(err)
		}
		<-tr.outgoing
	})
}

func TestPacketShutdown(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c, tr := newPacketTest(t)
		var wg sync.WaitGroup
		for range 8 {
			wg.Go(func() {
				if _, _, err := c.ReadFrom(make([]byte, 1)); !errors.Is(err, net.ErrClosed) {
					t.Errorf("read: %v", err)
				}
			})
		}
		synctest.Wait()
		close(tr.incoming)
		wg.Wait()
		if _, err := c.WriteTo(nil, packetAddr); !errors.Is(err, net.ErrClosed) {
			t.Fatal(err)
		}
		for range 16 {
			wg.Go(func() { c.Close() })
		}
		wg.Wait()
		if n := c.stream.(*countedConn).closes.Load(); n != 1 {
			t.Fatalf("close calls: %d", n)
		}
	})
}

func TestPacketLocalClose(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c, _ := newPacketTest(t)
		c.Close()
		if _, err := c.WriteTo(nil, packetAddr); !errors.Is(err, net.ErrClosed) {
			t.Fatal(err)
		}
		if err := c.SetDeadline(time.Now()); !errors.Is(err, net.ErrClosed) {
			t.Fatal(err)
		}
	})
}

func TestAssociationID(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a, b := net.Pipe()
		defer a.Close()
		defer b.Close()
		go b.Write([]byte{0, 0, 0, 9})
		if id, err := readAssociationID(t.Context(), a); id != 9 || err != nil {
			t.Fatal(id, err)
		}
		ctx, cancel := context.WithCancel(t.Context())
		go cancel()
		if _, err := readAssociationID(ctx, a); !errors.Is(err, context.Canceled) {
			t.Fatal(err)
		}
		x, y := net.Pipe()
		defer x.Close()
		defer y.Close()
		go y.Write([]byte{0, 0})
		if _, err := readAssociationID(t.Context(), x); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatal(err)
		}
	})
}

func TestPacketQUICDisconnect(t *testing.T) {
	listener, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	port := listener.LocalAddr().(*net.UDPAddr).Port
	listener.Close()
	priv, pub, err := protocol.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	key, err := protocol.ParsePublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	const host = "127.0.0.1"
	srv, err := server.New(config.Inbound{Listen: host, ListenPort: port, Dest: host, DestPort: 443, PrivateKey: priv, Transport: config.TransportUDP})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	if err = srv.Start(ctx); err != nil {
		t.Fatal(err)
	}
	served := make(chan error, 1)
	go func() { served <- srv.Serve(ctx) }()
	defer func() {
		cancel()
		select {
		case err := <-served:
			if err != nil {
				t.Error(err)
			}
		case <-time.After(3 * time.Second):
			t.Error("server failed to stop")
		}
	}()
	d := NewDialer(protocol.Peer{Server: host, ServerPort: port, Dest: host, PublicKey: key})
	d.transport = config.TransportUDP
	defer d.Close()
	c, err := d.ListenUDP(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if err = c.SetReadDeadline(time.Now().Add(10 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	if _, _, err = c.ReadFrom(make([]byte, 32)); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatal(err)
	}
	if err = c.SetReadDeadline(time.Time{}); err != nil {
		t.Fatal(err)
	}
	result := make(chan error, 1)
	go func() { _, _, err := c.ReadFrom(make([]byte, 32)); result <- err }()
	d.Close()
	select {
	case err := <-result:
		if !errors.Is(err, net.ErrClosed) {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("dialer shutdown left ReadFrom blocked")
	}
}

func TestPacketTCPFramingTimeout(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a, b := net.Pipe()
		defer b.Close()
		c := &udpPacketConn{stream: a, closed: make(chan struct{})}
		defer c.Close()
		buf := make([]byte, 1)
		if err := c.SetDeadline(time.Now()); err != nil {
			t.Fatal(err)
		}
		if _, _, err := c.ReadFrom(buf); !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatal(err)
		}
		if _, err := c.WriteTo(buf, packetAddr); !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatal(err)
		}
		if err := c.SetDeadline(time.Time{}); err != nil {
			t.Fatal(err)
		}
		go b.Write([]byte{0, 8, 1, 192, 0, 2, 1, 0, 53, 42})
		if n, _, err := c.ReadFrom(buf); err != nil || n != 1 || buf[0] != 42 {
			t.Fatalf("read after timeout: %d %v", n, err)
		}
		// 已读部分长度字段时不能从下一帧重新同步。
		go b.Write([]byte{0})
		if err := c.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
			t.Fatal(err)
		}
		if _, _, err := c.ReadFrom(buf); !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatal(err)
		}
		select {
		case <-c.closed:
		default:
			t.Fatal("partial frame timeout left stream open")
		}
	})
}

type discardDatagrams struct{ packetTransport }

func (*discardDatagrams) SendDatagram([]byte) error { return nil }

func BenchmarkPacketWriteTo(b *testing.B) {
	c := &udpPacketConn{mux: protocol.NewDatagramMux(&discardDatagrams{}), closed: make(chan struct{}), assocID: 1}
	defer close(c.closed)
	p := make([]byte, 1200)
	b.ReportAllocs()
	for b.Loop() {
		if _, err := c.WriteTo(p, packetAddr); err != nil {
			b.Fatal(err)
		}
	}
}

func TestPacketWriteToAllocs(t *testing.T) {
	c := &udpPacketConn{mux: protocol.NewDatagramMux(&discardDatagrams{}), closed: make(chan struct{}), assocID: 1}
	defer close(c.closed)
	p := make([]byte, 1200)
	if got := testing.AllocsPerRun(100, func() {
		if _, err := c.WriteTo(p, packetAddr); err != nil {
			t.Fatal(err)
		}
	}); got != 0 {
		t.Fatalf("allocations per packet: %g", got)
	}
}

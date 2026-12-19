package server

import (
	"bytes"
	"context"
	"net"
	"testing"
	"time"

	"github.com/orgmio/mio/protocol"
)

func TestUDPConcurrentDial(t *testing.T) {
	dest := listenLoopbackUDP(t)
	ctx, cancel := context.WithCancel(context.Background())
	started, release := make(chan struct{}), make(chan struct{})
	replies := make(chan []byte, 1)
	a := udpAssociation{ctx: ctx, targets: make(map[string]*udpTarget)}
	a.dial = func(ctx context.Context, network, target string) (net.Conn, error) {
		if target == "slow.test:53" {
			close(started)
			select {
			case <-release:
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
		return net.DialUDP("udp4", nil, dest.LocalAddr().(*net.UDPAddr))
	}
	a.reply = func(p []byte) error { replies <- bytes.Clone(p[protocol.DatagramPrefix:]); return nil }
	defer func() { cancel(); a.workers.Wait() }()
	var slow bytes.Buffer
	if err := protocol.WriteRequest(&slow, "slow.test:53"); err != nil {
		t.Fatal(err)
	}
	slow.WriteByte(1)
	a.forward(slow.Bytes())
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("dial did not start")
	}
	for i := 2; i <= maxPendingPerTarget+2; i++ {
		slow.Bytes()[slow.Len()-1] = byte(i)
		a.forward(slow.Bytes())
	}
	a.mu.Lock()
	queued := a.queuedBytes
	a.mu.Unlock()
	if queued != maxPendingPerTarget {
		t.Fatalf("queued=%d", queued)
	}
	receive := func(want byte) *net.UDPAddr {
		t.Helper()
		var b [8]byte
		dest.SetReadDeadline(time.Now().Add(2 * time.Second))
		n, addr, err := dest.ReadFromUDP(b[:])
		if err != nil || n != 1 || b[0] != want {
			t.Fatalf("want %d, received %x (%v)", want, b[:n], err)
		}
		return addr
	}
	// 慢域名仍在等待时，另一个目的地应能完成往返。
	a.forward([]byte{1, 192, 0, 2, 1, 0, 53, 99})
	addr := receive(99)
	if _, err := dest.WriteToUDP([]byte("ok"), addr); err != nil {
		t.Fatal(err)
	}
	select {
	case packet := <-replies:
		h, p := protocol.SplitDatagram(packet)
		if protocol.DatagramTarget(h) != dest.LocalAddr().String() || string(p) != "ok" {
			t.Fatal("invalid reply")
		}
	case <-time.After(time.Second):
		t.Fatal("slow target blocked other replies")
	}
	close(release)
	for i := 1; i <= maxPendingPerTarget; i++ {
		receive(byte(i))
	}
	a.forward([]byte{1, 192, 0, 2, 1, 0, 53, 100})
	receive(100)
	cancel()
	a.workers.Wait()
	if len(a.targets) != 0 || a.queuedBytes != 0 {
		t.Fatal("association leaked resources")
	}
}

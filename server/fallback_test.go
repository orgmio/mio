package server

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/orgmio/mio/protocol/quicauth"
)

func TestShortRequestRelay(t *testing.T) {
	c, client := net.Pipe()
	dest, d := net.Pipe()
	defer c.Close()
	defer d.Close()
	done := make(chan struct{})
	go func() { defer close(done); defer client.Close(); new(Server).relay(client, dest) }()
	deadline := time.Now().Add(2 * time.Second)
	c.SetDeadline(deadline)
	d.SetDeadline(deadline)
	for _, pair := range [][2]net.Conn{{c, d}, {d, c}} {
		if _, err := pair[0].Write([]byte("X")); err != nil {
			t.Fatal(err)
		}
		var b [1]byte
		if _, err := io.ReadFull(pair[1], b[:]); err != nil || b[0] != 'X' {
			t.Fatalf("got %q, %v", b, err)
		}
	}
	c.Close()
	d.Close()
	<-done
}

func TestUDPBeforeAndAfterMarker(t *testing.T) {
	dest, sock, client := listenLoopbackUDP(t), listenLoopbackUDP(t), listenLoopbackUDP(t)
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	d := newDemux(sock, key.PublicKey(), dest.LocalAddr().String())
	addr := client.LocalAddr().(*net.UDPAddr).AddrPort()
	defer func() {
		if f := d.flows[addr]; f != nil {
			f.close()
		}
		d.readers.Wait()
	}()
	send := func(data []byte, wantMio bool) {
		t.Helper()
		p := getPacket()
		p.n = copy(p.data[:], data)
		if d.handle(addr, p, time.Now()) {
			if !wantMio {
				t.Fatal("unexpected QUIC packet")
			}
			if got := <-d.virtual.in; got != p {
				t.Fatal("wrong packet in QUIC queue")
			}
			putPacket(p)
			return
		}
		putPacket(p)
		if wantMio {
			t.Fatal("expected QUIC packet")
		}
		var buf [2048]byte
		dest.SetReadDeadline(time.Now().Add(time.Second))
		n, err := dest.Read(buf[:])
		if err != nil || !bytes.Equal(data, buf[:n]) {
			t.Fatalf("dest received %d of %d bytes, err=%v", n, len(data), err)
		}
	}
	bad := buildMarkedInitialPacket(t, [32]byte{})
	send([]byte("probe"), false)
	send(bad, false)
	send(nil, false)
	marker, err := quicauth.NewMarker(key.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	send(buildMarkedInitialPacket(t, marker), true)
	send(bad, true)
	send([]byte("probe"), true)
	send(nil, true)
	if d.relays.Len() != 0 || d.flows[addr].relay != nil {
		t.Fatal("old relay still active")
	}
}

func listenLoopbackUDP(t *testing.T) *net.UDPConn {
	t.Helper()
	c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

func TestUDPRelayFullPacket(t *testing.T) {
	dest, sock, client := listenLoopbackUDP(t), listenLoopbackUDP(t), listenLoopbackUDP(t)
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	d := newDemux(sock, key.PublicKey(), dest.LocalAddr().String())
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); d.run(ctx) }()
	defer func() { cancel(); sock.Close(); <-done }()
	buf := make([]byte, maxUDPPacket)
	for _, size := range []int{0, 1200, 2048, 2049, 4096, 8192, 31} {
		data := make([]byte, size)
		for i := range data {
			data[i] = byte(i % 251)
		}
		if _, err := client.WriteToUDP(data, sock.LocalAddr().(*net.UDPAddr)); err != nil {
			t.Fatal(err)
		}
		dest.SetReadDeadline(time.Now().Add(2 * time.Second))
		n, from, err := dest.ReadFromUDP(buf)
		if err != nil || !bytes.Equal(data, buf[:n]) {
			t.Fatalf("dest got %d/%d: %v", n, size, err)
		}
		if _, err := dest.WriteToUDP(data, from); err != nil {
			t.Fatal(err)
		}
		client.SetReadDeadline(time.Now().Add(2 * time.Second))
		n, err = client.Read(buf)
		if err != nil || !bytes.Equal(data, buf[:n]) {
			t.Fatalf("client got %d/%d: %v", n, size, err)
		}
	}
}

func BenchmarkRelayEviction(b *testing.B) {
	d := demux{flows: make(map[netip.AddrPort]*flow)}
	ip := netip.MustParseAddr("192.0.2.1")
	for i := range 16384 {
		d.flows[netip.AddrPortFrom(ip, uint16(i))] = &flow{}
	}
	for i := range maxUnknownFlows {
		d.newRelayLocked(netip.AddrPortFrom(ip, uint16(16384+i)))
	}
	i := uint16(16384 + maxUnknownFlows)
	for b.Loop() {
		d.mu.Lock()
		d.newRelayLocked(netip.AddrPortFrom(ip, i))
		d.mu.Unlock()
		i++
		if i == 0 {
			i = 16384
		}
	}
}

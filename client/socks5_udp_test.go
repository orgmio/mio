package client

import (
	"errors"
	"net"
	"net/netip"
	"os"
	"sync/atomic"
	"testing"
	"time"
)

func TestForwardSOCKSDatagramsIdleTimeout(t *testing.T) {
	relay, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer relay.Close()

	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	// Use a short deadline to verify timeout error propagation without slowing test suite;
	// verify socksUDPIdleTimeout constant is 5s.
	if socksUDPIdleTimeout != 5*time.Second {
		t.Fatalf("socksUDPIdleTimeout = %v, want 5s", socksUDPIdleTimeout)
	}
	if err := relay.SetReadDeadline(time.Now().Add(50 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}

	var client atomic.Pointer[netip.AddrPort]
	err = forwardSOCKSDatagrams(relay, c1, nil, 0, netip.MustParseAddr("127.0.0.1"), 0, &client)
	if !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("expected deadline exceeded error, got %v", err)
	}
}

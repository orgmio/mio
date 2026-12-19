package client

import (
	"bytes"
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"testing"
	"time"

	"github.com/apernet/quic-go"
	"github.com/orgmio/mio/protocol"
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

	var client socksUDPClient
	err = forwardSOCKSDatagrams(relay, c1, nil, 0, netip.MustParseAddr("127.0.0.1"), 0, &client, 50*time.Millisecond)
	if !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("expected deadline exceeded error, got %v", err)
	}
}

type testUDPSink struct{ packets chan []byte }

func (s *testUDPSink) SendDatagram(p []byte) error {
	if p[len(p)-1] == 0 {
		return &quic.DatagramTooLargeError{}
	}
	s.packets <- bytes.Clone(p)
	return nil
}
func (*testUDPSink) ReceiveDatagram(context.Context) ([]byte, error) { panic("unexpected receive") }

func TestSOCKSActiveQUICAndIdle(t *testing.T) {
	r, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	c, err := net.DialUDP("udp4", nil, r.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	const idle = 200 * time.Millisecond
	sink := &testUDPSink{make(chan []byte, 16)}
	var client socksUDPClient
	done := make(chan error, 1)
	go func() {
		done <- forwardSOCKSDatagrams(r, nil, protocol.NewDatagramMux(sink), 12, netip.MustParseAddr("127.0.0.1"), 0, &client, idle)
	}()
	packet := []byte{0, 0, 0, 1, 1, 2, 3, 4, 0, 53, 0}
	for i := 0; i < 8; i++ {
		packet[len(packet)-1] = byte(i)
		if _, err := c.Write(packet); err != nil {
			t.Fatal(err)
		}
		if i == 0 {
			continue
		} // 过大的单包被丢弃，后续数据仍能通过。
		select {
		case err := <-done:
			t.Fatalf("active association stopped: %v", err)
		case got := <-sink.packets:
			if !bytes.Equal(got, append([]byte{0, 0, 0, 12}, packet[3:]...)) {
				t.Fatalf("unexpected frame %x", got)
			}
		case <-time.After(time.Second):
			t.Fatal("packet not delivered")
		}
		time.Sleep(idle / 4)
	}
	select {
	case err := <-done:
		if !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("idle socket did not expire")
	}
}

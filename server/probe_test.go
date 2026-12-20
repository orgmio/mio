package server

import (
	"io"
	"net"
	"testing"
	"time"

	"github.com/orgmio/mio/protocol"
)

func TestDownloadProbe(t *testing.T) {
	c, s := net.Pipe()
	defer c.Close()
	c.SetDeadline(time.Now().Add(2 * time.Second))
	go new(Server).proxy(t.Context(), s)
	req := protocol.StreamRequest{ProbeDownload: true}
	if err := req.Write(c); err != nil {
		t.Fatal(err)
	}
	if err := protocol.ReadReply(c); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Write([]byte{1}); err != nil {
		t.Fatal(err)
	}
	if n, err := io.Copy(io.Discard, c); err != nil || n != protocol.ProbeSize {
		t.Fatalf("got %d bytes: %v", n, err)
	}
}

func TestUploadProbe(t *testing.T) {
	c, s := net.Pipe()
	defer c.Close()
	c.SetDeadline(time.Now().Add(2 * time.Second))
	go new(Server).proxy(t.Context(), s)
	if err := (protocol.StreamRequest{ProbeDownload: true}).Write(c); err != nil {
		t.Fatal(err)
	}
	if err := protocol.ReadReply(c); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Write([]byte{protocol.ProbeStartUpload}); err != nil {
		t.Fatal(err)
	}
	if err := protocol.ReadReply(c); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Write(make([]byte, protocol.ProbeSize)); err != nil {
		t.Fatal(err)
	}
	if err := protocol.ReadReply(c); err != nil {
		t.Fatal(err)
	}
}

func TestVirtualQueueDrops(t *testing.T) {
	v := newVirtualConn(nil)
	v.in = make(chan *udpPacket, 1)
	if !v.push(&udpPacket{}) || v.push(&udpPacket{}) || v.queueDrops.Load() != 1 {
		t.Fatal("incorrect queue drop accounting")
	}
}

package cubo_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/apernet/quic-go"
	"github.com/apernet/quic-go/congestion"
	"github.com/apernet/quic-go/monotime"
	"github.com/orgmio/mio/v2/protocol"
	"github.com/orgmio/mio/v2/protocol/cubo"
)

type dropConn struct {
	net.PacketConn
	drop atomic.Bool
}

func (c *dropConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	if c.drop.Load() {
		return len(p), nil
	}
	return c.PacketConn.WriteTo(p, addr)
}

type probeSender struct {
	*cubo.Sender
	reduced chan struct{}
}

func (s *probeSender) OnPacketSent(now monotime.Time, flight congestion.ByteCount, pn congestion.PacketNumber, size congestion.ByteCount, tracked bool) {
	s.Sender.OnPacketSent(now, flight, pn, size, tracked)
	if s.InRecovery() && s.GetCongestionWindow() == 4*1250 && s.reduced != nil {
		close(s.reduced)
		s.reduced = nil
	}
}

// 握手完成后丢弃服务端发包，由真实 quic-go 触发探测，不手工调用超时回调。
func TestQUICProbeTimeout(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serverTLS, err := protocol.QUICServerTLS(base64.RawURLEncoding.EncodeToString(priv.Seed()), "localhost")
	if err != nil {
		t.Fatal(err)
	}
	clientTLS, err := protocol.QUICClientTLS(base64.RawURLEncoding.EncodeToString(pub), "localhost")
	if err != nil {
		t.Fatal(err)
	}
	udp, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	socket := &dropConn{PacketConn: udp}
	cfg := &quic.Config{DisablePathMTUDiscovery: true, InitialPacketSize: 1250}
	ln, err := quic.Listen(socket, serverTLS, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	client, err := quic.DialAddr(ctx, ln.Addr().String(), clientTLS, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer client.CloseWithError(0, "")
	server, err := ln.Accept(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer server.CloseWithError(0, "")
	reduced := make(chan struct{})
	server.SetCongestionControl(&probeSender{cubo.NewSender(server.InitialPacketSize()), reduced})
	socket.drop.Store(true)
	defer socket.drop.Store(false)
	str, err := server.OpenStreamSync(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := str.Write([]byte("probe")); err != nil {
		t.Fatal(err)
	}
	select {
	case <-reduced:
	case <-ctx.Done():
		t.Fatal("持续无确认时真实 QUIC 探测未触发窗口收缩")
	}
}

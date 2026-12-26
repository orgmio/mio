package server_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"io"
	"net"
	"testing"
	"time"

	"github.com/apernet/quic-go"

	"github.com/orgmio/mio/v2/protocol"
	"github.com/orgmio/mio/v2/server"
)

func TestQUICStreamShutdown(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	conf, err := protocol.QUICServerTLS(base64.RawURLEncoding.EncodeToString(priv.Seed()), "localhost")
	if err != nil {
		t.Fatal(err)
	}
	ln, err := quic.ListenAddr("127.0.0.1:0", conf, protocol.DefaultQUICConfig())
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	certHash, err := protocol.QUICServerCertHash(conf)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		done <- server.ServeQUIC(ctx, ln, "localhost", "localhost:443", base64.RawURLEncoding.EncodeToString(priv.Seed()), certHash, nil)
	}()
	sess, err := protocol.DialQUIC(ctx, ln.Addr().String(), "localhost", base64.RawURLEncoding.EncodeToString(pub), 0)
	if err != nil {
		t.Fatal(err)
	}
	defer sess.Close()
	open := func(t *testing.T) (net.Conn, *net.TCPConn) {
		t.Helper()
		target, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		defer target.Close()
		deadline := time.Now().Add(2 * time.Second)
		if err := target.SetDeadline(deadline); err != nil {
			t.Fatal(err)
		}
		stream, err := sess.DialTCP(ctx, target.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { stream.Close() })
		peer, err := target.AcceptTCP()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { peer.Close() })
		for _, conn := range []net.Conn{stream, peer} {
			if err := conn.SetDeadline(deadline); err != nil {
				t.Fatal(err)
			}
		}
		return stream, peer
	}
	t.Run("targetFIN", func(t *testing.T) {
		stream, peer := open(t)
		if err := peer.CloseWrite(); err != nil {
			t.Fatal(err)
		}
		if _, err := stream.Read(make([]byte, 1)); err != io.EOF {
			t.Fatalf("未收到正常 FIN %v", err)
		}
		if _, err := stream.Write([]byte("ok")); err != nil {
			t.Fatal(err)
		}
		if err := stream.(interface{ CloseWrite() error }).CloseWrite(); err != nil {
			t.Fatal(err)
		}
		if data, err := io.ReadAll(peer); err != nil || string(data) != "ok" {
			t.Fatalf("目标半关闭后上行中断 %q %v", data, err)
		}
	})
	t.Run("targetReset", func(t *testing.T) {
		stream, peer := open(t)
		if err := peer.SetLinger(0); err != nil {
			t.Fatal(err)
		}
		if err := peer.Close(); err != nil {
			t.Fatal(err)
		}
		var reset *quic.StreamError
		if _, err := stream.Read(make([]byte, 1)); !errors.As(err, &reset) || !reset.Remote {
			t.Fatalf("目标连接重置未传递到 QUIC 流 %v", err)
		}
	})
	t.Run("disconnect", func(t *testing.T) {
		stream, peer := open(t)
		if err := stream.(interface{ CloseWrite() error }).CloseWrite(); err != nil {
			t.Fatal(err)
		}
		if _, err := peer.Read(make([]byte, 1)); err != io.EOF {
			t.Fatalf("目标未收到半关闭 %v", err)
		}
		cancel()
		select {
		case err := <-done:
			if !errors.Is(err, context.Canceled) {
				t.Fatal(err)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("服务端未解除阻塞的目标读取")
		}
	})
}

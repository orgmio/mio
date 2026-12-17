package protocol

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"net"
	"net/http/httptest"
	"testing"
	"time"

	utls "github.com/refraction-networking/utls"

	"github.com/orgmio/mio/internal/tlsrecord"
)

type helloRecorder struct {
	net.Conn
	sent bytes.Buffer
}

func (r *helloRecorder) Write(p []byte) (int, error) {
	r.sent.Write(p)
	return r.Conn.Write(p)
}

func TestGoClientHelloKeyShare(t *testing.T) {
	server := httptest.NewUnstartedServer(nil)
	server.EnableHTTP2 = true
	server.StartTLS()
	defer server.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	raw, err := new(net.Dialer).DialContext(ctx, "tcp", server.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	recorder := &helloRecorder{Conn: raw}

	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	conn := newTLSClient(recorder, &utls.Config{ServerName: "example.com", RootCAs: roots})
	if err := conn.BuildHandshakeState(); err != nil {
		t.Fatal(err)
	}
	keys := conn.HandshakeState.State13.KeyShareKeys
	if keys == nil || keys.Ecdhe == nil {
		t.Fatal("missing ephemeral key")
	}
	if err := conn.HandshakeContext(ctx); err != nil {
		t.Fatal(err)
	}
	if got := conn.ConnectionState().NegotiatedProtocol; got != "h2" {
		t.Fatalf("negotiated ALPN %q, want h2", got)
	}
	if conn.ConnectionState().Version != tls.VersionTLS13 {
		t.Fatal("expected TLS 1.3")
	}
	share, ok := tlsrecord.X25519KeyShare(recorder.sent.Bytes()[5:])
	if !ok || !bytes.Equal(share, keys.Ecdhe.PublicKey().Bytes()) {
		t.Fatal("wire X25519 share differs from authentication key")
	}
	if !bytes.Equal(recorder.sent.Bytes()[11:43], conn.HandshakeState.Hello.Random) || conn.HandshakeState.ServerHello == nil {
		t.Fatal("missing or inconsistent handshake state")
	}
}

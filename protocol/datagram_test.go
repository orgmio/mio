package protocol

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"net/netip"
	"testing"
)

func TestDatagramFraming(t *testing.T) {
	for _, target := range []string{"192.0.2.1:53", "[2001:db8::1]:443", "example.test:5353"} {
		var encoded bytes.Buffer
		if err := WriteRequest(&encoded, target); err != nil {
			t.Fatal(err)
		}
		for i := 0; i < encoded.Len(); i++ {
			if h, _ := SplitDatagram(encoded.Bytes()[:i]); h != nil {
				t.Fatalf("truncated %s accepted at %d", target, i)
			}
		}
		data := append(encoded.Bytes(), 1, 2, 3)
		packet := append(make([]byte, DatagramPrefix), data...)
		var wire bytes.Buffer
		if err := WriteDatagramInPlace(&wire, packet); err != nil {
			t.Fatal(err)
		}
		got, err := ReadDatagram(&wire, make([]byte, MaxDatagramSize))
		if err != nil || !bytes.Equal(data, got) || wire.Len() != 0 {
			t.Fatalf("frame mismatch %x: %v", got, err)
		}
		h, p := SplitDatagram(got)
		if DatagramTarget(h) != target || !bytes.Equal(p, []byte{1, 2, 3}) {
			t.Fatalf("bad target or payload %q %x", DatagramTarget(h), p)
		}
	}
	for _, p := range [][]byte{{3, 0, 1, 2, 3}, {3, 255, 1, 2, 3}, {0, 1, 2, 3, 4}, {4, 1, 2, 3, 4}} {
		if h, _ := SplitDatagram(p); h != nil {
			t.Fatal("invalid header accepted")
		}
	}
}

func BenchmarkDatagramAddrPort(b *testing.B) {
	data := make([]byte, 1200)
	copy(data, []byte{1, 192, 0, 2, 1, 1, 187})
	var addr netip.AddrPort
	for b.Loop() {
		h, _ := SplitDatagram(data)
		addr = DatagramAddrPort(h)
	}
	if !addr.IsValid() {
		b.Fatal("missing address")
	}
}

func BenchmarkAuthMiss(b *testing.B) {
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		b.Fatal(err)
	}
	pub := key.PublicKey().Bytes()
	var v AuthVerifier
	header, body := []byte{23, 3, 3, 0, 87}, make([]byte, 87)
	v.Verify(key, pub, pub, pub, header, body)
	for b.Loop() {
		v.Verify(key, pub, pub, pub, header, body)
	}
}

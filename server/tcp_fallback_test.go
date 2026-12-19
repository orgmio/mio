package server

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"io"
	"net"
	"testing"
	"time"

	"github.com/orgmio/mio/protocol"
)

func TestLateTCPAuth(t *testing.T) {
	testTCPCutover(t, nil, false)
}

func TestTCPReadyAtRecordBoundary(t *testing.T) {
	for _, tc := range []struct {
		name    string
		partial []byte
	}{
		{"complete", nil},
		{"split-header", []byte{23, 3}},
		{"split-body", []byte{23, 3, 3, 0, 128, 1, 2}},
	} {
		t.Run(tc.name, func(t *testing.T) { testTCPCutover(t, tc.partial, true) })
	}
}

func testTCPCutover(t *testing.T, partial []byte, validShare bool) {
	t.Helper()
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	peer, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	client, c := net.Pipe()
	d, dest := net.Pipe()
	defer client.Close()
	defer dest.Close()
	deadline := time.Now().Add(3 * time.Second)
	client.SetDeadline(deadline)
	dest.SetDeadline(deadline)
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer c.Close()
		session, ok := (&Server{key: key}).relay(c, d)
		if ok {
			session.Close()
		}
	}()
	record := func(kind byte, body []byte) []byte {
		h := binary.BigEndian.AppendUint16([]byte{kind, 3, 3}, uint16(len(body)))
		return append(h, body...)
	}
	check := func(from, to net.Conn, data []byte) {
		t.Helper()
		if _, err := from.Write(data); err != nil {
			t.Fatal(err)
		}
		got := make([]byte, len(data))
		if _, err := io.ReadFull(to, got); err != nil || !bytes.Equal(data, got) {
			t.Fatalf("forwarded %x, err=%v", got, err)
		}
	}
	cr, sr := bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32)
	hello := append([]byte{1, 0, 0, 0, 3, 3}, cr...)
	hello = append(hello, 0, 0, 2, 0x13, 1, 1, 0, 0, 42, 0, 51, 0, 38, 0, 36, 0, 29, 0, 32)
	hello = append(hello, peer.PublicKey().Bytes()...)
	hello[3] = byte(len(hello) - 4)
	invalid := record(23, make([]byte, 87))
	check(client, dest, append(invalid, record(22, hello)...))
	check(dest, client, record(22, append([]byte{2, 0, 0, 34, 3, 3}, sr...)))
	check(client, dest, append(bytes.Repeat(invalid, 12), []byte("raw\x16\x17bad")...))

	shared, err := peer.ECDH(key.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	k, err := hkdf.Key(sha256.New, shared, append(cr, sr...), "mio auth "+protocol.KDFVersion(), 32)
	if err != nil {
		t.Fatal(err)
	}
	block, err := aes.NewCipher(k)
	if err != nil {
		t.Fatal(err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatal(err)
	}
	header := []byte{23, 3, 3, 0, 87}
	auth := aead.Seal(nil, make([]byte, 12), make([]byte, 71), header)
	// 模拟真站在握手后发出一条完整记录，随后只发出下一条的开头。
	check(dest, client, record(23, []byte("complete")))
	if len(partial) > 0 {
		if _, err := dest.Write(partial); err != nil {
			t.Fatal(err)
		}
	}
	// 错误份额也不能触发回落。
	shareRecord := invalid
	if validShare {
		x, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		kem, err := mlkem.GenerateKey768()
		if err != nil {
			t.Fatal(err)
		}
		share := append(x.PublicKey().Bytes(), kem.EncapsulationKey().Bytes()...)
		h := binary.BigEndian.AppendUint16([]byte{23, 3, 3}, uint16(len(share)+aead.Overhead()))
		nonce := make([]byte, aead.NonceSize())
		nonce[len(nonce)-1] = 1
		shareRecord = aead.Seal(h, nonce, share, h)
	}
	if _, err := client.Write(append(append(header, auth...), shareRecord...)); err != nil {
		t.Fatal(err)
	}
	if validShare {
		_, recv, err := protocol.DeriveKeys(shared, nil, cr, sr, true)
		if err != nil {
			t.Fatal(err)
		}
		var h [5]byte
		if _, err := io.ReadFull(client, h[:]); err != nil {
			t.Fatal(err)
		}
		body := make([]byte, binary.BigEndian.Uint16(h[3:]))
		if _, err := io.ReadFull(client, body); err != nil {
			t.Fatal(err)
		}
		plain, err := recv.Open(nil, make([]byte, recv.NonceSize()), body, h[:])
		if err != nil {
			t.Fatalf("invalid Ready record after cutover: %v", err)
		}
		if len(plain) < protocol.FrameHeaderSize || plain[0] != protocol.FrameReady || binary.BigEndian.Uint32(plain[1:5]) != 0 {
			t.Fatal("expected Ready on stream 0")
		}
	}
	var b [1]byte
	if n, err := dest.Read(b[:]); n != 0 || err != io.EOF {
		t.Fatalf("dest after auth: n=%d err=%v", n, err)
	}
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("relay stuck")
	}
}

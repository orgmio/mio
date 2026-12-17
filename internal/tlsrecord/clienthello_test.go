package tlsrecord

import (
	"bytes"
	"encoding/binary"
	"testing"
)

func TestX25519KeyShare(t *testing.T) {
	want := bytes.Repeat([]byte{0x42}, 32)
	var exts []byte
	// key_share extension (0x0033)
	var ks []byte
	ks = binary.BigEndian.AppendUint16(ks, groupX25519)
	ks = binary.BigEndian.AppendUint16(ks, 32)
	ks = append(ks, want...)

	var ksBody []byte
	ksBody = binary.BigEndian.AppendUint16(ksBody, uint16(len(ks)))
	ksBody = append(ksBody, ks...)

	exts = binary.BigEndian.AppendUint16(exts, extensionKeyShare)
	exts = binary.BigEndian.AppendUint16(exts, uint16(len(ksBody)))
	exts = append(exts, ksBody...)

	var hello []byte
	hello = append(hello, 0x03, 0x03)          // legacy_version
	hello = append(hello, make([]byte, 32)...) // random
	hello = append(hello, 0)                   // legacy_session_id
	hello = append(hello, 0, 2, 0x13, 0x01)    // cipher_suites
	hello = append(hello, 1, 0)                // compression_methods
	hello = binary.BigEndian.AppendUint16(hello, uint16(len(exts)))
	hello = append(hello, exts...)

	msg := []byte{HandshakeClientHello, byte(len(hello) >> 16), byte(len(hello) >> 8), byte(len(hello))}
	msg = append(msg, hello...)

	got, ok := X25519KeyShare(msg)
	if !ok || !bytes.Equal(got, want) {
		t.Fatalf("X25519KeyShare() = (%x, %v), want (%x, true)", got, ok, want)
	}
}

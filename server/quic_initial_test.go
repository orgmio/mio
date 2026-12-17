package server

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/binary"
	"testing"
)

func TestInitialClientHelloRandomRejectsOversizedSCID(t *testing.T) {
	pkt := make([]byte, 1200)
	pkt[0] = 0xc0
	binary.BigEndian.PutUint32(pkt[1:5], 1) // QUIC v1
	pkt[5] = 8                              // DCID len
	pkt[14] = 21                            // Invalid SCID len > 20 (RFC 9000 §17.2)

	if _, status := initialClientHelloRandom(pkt); status != initialNone {
		t.Fatalf("expected initialNone for SCID len > 20, got %v", status)
	}
}

func TestInitialClientHelloRandomValid(t *testing.T) {
	dcid := []byte{1, 2, 3, 4, 5, 6, 7, 8}
	wantRandom := make([]byte, 32)
	for i := range wantRandom {
		wantRandom[i] = byte(i + 1)
	}

	// Minimal CRYPTO frame carrying ClientHello prefix up to random (38 bytes).
	hello := make([]byte, 38)
	hello[0] = 0x01 // ClientHello
	hello[3] = 34
	hello[4], hello[5] = 0x03, 0x03
	copy(hello[6:38], wantRandom)

	var plain []byte
	plain = append(plain, 0x06, 0x00, byte(len(hello))) // CRYPTO offset=0, len=38
	plain = append(plain, hello...)
	for len(plain) < 1160 {
		plain = append(plain, 0x00) // PADDING
	}

	initialSecret, err := hkdf.Extract(sha256.New, dcid, quicV1Salt)
	if err != nil {
		t.Fatal(err)
	}
	secret := expandLabel(initialSecret, "client in", 32)
	key := expandLabel(secret, "quic key", 16)
	iv := expandLabel(secret, "quic iv", 12)
	hp := expandLabel(secret, "quic hp", 16)

	var hdr []byte
	hdr = append(hdr, 0xc0) // Long header, Initial, 1-byte PN
	hdr = binary.BigEndian.AppendUint32(hdr, 1)
	hdr = append(hdr, byte(len(dcid)))
	hdr = append(hdr, dcid...)
	hdr = append(hdr, 0) // SCID len = 0
	hdr = append(hdr, 0) // Token len = 0

	payloadLen := 1 + len(plain) + 16 // pnLen(1) + plain + tag(16)
	hdr = append(hdr, 0x40|byte(payloadLen>>8), byte(payloadLen))
	pnOffset := len(hdr)
	hdr = append(hdr, 0x00) // PN = 0

	block, _ := aes.NewCipher(key)
	aead, _ := cipher.NewGCM(block)
	sealed := aead.Seal(nil, iv, plain, hdr)

	pkt := append(append([]byte(nil), hdr...), sealed...)
	for len(pkt) < 1200 {
		pkt = append(pkt, 0)
	}

	hpBlock, _ := aes.NewCipher(hp)
	var mask [16]byte
	hpBlock.Encrypt(mask[:], pkt[pnOffset+4:pnOffset+20])
	pkt[0] ^= mask[0] & 0x0f
	pkt[pnOffset] ^= mask[1]

	got, status := initialClientHelloRandom(pkt)
	if status != initialRandom {
		t.Fatalf("status = %v, want initialRandom", status)
	}
	for i := range wantRandom {
		if got[i] != wantRandom[i] {
			t.Fatalf("random mismatch at %d: got %x, want %x", i, got, wantRandom)
		}
	}
}

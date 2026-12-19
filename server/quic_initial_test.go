package server

import (
	"bytes"
	"encoding/binary"
	"testing"
)

func TestInitialClientHelloRandomRejectsOversizedSCID(t *testing.T) {
	pkt := make([]byte, 1200)
	pkt[0] = 0xc0
	binary.BigEndian.PutUint32(pkt[1:5], 1) // QUIC v1
	pkt[5] = 8                              // DCID len
	pkt[14] = 21                            // Invalid SCID len > 20 (RFC 9000 §17.2)

	if initialClientHelloRandom(pkt) != nil {
		t.Fatal("accepted oversized SCID")
	}
}

func TestInitialClientHelloRandomValid(t *testing.T) {
	var want [32]byte
	for i := range want {
		want[i] = byte(i + 1)
	}
	pkt := buildMarkedInitialPacket(t, want)
	if got := initialClientHelloRandom(pkt); !bytes.Equal(got, want[:]) {
		t.Fatalf("random = %x, want %x", got, want)
	}
}

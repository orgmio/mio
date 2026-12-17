package quicauth

import (
	"testing"
	"time"

	"github.com/orgmio/mio/protocol"
)

func TestReplayCacheCapAndSweep(t *testing.T) {
	_, pubStr, err := protocol.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	pub, err := protocol.ParsePublicKey(pubStr)
	if err != nil {
		t.Fatal(err)
	}
	cache := NewReplayCache(pub)

	// Pre-fill with expired entries up to maxReplayCacheSize.
	expired := time.Now().Add(-time.Minute)
	for i := range maxReplayCacheSize {
		var k [markerNonceSize]byte
		k[0] = byte(i)
		k[1] = byte(i >> 8)
		k[2] = byte(i >> 16)
		cache.seen[k] = expired
	}

	m, err := NewMarker(pub)
	if err != nil {
		t.Fatal(err)
	}
	// Check should sweep expired entries on demand and accept valid marker.
	if !cache.Check(m[:]) {
		t.Fatal("expected valid marker to succeed after sweeping expired entries")
	}
	// Replay of same marker must fail.
	if cache.Check(m[:]) {
		t.Fatal("expected replayed marker to be rejected")
	}
}

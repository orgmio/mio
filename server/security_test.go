package server

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/binary"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/orgmio/mio/protocol"
	"github.com/orgmio/mio/protocol/quicauth"
)

func TestOutboundIPFilter(t *testing.T) {
	blocked := []string{
		"127.0.0.1",
		"::1",
		"::ffff:127.0.0.1",
		"10.0.0.1",
		"172.16.5.4",
		"192.168.1.1",
		"100.100.100.200",
		"169.254.169.254",
		"fe80::1",
		"fc00::1",
		"0.0.0.0",
		"::",
		"224.0.0.1",
	}
	for _, s := range blocked {
		ip, err := netip.ParseAddr(s)
		if err != nil {
			t.Fatalf("parse %s: %v", s, err)
		}
		if !isBlockedOutboundIP(ip) {
			t.Errorf("expected %s to be blocked", s)
		}
		if err := safeOutboundControl("tcp", net.JoinHostPort(s, "80"), nil); err == nil {
			t.Errorf("expected safeOutboundControl to block %s", s)
		}
	}

	allowed := []string{
		"1.1.1.1",
		"8.8.8.8",
		"2606:4700:4700::1111",
	}
	for _, s := range allowed {
		ip, err := netip.ParseAddr(s)
		if err != nil {
			t.Fatalf("parse %s: %v", s, err)
		}
		if isBlockedOutboundIP(ip) {
			t.Errorf("expected %s to be allowed", s)
		}
		if err := safeOutboundControl("tcp", net.JoinHostPort(s, "443"), nil); err != nil {
			t.Errorf("expected safeOutboundControl to allow %s, got %v", s, err)
		}
	}
}

func buildMarkedInitialPacket(t *testing.T, random [32]byte) []byte {
	t.Helper()
	dcid := []byte{1, 2, 3, 4, 5, 6, 7, 8}
	hello := make([]byte, 38)
	hello[0] = 0x01
	hello[3] = 34
	hello[4], hello[5] = 0x03, 0x03
	copy(hello[6:38], random[:])

	var plain []byte
	plain = append(plain, 0x06, 0x00, byte(len(hello)))
	plain = append(plain, hello...)
	for len(plain) < 1160 {
		plain = append(plain, 0x00)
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
	hdr = append(hdr, 0xc0)
	hdr = binary.BigEndian.AppendUint32(hdr, 1)
	hdr = append(hdr, byte(len(dcid)))
	hdr = append(hdr, dcid...)
	hdr = append(hdr, 0, 0)

	payloadLen := 1 + len(plain) + 16
	hdr = append(hdr, 0x40|byte(payloadLen>>8), byte(payloadLen))
	pnOffset := len(hdr)
	hdr = append(hdr, 0x00)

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
	return pkt
}

func TestDemuxAcceptsValidMioAndEvictsOldestWhenUnknownFull(t *testing.T) {
	privStr, pubStr, err := protocol.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	_ = privStr
	pub, err := protocol.ParsePublicKey(pubStr)
	if err != nil {
		t.Fatal(err)
	}

	sock, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer sock.Close()

	d := &demux{
		sock:    sock,
		replay:  quicauth.NewReplayCache(pub),
		virtual: newVirtualConn(sock),
		flows:   make(map[netip.AddrPort]*flow),
	}

	base := time.Now()
	// Fill unknown flows to maxUnknownFlows.
	oldestAddr := netip.MustParseAddrPort("198.51.100.1:1000")
	for i := range maxUnknownFlows {
		ap := netip.AddrPortFrom(netip.MustParseAddr("198.51.100.1"), uint16(1000+i))
		p := getPacket()
		p.n = copy(p.data[:], []byte("unmarked-udp"))
		p.addr = net.UDPAddrFromAddrPort(ap)
		if d.handle(ap, p, base.Add(time.Duration(i)*time.Millisecond)) {
			t.Fatal("unmarked packet should not be claimed by mio queue")
		}
		putPacket(p)
	}
	if d.relays.Len() != maxUnknownFlows {
		t.Fatalf("unknown = %d, want %d", d.relays.Len(), maxUnknownFlows)
	}

	// 1. Valid mio Initial must still be accepted even when unknown flows are at capacity.
	marker, err := quicauth.NewMarker(pub)
	if err != nil {
		t.Fatal(err)
	}
	initial := buildMarkedInitialPacket(t, marker)
	mioPkt := getPacket()
	mioPkt.n = copy(mioPkt.data[:], initial)
	mioAddr := netip.MustParseAddrPort("203.0.113.9:44321")
	mioPkt.addr = net.UDPAddrFromAddrPort(mioAddr)
	if !d.handle(mioAddr, mioPkt, base.Add(2*time.Second)) {
		putPacket(mioPkt)
		t.Fatal("valid mio initial packet was rejected when unknown table was full")
	}

	// 2. Another unmarked flow evicts the oldest unknown flow instead of failing open/closed differently.
	extraAddr := netip.MustParseAddrPort("203.0.113.10:55555")
	extraPkt := getPacket()
	extraPkt.n = copy(extraPkt.data[:], []byte("another-unmarked"))
	extraPkt.addr = net.UDPAddrFromAddrPort(extraAddr)
	d.handle(extraAddr, extraPkt, base.Add(3*time.Second))
	putPacket(extraPkt)

	if d.relays.Len() != maxUnknownFlows {
		t.Fatalf("unknown after eviction = %d, want %d", d.relays.Len(), maxUnknownFlows)
	}
	if _, exists := d.flows[oldestAddr]; exists {
		t.Fatal("expected oldest unknown flow to be evicted")
	}
	if f := d.flows[mioAddr]; f == nil || f.element != nil {
		t.Fatal("mio flow must never be evicted by unknown flow capacity management")
	}
}

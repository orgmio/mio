package protocol

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"testing"
)

func requireOK(t testing.TB, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func TestIdentity(t *testing.T) {
	raw := base64.RawURLEncoding.EncodeToString(make([]byte, 32))
	for _, bad := range []string{"", raw[:42], raw + "=", raw[:42] + "B", raw[:42] + "!"} {
		if _, err := decodeKey(bad); err == nil {
			t.Fatal("接受了错误的密钥编码")
		}
	}
	if _, err := NewServer(raw, nil); err == nil {
		t.Fatal("接受了空回调")
	}
}

func TestKeyVectors(t *testing.T) {
	decode := func(s string) []byte {
		p, err := hex.DecodeString(s)
		requireOK(t, err)
		return p
	}
	check := func(k trafficKey, key, iv string) {
		t.Helper()
		want, err := NewAEAD(3, decode(key))
		requireOK(t, err)
		if !bytes.Equal(k.iv[:], decode(iv)) || !bytes.Equal(
			k.aead.Seal(nil, k.iv[:], nil, nil), want.Seal(nil, decode(iv), nil, nil)) {
			t.Fatal("密钥或初始向量不匹配")
		}
	}
	var salt [64]byte
	for i := range salt {
		salt[i] = byte(i)
	}
	pub := ed25519.PublicKey(salt[:32])
	k, err := boot(pub, salt)
	requireOK(t, err)
	check(k, "8e81a032441205c3a627a81b2673de1b2714e95e9509fec648513cc6657d8dc6", "a90fddfb1f4ab674cc5c700b")
	req, resp := make([]byte, 37), make([]byte, 101)
	copy(req, []byte{4, 3})
	copy(resp, req)
	req[35], req[36], resp[99], resp[100] = 1, 'a', 1, 'b'
	resp[34] = 1
	th := transcript(salt, pub, req, resp)
	if hex.EncodeToString(th[:]) != "83a2f60e38bb35489a79499edfea1765e19b774bb998103988ac8053ee4b079a" {
		t.Fatal("握手摘要不匹配")
	}
	// 交换密钥取自 RFC 7748 第 6.1 节，派生值按 v4 公式独立计算。
	local, err := ecdh.X25519().NewPrivateKey(decode("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a"))
	requireOK(t, err)
	keys, err := sessionKeys(local, decode("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f"), th)
	requireOK(t, err)
	check(keys.c2s, "4bf46f709e156fe75a28d85ef75ebf5a16068cea65e6915bcb6bd5da7a25d59f", "d48f41051bbd6954a118b8db")
	check(keys.s2c, "6d40b7bc2efd12875174d07cf8a85355a689e6474dbd9f750939804f15449479", "b29a14b599ed95ee42649302")
	for _, n := range []int{31, 32, 33} {
		if _, err := sessionKeys(local, make([]byte, n), th); !errors.Is(err, ErrInvalidRequest) {
			t.Fatalf("未拒绝 %d 字节的无效临时公钥", n)
		}
	}
}

func BenchmarkHandshake(b *testing.B) {
	local, err := ephemeral()
	requireOK(b, err)
	peer, err := ephemeral()
	requireOK(b, err)
	public := peer.PublicKey()
	shared, err := local.ECDH(public)
	requireOK(b, err)
	pub, priv, err := ed25519.GenerateKey(nil)
	requireOK(b, err)
	data := signed([32]byte{})
	sig := ed25519.Sign(priv, data)
	b.Run("ephemeral", func(b *testing.B) {
		for b.Loop() {
			if _, err := ephemeral(); err != nil {
				b.Fatal(err)
			}
		}
	})
	b.Run("exchange", func(b *testing.B) {
		for b.Loop() {
			if _, err := local.ECDH(public); err != nil {
				b.Fatal(err)
			}
		}
	})
	b.Run("derive", func(b *testing.B) {
		for b.Loop() {
			if _, err := derive(shared, "c2s"); err != nil {
				b.Fatal(err)
			}
		}
	})
	b.Run("sign", func(b *testing.B) {
		for b.Loop() {
			ed25519.Sign(priv, data)
		}
	})
	for _, name := range []string{"verify", "reject"} {
		if name == "reject" {
			sig[0] ^= 1
		}
		b.Run(name, func(b *testing.B) {
			for b.Loop() {
				if (verify(pub, [32]byte{}, sig) == nil) != (name == "verify") {
					b.Fatal("验签结果错误")
				}
			}
		})
	}
}

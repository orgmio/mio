package protocol

import (
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"strconv"
	"testing"
)

func TestAES256GCM(t *testing.T) {
	a, err := NewAEAD(0x03, make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	if a.NonceSize() != 12 || a.Overhead() != 16 {
		t.Fatal("GCM 参数错误")
	}
	nonce := make([]byte, 12)
	data := a.Seal(nil, nonce, make([]byte, 16), nil)
	if hex.EncodeToString(data) != "cea7403d4d606b6e074ec5d3baf39d18d0d1c8a799996bf0265b98b5d48ab919" {
		t.Fatal("AES-256-GCM 测试向量不匹配")
	}
	nonce[11] = 1
	aad := []byte{0x17, 3, 3, 0, 19}
	data = a.Seal(nil, nonce, []byte("mio"), aad)
	if plain, err := a.Open(nil, nonce, data, aad); err != nil || string(plain) != "mio" {
		t.Fatal("解密失败")
	}
	aad[4]++
	if _, err := a.Open(nil, nonce, data, aad); err == nil {
		t.Fatal("接受了被改写的记录头")
	}
	aad[4]--
	data[len(data)-1] ^= 1
	if _, err := a.Open(nil, nonce, data, aad); err == nil {
		t.Fatal("接受了被改写的标签")
	}
}

func TestRejectCipher(t *testing.T) {
	for _, id := range []byte{0, 1, 2, 255} {
		if _, err := NewAEAD(id, make([]byte, 32)); !errors.Is(err, ErrInvalidRequest) {
			t.Fatalf("套件 %d 未被拒绝", id)
		}
	}
	for _, n := range []int{0, 16, 24, 31, 33} {
		if _, err := NewAEAD(AES256GCM, make([]byte, n)); err == nil || errors.Is(err, ErrInvalidRequest) {
			t.Fatalf("本地密钥长度 %d 错误分类异常", n)
		}
	}
}

func BenchmarkNewAEAD(b *testing.B) {
	key := make([]byte, 32)
	for b.Loop() {
		if _, err := NewAEAD(AES256GCM, key); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkAES256GCM(b *testing.B) {
	for _, n := range []int{256, 1024, 16384} {
		b.Run(strconv.Itoa(n), func(b *testing.B) {
			key := make([]byte, 32)
			if _, err := rand.Read(key); err != nil {
				b.Fatal(err)
			}
			a, err := NewAEAD(AES256GCM, key)
			if err != nil {
				b.Fatal(err)
			}
			nonce := make([]byte, a.NonceSize())
			buf := make([]byte, n+a.Overhead())
			aad := []byte{0x17, 3, 3, 0, 0}
			binary.BigEndian.PutUint16(aad[3:], uint16(len(buf)))
			b.Run("seal", func(b *testing.B) {
				b.SetBytes(int64(n))
				var seq uint64
				for b.Loop() {
					seq++
					binary.BigEndian.PutUint64(nonce[4:], seq)
					a.Seal(buf[:0], nonce, buf[:n], aad)
				}
			})
			b.Run("copy+open", func(b *testing.B) {
				b.SetBytes(int64(n))
				clear(nonce)
				data := a.Seal(nil, nonce, buf[:n], aad)
				for b.Loop() {
					copy(buf, data)
					if _, err := a.Open(buf[:0], nonce, buf, aad); err != nil {
						b.Fatal(err)
					}
				}
			})
		})
	}
}

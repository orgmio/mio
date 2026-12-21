package protocol

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"encoding/binary"
	"errors"
	"io"
	"testing"
)

func TestSwitch(t *testing.T) {
	k, err := boot(make([]byte, 32), [64]byte{})
	requireOK(t, err)
	pub := bytes.Repeat([]byte{7}, 32)
	for seq, offset := range []int{ephEnd, sigEnd} {
		msg, err := message(pub, offset)
		requireOK(t, err)
		requireOK(t, checkMessage(msg, offset))
		record := sealSwitch(k, byte(seq), msg)
		if len(record) < 256 || len(record) > 1400 || !bytes.Equal(record[:3], []byte{23, 3, 3}) ||
			int(binary.BigEndian.Uint16(record[3:])) != len(record)-5 || msg[0] != 4 || msg[1] != 3 || !bytes.Equal(msg[2:34], pub) {
			t.Fatal("切换记录格式错误")
		}
		iv := k.iv
		iv[11] ^= byte(seq)
		plain, err := k.aead.Open(nil, iv[:], record[5:], record[:5])
		requireOK(t, err)
		if !bytes.Equal(plain, msg) {
			t.Fatal("切换记录明文不一致")
		}
		for _, i := range []int{4, 5, len(record) - 1} {
			bad := bytes.Clone(record)
			bad[i] ^= 1
			if _, err := openSwitch(k, byte(seq), bad); !errors.Is(err, ErrInvalidRequest) {
				t.Fatal("接受了被篡改的切换记录")
			}
		}
		for _, bad := range [][]byte{msg[:offset+1], msg[:len(msg)-1], append(bytes.Clone(msg), 0)} {
			if !errors.Is(checkMessage(bad, offset), ErrInvalidRequest) {
				t.Fatal("接受了错误的填充长度")
			}
		}
		for _, i := range []int{0, 1} {
			bad := bytes.Clone(msg)
			bad[i] ^= 1
			if !errors.Is(checkMessage(bad, offset), ErrInvalidRequest) {
				t.Fatal("接受了错误的版本或套件")
			}
		}
	}
}

func TestReadResponse(t *testing.T) {
	k, err := boot(make([]byte, 32), [64]byte{})
	requireOK(t, err)
	msg, err := message(make([]byte, 32), sigEnd)
	requireOK(t, err)
	data := append(tlsRecord(23, []byte("ticket")), sealSwitch(k, 1, msg)...)
	r := bufio.NewReader(bytes.NewReader(append(data, "next"...)))
	got, err := readResponse(r, k)
	requireOK(t, err)
	tail, err := io.ReadAll(r)
	requireOK(t, err)
	if !bytes.Equal(msg, got) || string(tail) != "next" {
		t.Fatal("响应或预读数据错误")
	}
}

func TestServerSignature(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(nil)
	requireOK(t, err)
	other, _, err := ed25519.GenerateKey(nil)
	requireOK(t, err)
	var salt [64]byte
	req, resp := make([]byte, 37), make([]byte, 101)
	digest := transcript(salt, pub, req, resp)
	sig := ed25519.Sign(priv, append([]byte("mio-v4-server-auth"), digest[:]...))
	requireOK(t, verify(pub, digest, sig))
	if verify(other, digest, sig) == nil {
		t.Fatal("错误身份通过验签")
	}
	for _, p := range [][]byte{salt[:], req[2:], req[36:], resp[2:], resp[100:], sig} {
		p[0] ^= 1
		if verify(pub, transcript(salt, pub, req, resp), sig) == nil {
			t.Fatal("握手篡改后仍通过验签")
		}
		p[0] ^= 1
	}
}

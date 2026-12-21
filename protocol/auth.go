package protocol

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"math/big"
)

const (
	headerLen = 5
	maxRecord = 16384 + 256
	ephEnd    = 2 + 32
	sigEnd    = ephEnd + ed25519.SignatureSize
)

func message(pub []byte, offset int) ([]byte, error) {
	version, err := Major(Version)
	if err != nil {
		return nil, err
	}
	n, err := rand.Int(rand.Reader, big.NewInt(1400-256+1))
	if err != nil {
		return nil, err
	}
	msg := make([]byte, 256+int(n.Int64())-headerLen-16)
	msg[0], msg[1] = version, AES256GCM
	copy(msg[2:ephEnd], pub)
	padding := msg[offset+2:]
	binary.BigEndian.PutUint16(msg[offset:], uint16(len(padding)))
	if _, err := rand.Read(padding); err != nil {
		return nil, err
	}
	return msg, nil
}

func checkMessage(msg []byte, offset int) error {
	if len(msg) < offset+2 || msg[1] != AES256GCM ||
		int(binary.BigEndian.Uint16(msg[offset:])) != len(msg)-offset-2 {
		return ErrInvalidRequest
	}
	return CheckVersion(msg[0])
}

func transcript(salt [64]byte, pub ed25519.PublicKey, req, resp []byte) [32]byte {
	data := make([]byte, 0, 10+64+32+4+len(req)+len(resp))
	data = append(data, "mio-v4-tcp"...)
	data = append(data, salt[:]...)
	data = append(data, pub...)
	data = binary.BigEndian.AppendUint16(data, uint16(len(req)))
	data = append(data, req...)
	data = binary.BigEndian.AppendUint16(data, uint16(len(resp)))
	data = append(data, resp[:ephEnd]...)
	data = append(data, make([]byte, ed25519.SignatureSize)...)
	data = append(data, resp[sigEnd:]...)
	return sha256.Sum256(data)
}

func signed(digest [32]byte) []byte {
	return append([]byte("mio-v4-server-auth"), digest[:]...)
}

func sealSwitch(k trafficKey, seq byte, msg []byte) []byte {
	n := len(msg) + k.aead.Overhead()
	header := [headerLen]byte{0x17, 3, 3}
	binary.BigEndian.PutUint16(header[3:], uint16(n))
	out := make([]byte, headerLen, headerLen+n)
	copy(out, header[:])
	k.iv[11] ^= seq
	return k.aead.Seal(out, k.iv[:], msg, header[:])
}

// 试解密失败时仍要转发原始记录，不能覆盖预读缓冲区。
func openSwitch(k trafficKey, seq byte, record []byte) ([]byte, error) {
	k.iv[11] ^= seq
	msg, err := k.aead.Open(nil, k.iv[:], record[headerLen:], record[:headerLen])
	if err != nil {
		return nil, ErrInvalidRequest
	}
	return msg, nil
}

func verify(pub ed25519.PublicKey, digest [32]byte, sig []byte) error {
	if !ed25519.Verify(pub, signed(digest), sig) {
		return errors.New("invalid MIO server signature")
	}
	return nil
}

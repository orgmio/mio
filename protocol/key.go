package protocol

import (
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
)

type trafficKey struct {
	aead cipher.AEAD
	iv   [12]byte
}

type keys struct {
	c2s, s2c trafficKey
}

func decodeKey(encoded string) ([32]byte, error) {
	var key [32]byte
	enc := base64.RawURLEncoding.Strict()
	if len(encoded) != enc.EncodedLen(len(key)) {
		return key, errors.New("invalid Ed25519 key length")
	}
	n, err := enc.Decode(key[:], []byte(encoded))
	if err != nil || n != len(key) {
		clear(key[:])
		return key, errors.New("invalid Ed25519 key encoding")
	}
	return key, nil
}

func ephemeral() (*ecdh.PrivateKey, error) {
	return ecdh.X25519().GenerateKey(rand.Reader)
}

func derive(prk []byte, direction string) (trafficKey, error) {
	label := "mio-v4-" + direction
	key, err := hkdf.Expand(sha256.New, prk, label+"-key", 32)
	if err != nil {
		return trafficKey{}, err
	}
	defer clear(key)
	aead, err := NewAEAD(AES256GCM, key)
	if err != nil {
		return trafficKey{}, err
	}
	iv, err := hkdf.Expand(sha256.New, prk, label+"-iv", 12)
	if err != nil {
		return trafficKey{}, err
	}
	defer clear(iv)
	return trafficKey{aead: aead, iv: [12]byte(iv)}, nil
}

// 引导材料公开，只能用于切换记录。
func boot(pub ed25519.PublicKey, salt [64]byte) (trafficKey, error) {
	prk, err := hkdf.Extract(sha256.New, pub, salt[:])
	if err != nil {
		return trafficKey{}, err
	}
	defer clear(prk)
	return derive(prk, "boot")
}

func sessionKeys(local *ecdh.PrivateKey, peer []byte, digest [32]byte) (keys, error) {
	pub, err := ecdh.X25519().NewPublicKey(peer)
	if err != nil {
		return keys{}, ErrInvalidRequest
	}
	shared, err := local.ECDH(pub)
	if err != nil {
		return keys{}, ErrInvalidRequest
	}
	defer clear(shared)
	prk, err := hkdf.Extract(sha256.New, shared, digest[:])
	if err != nil {
		return keys{}, err
	}
	defer clear(prk)
	c2s, err := derive(prk, "c2s")
	if err != nil {
		return keys{}, err
	}
	s2c, err := derive(prk, "s2c")
	if err != nil {
		return keys{}, err
	}
	return keys{c2s: c2s, s2c: s2c}, nil
}

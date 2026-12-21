package protocol

import (
	"crypto/aes"
	"crypto/cipher"
	"errors"
)

const AES256GCM byte = 0x03

// ErrInvalidRequest 仅表示对端请求不符合协议，不能用于本地密钥或实现错误。
var ErrInvalidRequest = errors.New("invalid protocol request")

func NewAEAD(id byte, key []byte) (cipher.AEAD, error) {
	if id != AES256GCM {
		return nil, ErrInvalidRequest
	}
	if len(key) != 32 {
		return nil, errors.New("AES-256-GCM requires a 32-byte key")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

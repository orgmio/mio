package protocol

import (
	"bufio"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"

	"github.com/orgmio/mio/internal/tlsrecord"
	"github.com/orgmio/mio/protocol/padding"
)

// authLabel 只绑定协议主版本，同一主版本的实现使用相同标签。
var authLabel = "mio auth " + KDFVersion()

// authAEAD 的密钥由共享密钥、主版本标签和双方 random 派生；server_random 由真站给出，换一条连接就无法重放。
func authAEAD(shared, clientRandom, serverRandom []byte) (cipher.AEAD, error) {
	salt := append(append([]byte{}, clientRandom...), serverRandom...)
	key, err := hkdf.Key(sha256.New, shared, salt, authLabel, 32)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// 握手后客户端紧接着发出两条记录，长度上对应浏览器在 HTTP/2 连接开头发出的两条记录：
// 认证记录对应连接前言与 SETTINGS、WINDOW_UPDATE 帧所在的那条小记录，份额记录对应第一个请求。
const (
	// authPlainSize 是认证记录明文的长度，加上 16 字节认证标签 后记录体为 87 字节。
	// 用 Brave 157（Chromium 157）实测，HTTP/2 连接上握手后的第一条记录固定是这个长度。
	authPlainSize = 71
	// maxAuthPlain 是服务端接受的认证记录明文长度上限。
	maxAuthPlain = 256
	// maxSharePadding 是份额记录里随机填充的最大长度。
	maxSharePadding = 255
)

// sealRecordInto 把 plain 加密追加到 dst，返回扩展后的切片。
func sealRecordInto(dst []byte, aead cipher.AEAD, seq uint64, plain []byte) []byte {
	var header [tlsrecord.HeaderSize]byte
	header[0], header[1], header[2] = tlsrecord.TypeAppData, 0x03, 0x03
	binary.BigEndian.PutUint16(header[3:], uint16(len(plain)+aead.Overhead()))
	dst = append(dst, header[:]...)
	var nonceBuf [gcmNonceSize]byte
	return aead.Seal(dst, seqNonce(&nonceBuf, seq), plain, header[:])
}

// authRecords 生成客户端在握手后发出的两条记录，用同一把认证密钥加密，nonce 依次为 0 和 1：
// 第一条是认证记录，明文只有随机填充，能解开它就说明对方算得出共享密钥；
// 第二条是份额记录，明文为客户端密钥份额加随机填充。
func authRecords(shared, clientRandom, serverRandom, share []byte) ([]byte, error) {
	aead, err := authAEAD(shared, clientRandom, serverRandom)
	if err != nil {
		return nil, err
	}
	authPlain, err := padding.RandomBytes(authPlainSize)
	if err != nil {
		return nil, err
	}
	paddingLength, err := padding.RandomInt(0, maxSharePadding)
	if err != nil {
		return nil, err
	}
	paddingBytes, err := padding.RandomBytes(paddingLength)
	if err != nil {
		return nil, err
	}
	sharePlain := make([]byte, len(share)+paddingLength)
	copy(sharePlain, share)
	copy(sharePlain[len(share):], paddingBytes)

	total := 2*tlsrecord.HeaderSize + len(authPlain) + len(sharePlain) + 2*aead.Overhead()
	out := make([]byte, 0, total)
	out = sealRecordInto(out, aead, 0, authPlain)
	return sealRecordInto(out, aead, 1, sharePlain), nil
}

// AuthVerifier 在同一握手中复用密钥，避免对每条普通记录重复执行 X25519。
type AuthVerifier struct {
	shared      []byte
	aead        cipher.AEAD
	initialized bool
	plain       [maxAuthPlain]byte
	zero        [gcmNonceSize]byte
}

// Verify 的零值接收者可用。每个实例只用于同一组握手参数。
func (v *AuthVerifier) Verify(key *ecdh.PrivateKey, clientKeyShare, clientRandom, serverRandom, header, body []byte) ([]byte, bool) {
	if len(body) < 16 || len(body) > maxAuthPlain+16 {
		return nil, false
	}
	if !v.initialized {
		v.initialized = true
		pub, err := ecdh.X25519().NewPublicKey(clientKeyShare)
		if err != nil {
			return nil, false
		}
		shared, err := key.ECDH(pub)
		if err != nil {
			return nil, false
		}
		v.shared = shared
		v.aead, _ = authAEAD(shared, clientRandom, serverRandom)
	}
	if v.aead == nil {
		return nil, false
	}
	if _, err := v.aead.Open(v.plain[:0], v.zero[:], body, header); err != nil {
		return nil, false
	}
	return v.shared, true
}

// readShare 读取紧跟在认证记录后面的份额记录，返回客户端密钥份额。
func readShare(reader *bufio.Reader, shared, clientRandom, serverRandom []byte) ([]byte, error) {
	aead, err := authAEAD(shared, clientRandom, serverRandom)
	if err != nil {
		return nil, err
	}
	header := make([]byte, tlsrecord.HeaderSize)
	if _, err := io.ReadFull(reader, header); err != nil {
		return nil, err
	}
	if !tlsrecord.ValidHeader(header) || header[0] != tlsrecord.TypeAppData || header[1] != 0x03 || header[2] != 0x03 {
		return nil, errors.New("invalid share record header")
	}
	body := make([]byte, binary.BigEndian.Uint16(header[3:]))
	if _, err := io.ReadFull(reader, body); err != nil {
		return nil, err
	}
	plain, err := aead.Open(nil, nonce(aead, 1), body, header)
	if err != nil || len(plain) < clientShareSize {
		return nil, errors.New("invalid share record")
	}
	return plain[:clientShareSize], nil
}

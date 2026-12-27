package protocol

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"io"
	"math/big"

	"github.com/apernet/quic-go"
	"github.com/apernet/quic-go/quicvarint"
)

// ErrRemoteDial 表示代理隧道正常，但服务端拨号远端目标失败。
var ErrRemoteDial = errors.New("remote dial failed")

const (
	// 标准 HTTP/3 应用层关闭错误码（RFC 9114），关闭连接时统一传空 reason，避免向对端泄露内部信息。
	QUICCloseErrOK            quic.ApplicationErrorCode = 0x100 // H3_NO_ERROR
	QUICCloseErrProtocolError quic.ApplicationErrorCode = 0x101 // H3_GENERAL_PROTOCOL_ERROR

	// QUICTCPFrameType 对齐 Hysteria 2 TCP 代理流帧类型。
	QUICTCPFrameType uint64 = 0x401

	// AuthPath / AuthStatus 对齐 Hysteria 2 HTTP/3 模式协商约定。
	AuthPath   = "/auth"
	AuthStatus = 233

	HeaderAuth      = "MIO-Auth"
	HeaderAuthNonce = "MIO-Auth-Nonce"
	HeaderAuthSig   = "MIO-Auth-Sig"
	HeaderCCRX      = "MIO-CC-RX"
	HeaderUDP       = "MIO-UDP"
	HeaderPadding   = "MIO-Padding"

	quicAuthNonceLen = 16
	quicBindingLabel = "mio-v4-quic-cert-bind"

	maxQUICAddrLen = 2048
	maxQUICMsgLen  = 2048
	maxQUICPadLen  = 255
)

const authPadChars = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_"

// QUICAuthToken 由服务端 Ed25519 公钥派生 HTTP/3 /auth 请求的 MIO-Auth 令牌。
func QUICAuthToken(publicKey string) (string, error) {
	pub, err := decodeKey(publicKey)
	if err != nil {
		return "", err
	}
	return deriveQUICAuthToken(pub[:]), nil
}

// QUICAuthTokenFromPrivate 由服务端 Ed25519 私钥种子派生期望的 MIO-Auth 令牌。
func QUICAuthTokenFromPrivate(privateKey string) (string, error) {
	seed, err := decodeKey(privateKey)
	if err != nil {
		return "", err
	}
	defer clear(seed[:])
	priv := ed25519.NewKeyFromSeed(seed[:])
	pub := priv.Public().(ed25519.PublicKey)
	return deriveQUICAuthToken(pub), nil
}

func deriveQUICAuthToken(pub []byte) string {
	h := sha256.New()
	h.Write([]byte("mio-v4-quic-auth"))
	h.Write(pub)
	return base64.RawURLEncoding.EncodeToString(h.Sum(nil))
}

// QUICPeerCertHash 计算客户端收到的服务端叶证书 SHA-256 指纹，用于信道绑定。
func QUICPeerCertHash(cs tls.ConnectionState) ([]byte, error) {
	if len(cs.PeerCertificates) == 0 {
		return nil, errors.New("missing MIO QUIC server certificate")
	}
	sum := sha256.Sum256(cs.PeerCertificates[0].Raw)
	return sum[:], nil
}

// QUICServerCertHash 计算服务端配置中叶证书的 SHA-256 指纹，用于信道绑定。
func QUICServerCertHash(tlsConf *tls.Config) ([]byte, error) {
	if tlsConf == nil || len(tlsConf.Certificates) == 0 || len(tlsConf.Certificates[0].Certificate) == 0 {
		return nil, errors.New("missing MIO QUIC server certificate")
	}
	sum := sha256.Sum256(tlsConf.Certificates[0].Certificate[0])
	return sum[:], nil
}

// GenerateQUICAuthNonce 生成 16 字节随机 nonce 及其无填充 base64url 编码。
func GenerateQUICAuthNonce() ([]byte, string, error) {
	raw := make([]byte, quicAuthNonceLen)
	if _, err := rand.Read(raw); err != nil {
		return nil, "", err
	}
	return raw, base64.RawURLEncoding.EncodeToString(raw), nil
}

// DecodeQUICAuthNonce 解码并校验 16 字节的客户端认证 nonce。
func DecodeQUICAuthNonce(encoded string) ([]byte, error) {
	enc := base64.RawURLEncoding.Strict()
	if len(encoded) != enc.EncodedLen(quicAuthNonceLen) {
		return nil, ErrInvalidRequest
	}
	raw, err := enc.DecodeString(encoded)
	if err != nil || len(raw) != quicAuthNonceLen {
		return nil, ErrInvalidRequest
	}
	return raw, nil
}

func quicAuthBindingMessage(certHash, nonce []byte) []byte {
	msg := make([]byte, 0, len(quicBindingLabel)+len(certHash)+len(nonce))
	msg = append(msg, quicBindingLabel...)
	msg = append(msg, certHash...)
	msg = append(msg, nonce...)
	return msg
}

// SignQUICAuthBinding 使用服务端 Ed25519 私钥对服务端证书指纹与客户端 nonce 签名。
func SignQUICAuthBinding(privateKey string, certHash, nonce []byte) (string, error) {
	if len(certHash) != sha256.Size {
		return "", ErrInvalidRequest
	}
	seed, err := decodeKey(privateKey)
	if err != nil {
		return "", err
	}
	defer clear(seed[:])
	priv := ed25519.NewKeyFromSeed(seed[:])
	sig := ed25519.Sign(priv, quicAuthBindingMessage(certHash, nonce))
	return base64.RawURLEncoding.EncodeToString(sig), nil
}

// VerifyQUICAuthBinding 使用预共享服务端 Ed25519 公钥验证证书指纹与 nonce 的绑定签名。
func VerifyQUICAuthBinding(publicKey string, certHash, nonce []byte, sigEncoded string) error {
	if len(certHash) != sha256.Size {
		return errors.New("invalid MIO QUIC cert hash length")
	}
	pub, err := decodeKey(publicKey)
	if err != nil {
		return err
	}
	enc := base64.RawURLEncoding.Strict()
	if len(sigEncoded) != enc.EncodedLen(ed25519.SignatureSize) {
		return errors.New("invalid MIO QUIC auth signature length")
	}
	sig, err := enc.DecodeString(sigEncoded)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return errors.New("invalid MIO QUIC auth signature encoding")
	}
	if !ed25519.Verify(ed25519.PublicKey(pub[:]), quicAuthBindingMessage(certHash, nonce), sig) {
		return errors.New("mismatched MIO QUIC server auth signature")
	}
	return nil
}

// RandomAuthPadding 生成用于 HTTP/3 协商头的随机 ASCII 填充字符串。
func RandomAuthPadding() string {
	nBig, err := rand.Int(rand.Reader, big.NewInt(193))
	n := 64
	if err == nil {
		n += int(nBig.Int64())
	}
	b := make([]byte, n)
	_, _ = rand.Read(b)
	for i := range b {
		b[i] = authPadChars[int(b[i])%len(authPadChars)]
	}
	return string(b)
}

func randomPadLen() int {
	nBig, err := rand.Int(rand.Reader, big.NewInt(maxQUICPadLen+1))
	if err != nil {
		return 16
	}
	return int(nBig.Int64())
}

// WriteTCPRequest 按 §4.3 写入 Hysteria 2 风格的 QUIC 原生流 TCP 请求。
func WriteTCPRequest(w io.Writer, addr string) error {
	if len(addr) == 0 || len(addr) > maxQUICAddrLen {
		return ErrInvalidRequest
	}
	padLen := randomPadLen()
	buf := make([]byte, 0, 16+len(addr)+padLen)
	buf = quicvarint.Append(buf, QUICTCPFrameType)
	buf = quicvarint.Append(buf, uint64(len(addr)))
	buf = append(buf, addr...)
	buf = quicvarint.Append(buf, uint64(padLen))
	if padLen > 0 {
		start := len(buf)
		buf = buf[:start+padLen]
		_, _ = rand.Read(buf[start:])
	}
	_, err := w.Write(buf)
	return err
}

// ReadTCPRequest 读取 QUIC 原生流 TCP 请求，校验首帧类型为 0x401 并返回目标地址。
func ReadTCPRequest(r io.Reader) (string, error) {
	br := quicvarint.NewReader(r)
	ft, err := quicvarint.Read(br)
	if err != nil {
		return "", err
	}
	if ft != QUICTCPFrameType {
		return "", ErrInvalidRequest
	}
	addrLen, err := quicvarint.Read(br)
	if err != nil {
		return "", err
	}
	if addrLen == 0 || addrLen > maxQUICAddrLen {
		return "", ErrInvalidRequest
	}
	addrBuf := make([]byte, addrLen)
	if _, err := io.ReadFull(r, addrBuf); err != nil {
		return "", err
	}
	padLen, err := quicvarint.Read(br)
	if err != nil {
		return "", err
	}
	if padLen > maxQUICPadLen {
		return "", ErrInvalidRequest
	}
	if padLen > 0 {
		var discard [maxQUICPadLen]byte
		if _, err := io.ReadFull(r, discard[:padLen]); err != nil {
			return "", err
		}
	}
	return string(addrBuf), nil
}

// WriteTCPResponse 按 §4.3 写入 QUIC 原生流 TCP 响应。
func WriteTCPResponse(w io.Writer, ok bool, msg string) error {
	if len(msg) > maxQUICMsgLen {
		msg = msg[:maxQUICMsgLen]
	}
	status := byte(0x00)
	if !ok {
		status = 0x01
	} else {
		msg = ""
	}
	padLen := randomPadLen()
	buf := make([]byte, 0, 16+len(msg)+padLen)
	buf = append(buf, status)
	buf = quicvarint.Append(buf, uint64(len(msg)))
	buf = append(buf, msg...)
	buf = quicvarint.Append(buf, uint64(padLen))
	if padLen > 0 {
		start := len(buf)
		buf = buf[:start+padLen]
		_, _ = rand.Read(buf[start:])
	}
	_, err := w.Write(buf)
	return err
}

// ReadTCPResponse 读取 QUIC 原生流 TCP 响应。
func ReadTCPResponse(r io.Reader) (ok bool, msg string, err error) {
	var st [1]byte
	if _, err = io.ReadFull(r, st[:]); err != nil {
		return false, "", err
	}
	br := quicvarint.NewReader(r)
	msgLen, err := quicvarint.Read(br)
	if err != nil {
		return false, "", err
	}
	if msgLen > maxQUICMsgLen {
		return false, "", ErrInvalidRequest
	}
	var msgBuf []byte
	if msgLen > 0 {
		msgBuf = make([]byte, msgLen)
		if _, err = io.ReadFull(r, msgBuf); err != nil {
			return false, "", err
		}
	}
	padLen, err := quicvarint.Read(br)
	if err != nil {
		return false, "", err
	}
	if padLen > maxQUICPadLen {
		return false, "", ErrInvalidRequest
	}
	if padLen > 0 {
		var discard [maxQUICPadLen]byte
		if _, err = io.ReadFull(r, discard[:padLen]); err != nil {
			return false, "", err
		}
	}
	return st[0] == 0x00, string(msgBuf), nil
}

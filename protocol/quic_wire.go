package protocol

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"io"
	"math/big"
	"sync"
	"time"

	"github.com/apernet/quic-go"
	"github.com/apernet/quic-go/quicvarint"
)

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

	maxQUICAddrLen    = 2048
	maxQUICMsgLen     = 2048
	maxQUICPadLen     = 255
	maxQUICFragments  = 255
	defragTTL         = 5 * time.Second
	defragMaxEntries  = 1024
	defaultDatagramMT = 1200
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

// QUICDatagram 表示一条解码后的 Hysteria 2 QUIC Datagram（可能是单个分片或完整包）。
type QUICDatagram struct {
	SessionID uint32
	PacketID  uint16
	FragID    uint8
	FragCount uint8
	Addr      string
	Payload   []byte
}

// QUICDatagramRaw 与 QUICDatagram 等价，但 Addr 直接引用原始缓冲区切片，避免热路径字符串分配。
type QUICDatagramRaw struct {
	SessionID uint32
	PacketID  uint16
	FragID    uint8
	FragCount uint8
	Addr      []byte
	Payload   []byte
}

var dgramSendPool = sync.Pool{
	New: func() any { return new([1500]byte) },
}

// EncodeDatagram 将单个 QUIC Datagram 编码写入 dst，返回总字节数。
func EncodeDatagram(dst []byte, d QUICDatagram) (int, error) {
	if len(d.Addr) == 0 || len(d.Addr) > maxQUICAddrLen || d.FragCount == 0 || d.FragID >= d.FragCount {
		return 0, ErrInvalidRequest
	}
	addrVarLen := quicvarint.Len(uint64(len(d.Addr)))
	need := 8 + addrVarLen + len(d.Addr) + len(d.Payload)
	if len(dst) < need {
		return 0, io.ErrShortBuffer
	}
	binary.BigEndian.PutUint32(dst[0:4], d.SessionID)
	binary.BigEndian.PutUint16(dst[4:6], d.PacketID)
	dst[6] = d.FragID
	dst[7] = d.FragCount
	h := quicvarint.Append(dst[8:8], uint64(len(d.Addr)))
	off := 8 + len(h)
	copy(dst[off:], d.Addr)
	off += len(d.Addr)
	copy(dst[off:], d.Payload)
	return off + len(d.Payload), nil
}

func encodeDatagramBytes(dst []byte, sessionID uint32, packetID uint16, fragID, fragCount uint8, addr, payload []byte) (int, error) {
	if len(addr) == 0 || len(addr) > maxQUICAddrLen || fragCount == 0 || fragID >= fragCount {
		return 0, ErrInvalidRequest
	}
	addrVarLen := quicvarint.Len(uint64(len(addr)))
	need := 8 + addrVarLen + len(addr) + len(payload)
	if len(dst) < need {
		return 0, io.ErrShortBuffer
	}
	binary.BigEndian.PutUint32(dst[0:4], sessionID)
	binary.BigEndian.PutUint16(dst[4:6], packetID)
	dst[6] = fragID
	dst[7] = fragCount
	h := quicvarint.Append(dst[8:8], uint64(len(addr)))
	off := 8 + len(h)
	copy(dst[off:], addr)
	off += len(addr)
	copy(dst[off:], payload)
	return off + len(payload), nil
}

// DecodeDatagramRaw 原地解析 QUIC Datagram（零堆分配，Addr 与 Payload 均切片自 raw）。
func DecodeDatagramRaw(raw []byte) (QUICDatagramRaw, error) {
	if len(raw) < 9 {
		return QUICDatagramRaw{}, ErrInvalidRequest
	}
	d := QUICDatagramRaw{
		SessionID: binary.BigEndian.Uint32(raw[0:4]),
		PacketID:  binary.BigEndian.Uint16(raw[4:6]),
		FragID:    raw[6],
		FragCount: raw[7],
	}
	if d.FragCount == 0 || d.FragID >= d.FragCount {
		return QUICDatagramRaw{}, ErrInvalidRequest
	}
	addrLen, n, err := quicvarint.Parse(raw[8:])
	if err != nil || addrLen == 0 || addrLen > maxQUICAddrLen {
		return QUICDatagramRaw{}, ErrInvalidRequest
	}
	off := 8 + n
	if off+int(addrLen) > len(raw) {
		return QUICDatagramRaw{}, ErrInvalidRequest
	}
	d.Addr = raw[off : off+int(addrLen)]
	d.Payload = raw[off+int(addrLen):]
	return d, nil
}

// DecodeDatagram 从原始 QUIC Datagram 字节切片解析头部和负载。
func DecodeDatagram(raw []byte) (QUICDatagram, error) {
	if len(raw) < 9 {
		return QUICDatagram{}, ErrInvalidRequest
	}
	d := QUICDatagram{
		SessionID: binary.BigEndian.Uint32(raw[0:4]),
		PacketID:  binary.BigEndian.Uint16(raw[4:6]),
		FragID:    raw[6],
		FragCount: raw[7],
	}
	if d.FragCount == 0 || d.FragID >= d.FragCount {
		return QUICDatagram{}, ErrInvalidRequest
	}
	addrLen, n, err := quicvarint.Parse(raw[8:])
	if err != nil || addrLen == 0 || addrLen > maxQUICAddrLen {
		return QUICDatagram{}, ErrInvalidRequest
	}
	off := 8 + n
	if off+int(addrLen) > len(raw) {
		return QUICDatagram{}, ErrInvalidRequest
	}
	d.Addr = string(raw[off : off+int(addrLen)])
	d.Payload = raw[off+int(addrLen):]
	return d, nil
}

// SendFragmentedDatagram 按 maxSize 切分并发送 QUIC Datagram（复用池化发送缓冲，零额外拷贝）。
func SendFragmentedDatagram(send func([]byte) error, sessionID uint32, packetID uint16, addr string, payload []byte, maxSize int) error {
	return SendFragmentedDatagramBytes(send, sessionID, packetID, []byte(addr), payload, maxSize)
}

// SendFragmentedDatagramBytes 与 SendFragmentedDatagram 等价，直接接收字节切片地址以避免字符串分配。
func SendFragmentedDatagramBytes(send func([]byte) error, sessionID uint32, packetID uint16, addr, payload []byte, maxSize int) error {
	if len(addr) == 0 || len(addr) > maxQUICAddrLen {
		return ErrInvalidRequest
	}
	if maxSize <= 0 {
		maxSize = defaultDatagramMT
	}
	headLen := 8 + quicvarint.Len(uint64(len(addr))) + len(addr)
	if headLen >= maxSize {
		return errors.New("QUIC datagram header exceeds MTU")
	}

	var buf []byte
	if maxSize <= 1500 {
		pooled := dgramSendPool.Get().(*[1500]byte)
		defer dgramSendPool.Put(pooled)
		buf = pooled[:maxSize]
	} else {
		buf = make([]byte, maxSize)
	}

	maxChunk := maxSize - headLen
	if len(payload) <= maxChunk {
		n, err := encodeDatagramBytes(buf, sessionID, packetID, 0, 1, addr, payload)
		if err != nil {
			return err
		}
		return send(buf[:n])
	}

	fragCount := (len(payload) + maxChunk - 1) / maxChunk
	if fragCount > maxQUICFragments {
		return errors.New("UDP payload exceeds max QUIC datagram fragments")
	}
	for i := range fragCount {
		start := i * maxChunk
		end := min(start+maxChunk, len(payload))
		n, err := encodeDatagramBytes(buf, sessionID, packetID, uint8(i), uint8(fragCount), addr, payload[start:end])
		if err != nil {
			return err
		}
		// quic-go Conn.SendDatagram 同步拷贝 p 后返回，可直接复用同一缓冲发送后续分片。
		if err := send(buf[:n]); err != nil {
			return err
		}
	}
	return nil
}

type defragKey struct {
	sessionID uint32
	packetID  uint16
}

type defragEntry struct {
	key        defragKey
	prev, next *defragEntry
	addr       string
	frags      [][]byte
	received   int
	totalLen   int
	created    time.Time
}

// Defragger 按 (SessionID, PacketID) 重组超 MTU 分片的 QUIC Datagram，并清理超时未齐分片。
type Defragger struct {
	mu      sync.Mutex
	entries map[defragKey]*defragEntry
	// 按首片到达时间排序，后续分片不延长有效期。
	oldest, newest *defragEntry
}

func NewDefragger() *Defragger {
	return &Defragger{entries: make(map[defragKey]*defragEntry)}
}

func (df *Defragger) remove(e *defragEntry) {
	delete(df.entries, e.key)
	if e.prev == nil {
		df.oldest = e.next
	} else {
		e.prev.next = e.next
	}
	if e.next == nil {
		df.newest = e.prev
	} else {
		e.next.prev = e.prev
	}
	e.prev, e.next = nil, nil
}

// Feed 输入一条解码后的分片；完整重组后返回 (addr, payload, true)，否则返回 false。
func (df *Defragger) Feed(d QUICDatagram) (string, []byte, bool) {
	if d.FragCount == 1 {
		return d.Addr, d.Payload, true
	}
	if d.FragCount == 0 || d.FragID >= d.FragCount {
		return "", nil, false
	}

	e := df.addFragment(d)
	if e == nil {
		return "", nil, false
	}
	// 条目已移出重组表，最后到达的分片可在锁外直接拼入结果。
	e.frags[d.FragID] = d.Payload
	out := make([]byte, 0, e.totalLen+len(d.Payload))
	for _, f := range e.frags {
		out = append(out, f...)
	}
	return e.addr, out, true
}

func (df *Defragger) addFragment(d QUICDatagram) *defragEntry {
	df.mu.Lock()
	defer df.mu.Unlock()

	now := time.Now()
	for df.oldest != nil && now.Sub(df.oldest.created) > defragTTL {
		df.remove(df.oldest)
	}

	key := defragKey{sessionID: d.SessionID, packetID: d.PacketID}
	e := df.entries[key]
	if e != nil && len(e.frags) != int(d.FragCount) {
		df.remove(e)
		e = nil
	}
	if e == nil {
		if len(df.entries) >= defragMaxEntries {
			df.remove(df.oldest)
		}
		e = &defragEntry{
			key:     key,
			prev:    df.newest,
			addr:    d.Addr,
			frags:   make([][]byte, d.FragCount),
			created: now,
		}
		if df.newest == nil {
			df.oldest = e
		} else {
			df.newest.next = e
		}
		df.newest = e
		df.entries[key] = e
	}
	if e.frags[d.FragID] != nil {
		return nil
	}
	if e.received+1 == len(e.frags) {
		df.remove(e)
		return e
	}
	cp := make([]byte, len(d.Payload))
	copy(cp, d.Payload)
	e.frags[d.FragID] = cp
	e.received++
	e.totalLen += len(cp)
	return nil
}

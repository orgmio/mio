package protocol

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"sync"
	"sync/atomic"
	"time"

	"github.com/apernet/quic-go"
	"github.com/apernet/quic-go/quicvarint"
)

const (
	maxQUICFragments     = 255
	defragTTL            = 5 * time.Second
	defragMaxEntries     = 1024
	defragMaxPacketBytes = 65535
	defragMaxTotalBytes  = 4 << 20
	defaultDatagramMT    = 1200
)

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
		return fmt.Errorf("%w: QUIC datagram header exceeds MTU", ErrDatagramTooLarge)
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
		return fmt.Errorf("%w: UDP payload exceeds max QUIC datagram fragments", ErrDatagramTooLarge)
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

// SendDatagramAdaptive 按 maxSize 切分发送 QUIC Datagram，遇路径 MTU 限制时自动下调上限并重分片一次。
func SendDatagramAdaptive(send func([]byte) error, sessionID uint32, nextPacketID *atomic.Uint32, addr, payload []byte, maxSize *atomic.Int32) error {
	cur := defaultDatagramMT
	if maxSize != nil {
		if v := int(maxSize.Load()); v > 0 {
			cur = v
		}
	}
	pid := uint16(nextPacketID.Add(1))
	err := SendFragmentedDatagramBytes(send, sessionID, pid, addr, payload, cur)
	var tooLarge *quic.DatagramTooLargeError
	if !errors.As(err, &tooLarge) {
		return err
	}
	next := int(tooLarge.MaxDatagramPayloadSize)
	if next <= 0 || next >= cur {
		return fmt.Errorf("%w: %v", ErrDatagramTooLarge, err)
	}
	if maxSize != nil {
		for {
			old := maxSize.Load()
			if old > 0 && int(old) <= next {
				break
			}
			if maxSize.CompareAndSwap(old, int32(next)) {
				break
			}
		}
	}
	// 重分片时分配新的 PacketID，避免与前一次中途失败的分片在对端重组表冲突。
	pid = uint16(nextPacketID.Add(1))
	err = SendFragmentedDatagramBytes(send, sessionID, pid, addr, payload, next)
	if errors.As(err, &tooLarge) {
		return fmt.Errorf("%w: %v", ErrDatagramTooLarge, err)
	}
	return err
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
	totalBytes     int
}

func NewDefragger() *Defragger {
	return &Defragger{entries: make(map[defragKey]*defragEntry)}
}

func (df *Defragger) remove(e *defragEntry) {
	delete(df.entries, e.key)
	df.totalBytes -= e.totalLen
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
		if len(d.Payload) > defragMaxPacketBytes {
			return "", nil, false
		}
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

	if len(d.Payload) > defragMaxPacketBytes {
		return nil
	}

	key := defragKey{sessionID: d.SessionID, packetID: d.PacketID}
	e := df.entries[key]
	if e != nil {
		if len(e.frags) != int(d.FragCount) {
			df.remove(e)
			e = nil
		} else if e.addr != d.Addr {
			return nil
		}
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
	if e.totalLen+len(d.Payload) > defragMaxPacketBytes {
		df.remove(e)
		return nil
	}
	if e.received+1 == len(e.frags) {
		df.remove(e)
		return e
	}
	need := len(d.Payload)
	for df.totalBytes+need > defragMaxTotalBytes && df.oldest != nil && df.oldest != e {
		df.remove(df.oldest)
	}
	if df.totalBytes+need > defragMaxTotalBytes {
		df.remove(e)
		return nil
	}
	cp := make([]byte, need)
	copy(cp, d.Payload)
	e.frags[d.FragID] = cp
	e.received++
	e.totalLen += need
	df.totalBytes += need
	return nil
}

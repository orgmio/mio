package protocol

import (
	"bufio"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

const (
	framePaddedData byte = 0x01
	frameRawData    byte = 0x02
	framePadOnly    byte = 0x03
	frameClose      byte = 0x04

	// maxPlaintext 为单帧最大明文长度，外层密文为明文 + 16 字节标签，不超过 maxRecord。
	maxPlaintext = maxRecord - 16
	// maxRawChunk 为稳态直通单帧载荷上限（16 KiB）。
	maxRawChunk = 16384
	// maxRecordSeq 为单密钥最大记录序号（2^32 - 1），超限前应轮换连接。
	maxRecordSeq uint64 = (1 << 32) - 1
	// defaultRotateSeq 在硬上限前预留 65536 帧余量触发平滑轮换，确保在途流无中断完成。
	defaultRotateSeq uint64 = maxRecordSeq - 65536
)

// ErrSeqExhausted 表示当前单层 AEAD 会话记录序号即将超限，应轮换新连接。
var ErrSeqExhausted = errors.New("MIO record sequence exhausted")

type recordBuf [headerLen + maxRecord]byte

var recordPool = sync.Pool{
	New: func() any { return new(recordBuf) },
}

// TunnelConn 实现 TCP 单层 AEAD 记录层与类 AnyTLS 填充层，对外提供标准 net.Conn 接口。
type TunnelConn struct {
	raw    net.Conn
	reader *bufio.Reader
	rx, tx trafficKey

	rxMu     sync.Mutex
	rxSeq    uint64
	rxNonce  [12]byte
	rxBuf    *recordBuf
	rxData   []byte
	rxEOF    bool
	verified bool

	txMu     sync.Mutex
	txSeq    uint64
	txNonce  [12]byte
	txBuf    *recordBuf
	pad      *PaddingScheme
	padRNG   padRNG
	pktCount uint32
	padStop  bool
	preface  []byte

	rotateAt  atomic.Uint64
	needRot   atomic.Bool
	exhausted atomic.Bool
	closed    atomic.Bool
}

// Tunnel 将握手完成的 Conn 包装为单层 AEAD 记录层连接。pad 为 nil 时不做冗余填充（服务端下行）。
func (c *Conn) Tunnel(pad *PaddingScheme) *TunnelConn {
	return newTunnelConn(c.socket, c.reader, c.rx, c.tx, pad)
}

// NewTunnel 使用已派生的收发密钥在 raw 上建立单层 AEAD 记录层连接。
func NewTunnel(raw net.Conn, rxKey []byte, rxIV [12]byte, txKey []byte, txIV [12]byte, pad *PaddingScheme) (*TunnelConn, error) {
	rxAEAD, err := NewAEAD(AES256GCM, rxKey)
	if err != nil {
		return nil, err
	}
	txAEAD, err := NewAEAD(AES256GCM, txKey)
	if err != nil {
		return nil, err
	}
	return newTunnelConn(raw, nil, trafficKey{aead: rxAEAD, iv: rxIV}, trafficKey{aead: txAEAD, iv: txIV}, pad), nil
}

func newTunnelConn(raw net.Conn, reader *bufio.Reader, rx, tx trafficKey, pad *PaddingScheme) *TunnelConn {
	if reader != nil && reader.Buffered() == 0 {
		reader = nil
	}
	tc := &TunnelConn{
		raw:     raw,
		reader:  reader,
		rx:      rx,
		tx:      tx,
		rxBuf:   recordPool.Get().(*recordBuf),
		txBuf:   recordPool.Get().(*recordBuf),
		pad:     pad,
		padStop: pad == nil || pad.stop == 0,
	}
	tc.rotateAt.Store(defaultRotateSeq)
	if !tc.padStop {
		tc.padRNG = newPadRNG()
	}
	return tc
}

// SetRotateAt 设置提前平滑轮换的序号阈值（用于测试或调优）。
func (t *TunnelConn) SetRotateAt(seq uint64) {
	if seq > maxRecordSeq {
		seq = maxRecordSeq
	}
	t.rotateAt.Store(seq)
}

// NeedRotate 返回连接是否已达到平滑轮换阈值（应停止分配新流，等待在途流完成后关闭）。
func (t *TunnelConn) NeedRotate() bool {
	return t.needRot.Load() || t.exhausted.Load()
}

// Exhausted 返回发送或接收序号是否已达到轮换阈值。
func (t *TunnelConn) Exhausted() bool {
	return t.exhausted.Load()
}

// VerifyFirst 强制校验首条对端会话记录的 AEAD 标签，避免服务端在未验明密文前处理业务数据。
func (t *TunnelConn) VerifyFirst() error {
	t.rxMu.Lock()
	defer t.rxMu.Unlock()
	if t.verified {
		return nil
	}
	for len(t.rxData) == 0 && !t.rxEOF {
		if err := t.readRecordLocked(); err != nil {
			return err
		}
		if t.verified {
			return nil
		}
	}
	return nil
}

func (t *TunnelConn) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	t.rxMu.Lock()
	defer t.rxMu.Unlock()
	if t.rxBuf == nil || t.closed.Load() {
		return 0, net.ErrClosed
	}
	for len(t.rxData) == 0 {
		if t.rxEOF {
			return 0, io.EOF
		}
		if err := t.readRecordLocked(); err != nil {
			return 0, err
		}
	}
	n := copy(p, t.rxData)
	t.rxData = t.rxData[n:]
	return n, nil
}

func (t *TunnelConn) readFull(dst []byte) error {
	if t.reader != nil {
		n, err := io.ReadFull(t.reader, dst)
		if t.reader.Buffered() == 0 {
			// 预读缓冲区耗尽后彻底旁路 bufio，热路径直接读底层连接。
			t.reader = nil
		}
		if err != nil && n < len(dst) {
			return err
		}
		return err
	}
	_, err := io.ReadFull(t.raw, dst)
	return err
}

func (t *TunnelConn) readRecordLocked() error {
	if t.rxBuf == nil || t.closed.Load() {
		return net.ErrClosed
	}
	if t.rxSeq >= maxRecordSeq {
		t.exhausted.Store(true)
		_ = t.raw.Close()
		return ErrSeqExhausted
	}
	buf := t.rxBuf
	if err := t.readFull(buf[:headerLen]); err != nil {
		return err
	}
	if buf[0] != 0x17 || buf[1] != 0x03 || buf[2] != 0x03 {
		_ = t.raw.Close()
		return ErrInvalidRequest
	}
	length := int(binary.BigEndian.Uint16(buf[3:headerLen]))
	if length < t.rx.aead.Overhead()+1 || length > maxRecord {
		_ = t.raw.Close()
		return ErrInvalidRequest
	}
	if err := t.readFull(buf[headerLen : headerLen+length]); err != nil {
		return err
	}
	nonceFor(&t.rxNonce, &t.rx.iv, t.rxSeq)
	plain, err := t.rx.aead.Open(buf[headerLen:headerLen], t.rxNonce[:], buf[headerLen:headerLen+length], buf[:headerLen])
	if err != nil {
		// 会话记录标签验证失败立即断开，禁止回落或重置序号。
		_ = t.raw.Close()
		return ErrInvalidRequest
	}
	t.rxSeq++
	t.verified = true
	if t.rxSeq >= t.rotateAt.Load() {
		t.needRot.Store(true)
	}
	if t.rxSeq >= maxRecordSeq {
		t.exhausted.Store(true)
	}
	if len(plain) == 0 {
		_ = t.raw.Close()
		return ErrInvalidRequest
	}
	switch plain[0] {
	case frameRawData:
		t.rxData = plain[1:]
	case framePaddedData:
		if len(plain) < 3 {
			_ = t.raw.Close()
			return ErrInvalidRequest
		}
		dataLen := int(binary.BigEndian.Uint16(plain[1:3]))
		if 3+dataLen > len(plain) {
			_ = t.raw.Close()
			return ErrInvalidRequest
		}
		t.rxData = plain[3 : 3+dataLen]
	case framePadOnly:
		t.rxData = nil
	case frameClose:
		t.rxEOF = true
		t.rxData = nil
		return io.EOF
	default:
		_ = t.raw.Close()
		return ErrInvalidRequest
	}
	return nil
}

const h2ClientPreface = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"

func (t *TunnelConn) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	t.txMu.Lock()
	defer t.txMu.Unlock()
	if t.txBuf == nil || t.closed.Load() {
		return 0, net.ErrClosed
	}

	origLen := len(p)
	data := p
	if !t.padStop && t.pktCount == 0 {
		// 标准库可能将序言、SETTINGS 与 WINDOW_UPDATE 放在同一次写入中。
		if t.preface == nil && initialH2Control(p) {
			t.preface = append([]byte(nil), p...)
			return origLen, nil
		}
		if t.preface != nil {
			data = append(t.preface, p...)
			t.preface = nil
		}
	}

	if !t.padStop {
		// 整形窗口（0..stop-1）内全部通过 PADDED_DATA / PAD_ONLY 发送，绝不泄漏裸 RAW_DATA。
		if err := t.writeShapedLocked(data); err != nil {
			return 0, err
		}
		return origLen, nil
	}

	written := 0
	for len(data) > 0 {
		chunk := min(len(data), maxRawChunk)
		if err := t.writeRawLocked(data[:chunk]); err != nil {
			return written, err
		}
		written += chunk
		data = data[chunk:]
	}
	return origLen, nil
}

func (t *TunnelConn) writeShapedLocked(p []byte) error {
	pkt := t.pktCount
	t.pktCount++
	if t.pktCount >= t.pad.stop {
		t.padStop = true
	}
	segs, ok := t.pad.rules[pkt]

	rem := p
	if ok {
		for _, seg := range segs {
			if seg.checkMark {
				if len(rem) == 0 {
					break
				}
				continue
			}
			target := t.padRNG.intRange(seg.min, seg.max)
			if len(rem) > 0 {
				take := min(len(rem), target)
				if take == 0 && target == 0 {
					continue
				}
				padLen := max(0, target-take)
				if err := t.writePaddedLocked(rem[:take], padLen); err != nil {
					return err
				}
				rem = rem[take:]
			} else if target > 0 {
				if err := t.writePadOnlyLocked(target); err != nil {
					return err
				}
			}
		}
	}
	// 规则未消费完的余量在整形窗口内继续使用 PADDED_DATA + 随机微填充，避免提前出现 RAW_DATA。
	for len(rem) > 0 {
		chunk := min(len(rem), maxPaddingPayload-64)
		padLen := t.padRNG.intRange(0, 64)
		if err := t.writePaddedLocked(rem[:chunk], padLen); err != nil {
			return err
		}
		rem = rem[chunk:]
	}
	return nil
}

func (t *TunnelConn) writeRawLocked(data []byte) error {
	buf := t.txBuf
	plainLen := 1 + len(data)
	buf[headerLen] = frameRawData
	copy(buf[headerLen+1:], data)
	return t.sealAndWriteLocked(plainLen)
}

func (t *TunnelConn) writePaddedLocked(data []byte, padLen int) error {
	buf := t.txBuf
	maxPad := maxPlaintext - 3 - len(data)
	if padLen > maxPad {
		padLen = maxPad
	}
	buf[headerLen] = framePaddedData
	binary.BigEndian.PutUint16(buf[headerLen+1:headerLen+3], uint16(len(data)))
	copy(buf[headerLen+3:], data)
	if padLen > 0 {
		t.padRNG.fill(buf[headerLen+3+len(data) : headerLen+3+len(data)+padLen])
	}
	return t.sealAndWriteLocked(3 + len(data) + padLen)
}

func (t *TunnelConn) writePadOnlyLocked(padLen int) error {
	buf := t.txBuf
	maxPad := maxPlaintext - 1
	if padLen > maxPad {
		padLen = maxPad
	}
	buf[headerLen] = framePadOnly
	if padLen > 0 {
		t.padRNG.fill(buf[headerLen+1 : headerLen+1+padLen])
	}
	return t.sealAndWriteLocked(1 + padLen)
}

func (t *TunnelConn) sealAndWriteLocked(plainLen int) error {
	if t.txSeq >= maxRecordSeq {
		t.exhausted.Store(true)
		return ErrSeqExhausted
	}
	buf := t.txBuf
	cipherLen := plainLen + t.tx.aead.Overhead()
	buf[0], buf[1], buf[2] = 0x17, 0x03, 0x03
	binary.BigEndian.PutUint16(buf[3:headerLen], uint16(cipherLen))

	nonceFor(&t.txNonce, &t.tx.iv, t.txSeq)
	t.tx.aead.Seal(buf[headerLen:headerLen], t.txNonce[:], buf[headerLen:headerLen+plainLen], buf[:headerLen])
	t.txSeq++
	if t.txSeq >= t.rotateAt.Load() {
		t.needRot.Store(true)
	}
	if t.txSeq >= maxRecordSeq {
		t.exhausted.Store(true)
	}
	_, err := t.raw.Write(buf[:headerLen+cipherLen])
	return err
}

func (t *TunnelConn) Close() error {
	if !t.closed.CompareAndSwap(false, true) {
		return nil
	}
	// 尽力发送优雅关闭帧后关闭底层连接，再归还缓冲池。
	if t.txMu.TryLock() {
		if t.txBuf != nil && t.txSeq < maxRecordSeq {
			_ = t.raw.SetWriteDeadline(time.Now().Add(200 * time.Millisecond))
			t.txBuf[headerLen] = frameClose
			_ = t.sealAndWriteLocked(1)
		}
		if t.txBuf != nil {
			recordPool.Put(t.txBuf)
			t.txBuf = nil
		}
		t.txMu.Unlock()
	}
	err := t.raw.Close()
	t.rxMu.Lock()
	t.rxData = nil
	if t.rxBuf != nil {
		recordPool.Put(t.rxBuf)
		t.rxBuf = nil
	}
	t.rxMu.Unlock()
	t.txMu.Lock()
	if t.txBuf != nil {
		recordPool.Put(t.txBuf)
		t.txBuf = nil
	}
	t.txMu.Unlock()
	return err
}

func (t *TunnelConn) LocalAddr() net.Addr                { return t.raw.LocalAddr() }
func (t *TunnelConn) RemoteAddr() net.Addr               { return t.raw.RemoteAddr() }
func (t *TunnelConn) SetDeadline(d time.Time) error      { return t.raw.SetDeadline(d) }
func (t *TunnelConn) SetReadDeadline(d time.Time) error  { return t.raw.SetReadDeadline(d) }
func (t *TunnelConn) SetWriteDeadline(d time.Time) error { return t.raw.SetWriteDeadline(d) }

func nonceFor(dst, iv *[12]byte, seq uint64) {
	*dst = *iv
	var s [8]byte
	binary.BigEndian.PutUint64(s[:], seq)
	for i := range 8 {
		dst[4+i] ^= s[i]
	}
}

func initialH2Control(p []byte) bool {
	if len(p) < len(h2ClientPreface) || len(p) > 4096 || string(p[:len(h2ClientPreface)]) != h2ClientPreface {
		return false
	}
	for p = p[len(h2ClientPreface):]; len(p) > 0; {
		if len(p) < 9 || (p[3] != 4 && p[3] != 8) {
			return false
		}
		n := int(binary.BigEndian.Uint32(p[:4])>>8) + 9
		if n > len(p) {
			return false
		}
		p = p[n:]
	}
	return true
}

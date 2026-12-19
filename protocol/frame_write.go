package protocol

import (
	"encoding/binary"
	"errors"
	"io"
	"time"

	"github.com/orgmio/mio/internal/tlsrecord"
	"github.com/orgmio/mio/protocol/padding"
)

// writeFrame 把一个帧封装成一条记录写出，padLength 超出记录容量的部分会被截掉。写失败时会话随之关闭。
// 记录在会话自己的缓冲里拼好后原地加密，不分配内存。填充为全零：它在密文里，外面看不到内容，只看得到长度。
func (s *Session) writeFrame(typ byte, id uint32, payload []byte, padLength int) error {
	select {
	case s.writeMu <- struct{}{}:
		defer func() { <-s.writeMu }()
	case <-s.done:
		return s.closeError()
	}
	now := time.Now()
	if err := s.ensureWriteDeadline(now, now.Add(sessionWriteTimeout), false); err != nil {
		return err
	}
	return s.writeFrameLocked(typ, id, payload, padLength)
}

const sessionWriteTimeout = 10 * time.Second

// ensureWriteDeadline 仅在截止时间缩短或距上次设置已过半时才更新底层套接字的写入截止时间，避免每帧修改 runtime timer。
// 调用方须持有 s.writeMu（或同时持有流的锁）。
func (s *Session) ensureWriteDeadline(now, desired time.Time, hasStreamDeadline bool) error {
	if curNano := s.connWriteDeadline.Load(); curNano != 0 {
		if curNano == desired.UnixNano() {
			return nil
		}
		if !hasStreamDeadline {
			cur := time.Unix(0, curNano)
			if !cur.Before(now.Add(sessionWriteTimeout/2)) && !desired.Before(cur) {
				return nil
			}
		}
	}
	if err := s.conn.SetWriteDeadline(desired); err != nil {
		s.connWriteDeadline.Store(0)
		return err
	}
	s.connWriteDeadline.Store(desired.UnixNano())
	return nil
}

// 调用 writeFrameLocked 前，须持有会话的写入锁并设置底层连接的写入截止时间。
func (s *Session) writeFrameLocked(typ byte, id uint32, payload []byte, padLength int) error {
	if s.sendSeq >= maxRecordsPerKey {
		s.closeWithError(errRecordLimit)
		return errRecordLimit
	}
	if len(payload) > MaxFramePayload {
		return errors.New("frame payload too large")
	}
	padLength = max(0, min(padLength, MaxFramePayload-len(payload)))
	plainSize := FrameHeaderSize + len(payload) + padLength

	overhead := s.send.Overhead()
	recordSize := tlsrecord.HeaderSize + plainSize + overhead
	if cap(s.writeBuf) < recordSize {
		s.writeBuf = make([]byte, maxWriteBatchFrames*(tlsrecord.HeaderSize+FrameHeaderSize+MaxFramePayload+overhead))
	}
	record := s.writeBuf[:recordSize]
	header := record[:tlsrecord.HeaderSize]
	header[0], header[1], header[2] = tlsrecord.TypeAppData, 0x03, 0x03
	binary.BigEndian.PutUint16(header[3:], uint16(plainSize+overhead))
	plain := record[tlsrecord.HeaderSize : tlsrecord.HeaderSize+plainSize]
	plain[0] = typ
	binary.BigEndian.PutUint32(plain[1:5], id)
	binary.BigEndian.PutUint16(plain[5:FrameHeaderSize], uint16(len(payload)))
	copy(plain[FrameHeaderSize:], payload)
	if padLength > 0 {
		clear(plain[FrameHeaderSize+len(payload):])
	}
	s.send.Seal(plain[:0], seqNonce(&s.sendNonce, s.sendSeq), plain, header)
	s.sendSeq++
	if s.sendSeq >= recordRetireThreshold && !s.retiring.Load() {
		s.retiring.Store(true)
	}
	if err := writeAll(s.conn, record); err != nil {
		s.closeWithError(err)
		return err
	}
	return nil
}

// writeDataBatchLocked 把不超过 maxWriteBatchPayload 的数据切分成多条 data 帧，连续原地加密进 writeBuf 后一次写出。
func (s *Session) writeDataBatchLocked(id uint32, payload []byte, baseDataFrames uint64, firstPad *padding.Range) error {
	numFrames := (len(payload) + MaxFramePayload - 1) / MaxFramePayload
	if s.sendSeq+uint64(numFrames) > maxRecordsPerKey {
		s.closeWithError(errRecordLimit)
		return errRecordLimit
	}
	overhead := s.send.Overhead()
	maxRecordSize := tlsrecord.HeaderSize + FrameHeaderSize + MaxFramePayload + overhead
	if cap(s.writeBuf) < numFrames*maxRecordSize {
		s.writeBuf = make([]byte, maxWriteBatchFrames*maxRecordSize)
	}

	off := 0
	for i := 0; len(payload) > 0; i++ {
		chunkLen := min(len(payload), MaxFramePayload)
		chunk := payload[:chunkLen]
		payload = payload[chunkLen:]

		var padLength int
		if i == 0 && firstPad != nil {
			padLength, _ = padding.RandomInt(firstPad.Minimum, firstPad.Maximum)
		} else {
			padLength = s.paddingLength(FrameData, chunkLen, baseDataFrames+uint64(i))
		}
		padLength = max(0, min(padLength, MaxFramePayload-chunkLen))
		plainSize := FrameHeaderSize + chunkLen + padLength
		recordSize := tlsrecord.HeaderSize + plainSize + overhead

		record := s.writeBuf[off : off+recordSize]
		header := record[:tlsrecord.HeaderSize]
		header[0], header[1], header[2] = tlsrecord.TypeAppData, 0x03, 0x03
		binary.BigEndian.PutUint16(header[3:], uint16(plainSize+overhead))
		plain := record[tlsrecord.HeaderSize : tlsrecord.HeaderSize+plainSize]
		plain[0] = FrameData
		binary.BigEndian.PutUint32(plain[1:5], id)
		binary.BigEndian.PutUint16(plain[5:FrameHeaderSize], uint16(chunkLen))
		copy(plain[FrameHeaderSize:], chunk)
		if padLength > 0 {
			clear(plain[FrameHeaderSize+chunkLen:])
		}
		s.send.Seal(plain[:0], seqNonce(&s.sendNonce, s.sendSeq), plain, header)
		s.sendSeq++
		off += recordSize
	}
	if s.sendSeq >= recordRetireThreshold && !s.retiring.Load() {
		s.retiring.Store(true)
	}
	if err := writeAll(s.conn, s.writeBuf[:off]); err != nil {
		s.closeWithError(err)
		return err
	}
	return nil
}

func writeAll(w io.Writer, p []byte) error {
	for len(p) > 0 {
		n, err := w.Write(p)
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
		p = p[n:]
	}
	return nil
}

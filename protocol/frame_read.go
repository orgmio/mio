package protocol

import (
	"encoding/binary"
	"errors"
	"io"

	"github.com/orgmio/mio/internal/tlsrecord"
)

// readFrame 读取并原地解密一条记录；返回的负载在下一次 readFrame 前有效。
// skipForeign 为 true 时跳过解不开的记录（握手期真站发来的记录）。
func (s *Session) readFrame(skipForeign bool) (typ byte, id uint32, payload []byte, err error) {
	header := s.readHeader[:]
	for {
		if _, err := io.ReadFull(s.reader, header); err != nil {
			return 0, 0, nil, err
		}
		if s.recvSeq >= maxRecordsPerKey {
			return 0, 0, nil, errRecordLimit
		}
		if !tlsrecord.ValidHeader(header) {
			return 0, 0, nil, errors.New("invalid record header")
		}
		isAppDataV12 := header[0] == tlsrecord.TypeAppData && header[1] == 0x03 && header[2] == 0x03
		if !isAppDataV12 && !skipForeign {
			return 0, 0, nil, errors.New("invalid record header")
		}
		length := int(binary.BigEndian.Uint16(header[3:]))
		if cap(s.readBuf) < length {
			s.readBuf = make([]byte, tlsrecord.MaxBody)
		}
		body := s.readBuf[:length]
		if _, err := io.ReadFull(s.reader, body); err != nil {
			return 0, 0, nil, err
		}
		if !isAppDataV12 {
			continue
		}
		plain, err := s.recv.Open(body[:0], seqNonce(&s.recvNonce, s.recvSeq), body, header)
		if err != nil {
			if skipForeign {
				continue
			}
			return 0, 0, nil, errors.New("decrypt record failed")
		}
		s.recvSeq++
		if s.recvSeq >= recordRetireThreshold && !s.retiring.Load() {
			s.retiring.Store(true)
		}
		if len(plain) < FrameHeaderSize {
			return 0, 0, nil, errors.New("short frame")
		}
		payloadLength := int(binary.BigEndian.Uint16(plain[5:FrameHeaderSize]))
		if payloadLength > len(plain)-FrameHeaderSize {
			return 0, 0, nil, errors.New("invalid frame payload length")
		}
		return plain[0], binary.BigEndian.Uint32(plain[1:5]), plain[FrameHeaderSize : FrameHeaderSize+payloadLength], nil
	}
}

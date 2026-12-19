// Package tlsrecord 解析与转发 TLS 记录，供 mio 的伪装转发和帧层共用。
package tlsrecord

import (
	"bufio"
	"encoding/binary"
	"errors"
	"io"
	"os"
)

const (
	TypeHandshake = 0x16
	TypeAppData   = 0x17

	HeaderSize = 5
	MaxBody    = 16384 + 256

	HandshakeClientHello = 0x01
	HandshakeServerHello = 0x02
)

// HelloRetryRequestRandom 是 RFC 8446 §4.1.3 规定的 HelloRetryRequest 特殊 ServerHello.random。
var HelloRetryRequestRandom = []byte{
	0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11,
	0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
	0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e,
	0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
}

// ErrAuthenticated 表示 CopyRecords 的 inspect 认出了认证记录并停止转发。
var ErrAuthenticated = errors.New("authenticated")

// Action 是 CopyRecords 的 inspect 对一条记录的处置。
type Action int

const (
	Forward        Action = iota // 转发这条记录，继续检查后面的记录
	Claim                        // 吞掉这条记录，以 ErrAuthenticated 结束
	ForwardRecords               // 转发这条记录，随后仅转发完整记录，不再检查内容
)

// ValidHeader 判断 5 字节记录头是否像一条 TLS 记录。
func ValidHeader(header []byte) bool {
	return len(header) >= HeaderSize && validPrefix(header)
}

func validPrefix(h []byte) bool {
	return (len(h) < 1 || h[0] >= 0x14 && h[0] <= TypeAppData) &&
		(len(h) < 2 || h[1] == 3) && (len(h) < 3 || h[2] >= 1 && h[2] <= 4) &&
		(len(h) < 4 || int(h[3])<<8 <= MaxBody) &&
		(len(h) < HeaderSize || int(binary.BigEndian.Uint16(h[3:])) <= MaxBody)
}

// CleanEOF 判断 CopyRecords 的返回值是否表示 src 正常结束（对端发了 FIN），而不是读写出错。
func CleanEOF(err error) bool {
	return err == nil || errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF)
}

// CopyRecords 转发普通字节并检查每条完整 TLS 记录。partial 只在等待残缺记录时启用读超时。
func CopyRecords(dst io.Writer, src *bufio.Reader, partial func(bool), inspect func(header, body []byte) Action) error {
	buf := make([]byte, HeaderSize+MaxBody)
records:
	for {
		if _, err := src.Peek(1); err != nil {
			return err
		}
		// 批量跳过非 TLS 字节，保留可能跨越两次读取的记录头。
		data, _ := src.Peek(src.Buffered())
		skip := 0
		for skip < len(data) && !validPrefix(data[skip:]) {
			skip++
		}
		if skip > 0 {
			if _, err := dst.Write(data[:skip]); err != nil {
				return err
			}
			src.Discard(skip)
			continue
		}
		waiting := len(data) < HeaderSize
		if waiting {
			partial(true)
		}
		// 逐字节确认残缺记录头，避免非 TLS 短请求一直等待。
		for len(data) < HeaderSize && validPrefix(data) {
			next, err := src.Peek(len(data) + 1)
			data = next
			if err != nil {
				partial(false)
				if !CleanEOF(err) && !errors.Is(err, os.ErrDeadlineExceeded) {
					return err
				}
				if _, writeErr := dst.Write(data); writeErr != nil {
					return writeErr
				}
				src.Discard(len(data))
				if CleanEOF(err) {
					return err
				}
				continue records
			}
		}
		if !ValidHeader(data) {
			if waiting {
				partial(false)
			}
			continue
		}
		size := HeaderSize + int(binary.BigEndian.Uint16(data[3:]))
		if !waiting && src.Buffered() < size {
			partial(true)
			waiting = true
		}
		record := buf[:size]
		n, err := io.ReadFull(src, record)
		if waiting {
			partial(false)
		}
		if err != nil {
			// 认证接管主动关闭真站连接时，不向客户端发残缺记录。
			if !CleanEOF(err) && !errors.Is(err, os.ErrDeadlineExceeded) {
				return err
			}
			if _, writeErr := dst.Write(record[:n]); writeErr != nil {
				return writeErr
			}
			if CleanEOF(err) {
				return err
			}
			continue
		}
		action := inspect(record[:HeaderSize], record[HeaderSize:])
		if action == Claim {
			return ErrAuthenticated
		}
		if _, err := dst.Write(record); err != nil {
			return err
		}
		if action == ForwardRecords {
			return forwardRecords(dst, src, buf)
		}
	}
}

// forwardRecords 用于真实 ServerHello 之后。整条记录到齐才写出，接管时丢弃
// 尚未读完的记录，避免客户端把 Ready 帧当成真站记录的剩余内容。
// 等待分段期间由外层双向空闲计时器回收连接。
func forwardRecords(dst io.Writer, src io.Reader, buf []byte) error {
	header := buf[:HeaderSize]
	for {
		if _, err := io.ReadFull(src, header); err != nil {
			return err
		}
		if !ValidHeader(header) {
			return errors.New("invalid TLS record after ServerHello")
		}
		size := HeaderSize + int(binary.BigEndian.Uint16(header[3:]))
		if _, err := io.ReadFull(src, buf[HeaderSize:size]); err != nil {
			return err
		}
		if _, err := dst.Write(buf[:size]); err != nil {
			return err
		}
	}
}

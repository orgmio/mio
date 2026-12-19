package protocol

import (
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"strconv"
)

// MaxDatagramSize 包含编码后的地址，并为 IPv4 SOCKS5 UDP 数据报的
// 保留字段和分片字段留出 3 个字节。
const MaxDatagramSize = 65504

const minDatagramSize = 5 // 地址类型、域名长度、1 字节域名和端口。

var errDatagramSize = errors.New("invalid mio UDP datagram size")

// DatagramPrefix 是发送时预留的可写空间，QUIC 写入关联编号，TCP 使用末尾两字节写入长度。
const DatagramPrefix = 4

// WriteDatagramInPlace 发送 [预留前缀][地址][负载]，无需复制数据报。
func WriteDatagramInPlace(w io.Writer, packet []byte) error {
	n := len(packet) - DatagramPrefix
	if n < minDatagramSize || n > MaxDatagramSize {
		return errDatagramSize
	}
	frame := packet[DatagramPrefix-2:]
	binary.BigEndian.PutUint16(frame, uint16(n))
	return writeAll(w, frame)
}

// ReadDatagram 将地址及其 UDP 负载读入调用方提供的缓冲区。
func ReadDatagram(r io.Reader, buf []byte) ([]byte, error) {
	if len(buf) < minDatagramSize {
		return nil, errDatagramSize
	}
	if _, err := io.ReadFull(r, buf[:2]); err != nil {
		return nil, err
	}
	size := int(binary.BigEndian.Uint16(buf[:2]))
	if size < minDatagramSize || size > MaxDatagramSize || size > len(buf) {
		return nil, errDatagramSize
	}
	if _, err := io.ReadFull(r, buf[:size]); err != nil {
		return nil, err
	}
	return buf[:size], nil
}

// SplitDatagram 返回原数据报中的地址头和负载。无效数据报返回 nil 地址头。
func SplitDatagram(b []byte) (header, payload []byte) {
	if len(b) < minDatagramSize || len(b) > MaxDatagramSize {
		return nil, nil
	}
	var n int
	switch b[0] {
	case addrIPv4:
		n = 7
	case addrIPv6:
		n = 19
	case addrDomain:
		if b[1] == 0 {
			return nil, nil
		}
		n = 4 + int(b[1])
	default:
		return nil, nil
	}
	if n > len(b) {
		return nil, nil
	}
	return b[:n:n], b[n:]
}

// DatagramAddrPort 将 SplitDatagram 返回的 IP 地址头直接解码为端点。
func DatagramAddrPort(h []byte) netip.AddrPort {
	if len(h) == 7 && h[0] == addrIPv4 {
		return netip.AddrPortFrom(netip.AddrFrom4([4]byte(h[1:5])), binary.BigEndian.Uint16(h[5:]))
	}
	if len(h) == 19 && h[0] == addrIPv6 {
		return netip.AddrPortFrom(netip.AddrFrom16([16]byte(h[1:17])).Unmap(), binary.BigEndian.Uint16(h[17:]))
	}
	return netip.AddrPort{}
}

// DatagramTarget 仅在第一次拨号时将已校验的地址头转换为字符串。
func DatagramTarget(h []byte) string {
	if len(h) >= 5 && h[0] == addrDomain && len(h) == int(h[1])+4 {
		return net.JoinHostPort(string(h[2:len(h)-2]), strconv.Itoa(int(binary.BigEndian.Uint16(h[len(h)-2:]))))
	}
	if ap := DatagramAddrPort(h); ap.IsValid() {
		return ap.String()
	}
	return ""
}

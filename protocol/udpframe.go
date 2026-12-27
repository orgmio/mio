package protocol

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
)

// ErrDatagramTooLarge 表示单个 UDP 数据报超出传输层单包或分片上限，应丢弃该包而不终止会话。
var ErrDatagramTooLarge = errors.New("datagram exceeds limit")

const (
	atypIPv4   byte = 0x01
	atypDomain byte = 0x03
	atypIPv6   byte = 0x04

	maxUDPPayload = 65504
)

// EncodeUDPFrame 将目标地址与负载按 v4 HTTP/2 UDP 分包格式写入 dst，返回写入字节数。
func EncodeUDPFrame(dst []byte, addr string, payload []byte) (int, error) {
	if len(payload) > maxUDPPayload {
		return 0, fmt.Errorf("%w: UDP payload too large", ErrDatagramTooLarge)
	}
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return 0, fmt.Errorf("%w: %v", ErrInvalidRequest, err)
	}
	port, err := strconv.ParseUint(portStr, 10, 16)
	if err != nil || port == 0 {
		return 0, fmt.Errorf("%w: invalid UDP target port", ErrInvalidRequest)
	}
	var headLen int
	if ip, err := netip.ParseAddr(host); err == nil {
		ip = ip.Unmap()
		if ip.Is4() {
			headLen = 1 + 4 + 2 + 2
			if len(dst) < headLen+len(payload) {
				return 0, io.ErrShortBuffer
			}
			dst[0] = atypIPv4
			a4 := ip.As4()
			copy(dst[1:5], a4[:])
		} else {
			headLen = 1 + 16 + 2 + 2
			if len(dst) < headLen+len(payload) {
				return 0, io.ErrShortBuffer
			}
			dst[0] = atypIPv6
			a16 := ip.As16()
			copy(dst[1:17], a16[:])
		}
	} else {
		if len(host) == 0 || len(host) > 255 {
			return 0, fmt.Errorf("%w: invalid UDP target domain", ErrInvalidRequest)
		}
		headLen = 1 + 1 + len(host) + 2 + 2
		if len(dst) < headLen+len(payload) {
			return 0, io.ErrShortBuffer
		}
		dst[0] = atypDomain
		dst[1] = byte(len(host))
		copy(dst[2:2+len(host)], host)
	}
	binary.BigEndian.PutUint16(dst[headLen-4:headLen-2], uint16(port))
	binary.BigEndian.PutUint16(dst[headLen-2:headLen], uint16(len(payload)))
	copy(dst[headLen:], payload)
	return headLen + len(payload), nil
}

// EncodeUDPAddrPortFrame 将已知 IP:Port 与负载编码为 UDP 帧，避免热路径重复字符串解析。
func EncodeUDPAddrPortFrame(dst []byte, ap netip.AddrPort, payload []byte) (int, error) {
	if !ap.IsValid() || ap.Port() == 0 {
		return 0, errors.New("invalid UDP source address")
	}
	if len(payload) > maxUDPPayload {
		return 0, fmt.Errorf("%w: UDP payload too large", ErrDatagramTooLarge)
	}
	ip := ap.Addr().Unmap()
	var headLen int
	if ip.Is4() {
		headLen = 1 + 4 + 2 + 2
		if len(dst) < headLen+len(payload) {
			return 0, io.ErrShortBuffer
		}
		dst[0] = atypIPv4
		a4 := ip.As4()
		copy(dst[1:5], a4[:])
	} else {
		headLen = 1 + 16 + 2 + 2
		if len(dst) < headLen+len(payload) {
			return 0, io.ErrShortBuffer
		}
		dst[0] = atypIPv6
		a16 := ip.As16()
		copy(dst[1:17], a16[:])
	}
	binary.BigEndian.PutUint16(dst[headLen-4:headLen-2], ap.Port())
	binary.BigEndian.PutUint16(dst[headLen-2:headLen], uint16(len(payload)))
	copy(dst[headLen:], payload)
	return headLen + len(payload), nil
}

// ReadUDPFrame 从流中读取一条 UDP 分包，payload 写入 buf 并返回目标地址与实际长度。
func ReadUDPFrame(r io.Reader, buf []byte) (addr string, ap netip.AddrPort, n int, err error) {
	var head [260]byte
	if _, err = io.ReadFull(r, head[:1]); err != nil {
		return "", netip.AddrPort{}, 0, err
	}
	switch head[0] {
	case atypIPv4:
		if _, err = io.ReadFull(r, head[:8]); err != nil {
			return "", netip.AddrPort{}, 0, err
		}
		port := binary.BigEndian.Uint16(head[4:6])
		plen := int(binary.BigEndian.Uint16(head[6:8]))
		if port == 0 || plen > maxUDPPayload || plen > len(buf) {
			return "", netip.AddrPort{}, 0, ErrInvalidRequest
		}
		if _, err = io.ReadFull(r, buf[:plen]); err != nil {
			return "", netip.AddrPort{}, 0, err
		}
		ip := netip.AddrFrom4([4]byte(head[:4]))
		ap = netip.AddrPortFrom(ip, port)
		return ap.String(), ap, plen, nil
	case atypIPv6:
		if _, err = io.ReadFull(r, head[:20]); err != nil {
			return "", netip.AddrPort{}, 0, err
		}
		port := binary.BigEndian.Uint16(head[16:18])
		plen := int(binary.BigEndian.Uint16(head[18:20]))
		if port == 0 || plen > maxUDPPayload || plen > len(buf) {
			return "", netip.AddrPort{}, 0, ErrInvalidRequest
		}
		if _, err = io.ReadFull(r, buf[:plen]); err != nil {
			return "", netip.AddrPort{}, 0, err
		}
		ip := netip.AddrFrom16([16]byte(head[:16]))
		ap = netip.AddrPortFrom(ip, port)
		return ap.String(), ap, plen, nil
	case atypDomain:
		if _, err = io.ReadFull(r, head[:1]); err != nil {
			return "", netip.AddrPort{}, 0, err
		}
		dlen := int(head[0])
		if dlen == 0 {
			return "", netip.AddrPort{}, 0, ErrInvalidRequest
		}
		if _, err = io.ReadFull(r, head[:dlen+4]); err != nil {
			return "", netip.AddrPort{}, 0, err
		}
		port := binary.BigEndian.Uint16(head[dlen : dlen+2])
		plen := int(binary.BigEndian.Uint16(head[dlen+2 : dlen+4]))
		if port == 0 || plen > maxUDPPayload || plen > len(buf) {
			return "", netip.AddrPort{}, 0, ErrInvalidRequest
		}
		if _, err = io.ReadFull(r, buf[:plen]); err != nil {
			return "", netip.AddrPort{}, 0, err
		}
		return net.JoinHostPort(string(head[:dlen]), strconv.Itoa(int(port))), netip.AddrPort{}, plen, nil
	default:
		return "", netip.AddrPort{}, 0, ErrInvalidRequest
	}
}

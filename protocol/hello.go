package protocol

import (
	"bufio"
	"encoding/binary"
	"net"
)

var retryRandom = [32]byte{
	0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11,
	0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
	0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e,
	0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
}

// 只保留握手头、旧版版本号和随机数，允许跨 TCP 分段和 TLS 记录。
type hello struct {
	header           [headerLen]byte
	prefix           [38]byte
	have, used, left int
	skip             int
	ready, invalid   bool
}

func (h *hello) feed(p []byte, kind byte) {
	for len(p) > 0 && !h.ready && !h.invalid {
		if h.have < headerLen {
			n := copy(h.header[h.have:], p)
			h.have += n
			p = p[n:]
			if h.have < headerLen {
				return
			}
			h.left = int(binary.BigEndian.Uint16(h.header[3:]))
			if h.header[1] != 3 || h.left == 0 || h.left > maxRecord || (h.header[0] != 22 && h.header[0] != 20) {
				h.invalid = true
				return
			}
		}
		n := min(len(p), h.left)
		if h.header[0] == 22 {
			h.handshake(p[:n], kind)
		}
		p = p[n:]
		h.left -= n
		if h.left == 0 {
			h.have = 0
		}
	}
}

func (h *hello) handshake(p []byte, kind byte) {
	for len(p) > 0 {
		if h.skip > 0 {
			n := min(h.skip, len(p))
			h.skip -= n
			p = p[n:]
			continue
		}
		n := copy(h.prefix[h.used:], p)
		h.used += n
		p = p[n:]
		if h.used < len(h.prefix) {
			return
		}
		length := int(binary.BigEndian.Uint32(h.prefix[:4]) & 0xffffff)
		if h.prefix[0] != kind || length < 34 {
			h.invalid = true
			return
		}
		if kind != 2 || h.random() != retryRandom {
			h.ready = true
			return
		}
		// 重试消息的剩余部分也可能横跨多条记录。
		h.skip = length - 34
		h.used = 0
	}
}

func (h *hello) random() [32]byte { return [32]byte(h.prefix[6:]) }

func saltFor(client, server [32]byte) (salt [64]byte) {
	copy(salt[:], client[:])
	copy(salt[32:], server[:])
	return salt
}

func peekRecord(r *bufio.Reader) ([]byte, error) {
	h, err := r.Peek(headerLen)
	if err != nil {
		return nil, err
	}
	n := int(binary.BigEndian.Uint16(h[3:]))
	if h[1] != 3 || n == 0 || n > maxRecord {
		return nil, ErrInvalidRequest
	}
	return r.Peek(headerLen + n)
}

// 每次最多交给标准库一条 TLS 记录，后续记录留在同一个 reader 中。
type handshakeConn struct {
	net.Conn
	r              *bufio.Reader
	left           int
	client, server hello
}

func (c *handshakeConn) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if c.left == 0 {
		record, err := peekRecord(c.r)
		if err != nil {
			return 0, err
		}
		c.left = len(record)
		c.server.feed(record, 2)
	}
	n, err := c.r.Read(p[:min(len(p), c.left)])
	c.left -= n
	return n, err
}

func (c *handshakeConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	c.client.feed(p[:n], 1)
	return n, err
}

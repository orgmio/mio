package client

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"sync"
	"time"

	"github.com/orgmio/mio/protocol"
)

func (d *Dialer) dialUDP(ctx context.Context) (net.Conn, *protocol.DatagramMux, uint32, <-chan []byte, func(), error) {
	ctx, cancel := context.WithTimeout(ctx, dialTimeLimit)
	defer cancel()
	stop := context.AfterFunc(d.ctx, cancel)
	defer stop()
	stream, mux, err := d.dialWithMux(ctx, protocol.StreamRequest{UDPAssociate: true})
	if err != nil {
		return nil, nil, 0, nil, nil, err
	}
	if mux == nil {
		return stream, nil, 0, nil, nil, nil
	}
	id, err := readAssociationID(ctx, stream)
	if err != nil {
		stream.Close()
		return nil, nil, 0, nil, nil, err
	}
	rx, unregister := mux.Register(id)
	if rx == nil {
		stream.Close()
		return nil, nil, 0, nil, nil, errors.New("invalid or unavailable UDP association")
	}
	return stream, mux, id, rx, unregister, nil
}

func readAssociationID(ctx context.Context, stream net.Conn) (uint32, error) {
	ctx, cancel := context.WithTimeout(ctx, replyTimeout)
	defer cancel()
	stop := context.AfterFunc(ctx, func() { stream.SetReadDeadline(time.Now()) })
	var b [4]byte
	_, err := io.ReadFull(stream, b[:])
	if !stop() || ctx.Err() != nil {
		return 0, ctx.Err()
	}
	return binary.BigEndian.Uint32(b[:]), err
}

// ListenUDP 建立 UDP 关联，供调用方在本地选择 IP 端点。
// WriteTo 接收的地址和 ReadFrom 返回的地址均为 UDP 端点，由 IP 地址和端口组成。
// QUIC 写超时会结束调用方的等待，已经交给底层的报文仍可能发出。
func (d *Dialer) ListenUDP(ctx context.Context) (net.PacketConn, error) {
	stream, mux, assocID, rx, unregister, err := d.dialUDP(ctx)
	if err != nil {
		return nil, err
	}
	c := &udpPacketConn{
		stream:     stream,
		mux:        mux,
		assocID:    assocID,
		rx:         rx,
		unregister: unregister,
		closed:     make(chan struct{}),
	}
	if mux != nil {
		go func() {
			var b [1]byte
			stream.Read(b[:])
			c.Close()
		}()
	}
	return c, nil
}

type udpPacketConn struct {
	stream                      net.Conn
	mux                         *protocol.DatagramMux
	assocID                     uint32
	rx                          <-chan []byte
	unregister                  func()
	closed                      chan struct{}
	closeOnce                   sync.Once
	closeErr                    error
	readDeadline, writeDeadline packetDeadline
	sends                       chan packetWrite
	writeResult                 chan error
	readMu                      sync.Mutex
	writeMu                     sync.Mutex
	buf                         []byte
	writeBuf                    []byte
}

func (c *udpPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	// 只有 TCP 分帧读取共享流和接收缓冲区。QUIC 每次接收独立的数据报。
	if c.mux == nil {
		c.readMu.Lock()
		defer c.readMu.Unlock()
	}
	for {
		var datagram []byte
		if c.mux != nil {
			expired := c.readDeadline.wait()
			if err := c.check(expired); err != nil {
				return 0, nil, err
			}
			select {
			case <-expired:
				return 0, nil, os.ErrDeadlineExceeded
			case <-c.mux.Done():
				return 0, nil, net.ErrClosed
			case <-c.closed:
				return 0, nil, net.ErrClosed
			case pkt, ok := <-c.rx:
				if !ok {
					return 0, nil, net.ErrClosed
				}
				datagram = pkt
			}
		} else {
			stream := udpStreamIO{Conn: c.stream}
			var err error
			if c.buf == nil {
				c.buf = make([]byte, protocol.MaxDatagramSize)
			}
			datagram, err = protocol.ReadDatagram(&stream, c.buf)
			if err != nil {
				stream.closeOnError(c, err)
				return 0, nil, err
			}
		}
		header, payload := protocol.SplitDatagram(datagram)
		if addr := protocol.DatagramAddrPort(header); addr.IsValid() {
			return copy(p, payload), net.UDPAddrFromAddrPort(addr), nil
		}
	}
}

// 数据报之间发生超时后可以继续收发。数据报传输到一半被中断可能使流失去同步，
// 因此会关闭 UDP 关联。
type udpStreamIO struct {
	net.Conn
	progress bool
}

func (s *udpStreamIO) Read(p []byte) (int, error) {
	n, err := s.Conn.Read(p)
	s.progress = s.progress || n > 0
	return n, err
}

func (s *udpStreamIO) Write(p []byte) (int, error) {
	n, err := s.Conn.Write(p)
	s.progress = s.progress || n > 0
	return n, err
}

func (s *udpStreamIO) closeOnError(c *udpPacketConn, err error) {
	var timeout net.Error
	if s.progress || !errors.As(err, &timeout) || !timeout.Timeout() {
		c.Close()
	}
}

func (c *udpPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	if addr == nil {
		return 0, errors.New("mio UDP requires an IP endpoint")
	}
	var target netip.AddrPort
	if udp, ok := addr.(*net.UDPAddr); ok {
		if udp == nil || udp.Port < 1 || udp.Port > 65535 {
			return 0, errors.New("invalid mio UDP destination")
		}
		target = udp.AddrPort()
	} else {
		target, _ = netip.ParseAddrPort(addr.String())
	}
	if !target.IsValid() || target.Addr().Zone() != "" || target.Port() == 0 {
		return 0, errors.New("invalid mio UDP destination")
	}
	ap := target.Addr().Unmap()
	var hdr [19]byte // 最大 IPv6: atyp(1) + addr(16) + port(2)
	var hdrLen int
	if ap.Is4() {
		hdr[0] = 1
		a4 := ap.As4()
		copy(hdr[1:5], a4[:])
		binary.BigEndian.PutUint16(hdr[5:7], target.Port())
		hdrLen = 7
	} else {
		hdr[0] = 4
		a16 := ap.As16()
		copy(hdr[1:17], a16[:])
		binary.BigEndian.PutUint16(hdr[17:19], target.Port())
		hdrLen = 19
	}
	if len(p) > protocol.MaxDatagramSize-hdrLen {
		return 0, errors.New("mio UDP datagram too large")
	}

	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	size := protocol.DatagramPrefix + hdrLen + len(p)
	if cap(c.writeBuf) < size {
		c.writeBuf = make([]byte, max(2048, size))
	}
	packet := c.writeBuf[:size]
	copy(packet[protocol.DatagramPrefix:], hdr[:hdrLen])
	copy(packet[protocol.DatagramPrefix+hdrLen:], p)
	if c.mux != nil {
		if err := c.sendPacket(packet); err != nil {
			return 0, err
		}
		return len(p), nil
	}
	stream := udpStreamIO{Conn: c.stream}
	if err := protocol.WriteDatagramInPlace(&stream, packet); err != nil {
		stream.closeOnError(c, err)
		return 0, err
	}
	return len(p), nil
}

func (c *udpPacketConn) Close() error {
	c.closeOnce.Do(func() {
		close(c.closed)
		if c.unregister != nil {
			c.unregister()
		}
		c.readDeadline.set(time.Time{})
		c.writeDeadline.set(time.Time{})
		c.closeErr = c.stream.Close()
	})
	return c.closeErr
}

func (c *udpPacketConn) LocalAddr() net.Addr { return c.stream.LocalAddr() }

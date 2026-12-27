package client

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/things-go/go-socks5"
	"github.com/things-go/go-socks5/statute"

	"github.com/orgmio/mio/v2/protocol"
)

// Association 对应一条控制连接，可同时收发多个目标的数据报。
// Send 返回后不得持有 payload。Close 必须能解除阻塞中的收发。
type Association interface {
	Send(addr string, payload []byte) error
	Receive(buf []byte) (int, netip.AddrPort, error)
	Close() error
}

var ErrTooLarge = protocol.ErrDatagramTooLarge

const (
	maxPacket = 65504 + 3
	udpIdle   = 5 * time.Second
)

var packets = sync.Pool{New: func() any { return new([65535]byte) }}

func (s *socks) associate(ctx context.Context, w io.Writer, req *socks5.Request) error {
	if !s.udp {
		return socks5.SendReply(w, statute.RepCommandNotSupported, nil)
	}
	local, ok := req.LocalAddr.(*net.TCPAddr)
	peer, tcp := req.RemoteAddr.(*net.TCPAddr)
	ctrl, connected := w.(net.Conn)
	if !ok || !tcp || !connected || req.Reserved != 0 {
		return socks5.SendReply(w, statute.RepServerFailure, nil)
	}
	socket, err := net.ListenUDP("udp", &net.UDPAddr{IP: local.IP, Zone: local.Zone})
	if err != nil {
		return errors.Join(err, socks5.SendReply(w, statute.RepServerFailure, nil))
	}
	up, err := s.up.OpenUDP(ctx)
	if up == nil && err == nil {
		err = errors.New("upstream returned no UDP association")
	}
	if err != nil {
		return errors.Join(err, socket.Close(), socks5.SendReply(w, statute.RepServerFailure, nil))
	}
	if err := socks5.SendReply(w, statute.RepSuccess, socket.LocalAddr()); err != nil {
		return errors.Join(err, socket.Close(), up.Close())
	}

	r := relay{socket: socket, up: up, ip: peer.AddrPort().Addr().Unmap()}
	r.port.Store(uint32(req.DestAddr.Port))
	r.lastActive.Store(time.Now().UnixNano())
	timer := time.NewTimer(udpIdle)
	defer timer.Stop()
	done := make(chan error, 3)
	go func() { done <- r.send() }()
	go func() { done <- r.receive() }()
	go func() {
		_, err := io.Copy(io.Discard, req.Reader)
		done <- relayError(err)
	}()

	pending := 3
	for idle := false; pending == 3 && !idle; {
		select {
		case err = <-done:
			pending--
		case <-timer.C:
			rem := udpIdle - time.Since(time.Unix(0, r.lastActive.Load()))
			if rem <= 0 {
				idle = true
			} else {
				timer.Reset(rem)
			}
		}
	}
	closeErr := errors.Join(socket.Close(), up.Close(), ctrl.Close())
	for range pending {
		err = errors.Join(err, <-done)
	}
	return errors.Join(err, closeErr)
}

type relay struct {
	socket     *net.UDPConn
	up         Association
	ip         netip.Addr
	port       atomic.Uint32
	lastActive atomic.Int64
}

func (r *relay) send() error {
	buf := packets.Get().(*[65535]byte)
	defer packets.Put(buf)
	var header []byte
	var addr string
	for {
		n, src, err := r.socket.ReadFromUDPAddrPort(buf[:])
		if err != nil {
			return relayError(err)
		}
		port := r.port.Load()
		if src.Addr().Unmap() != r.ip || port != 0 && port != uint32(src.Port()) {
			continue
		}
		if n < 3 || n > maxPacket || buf[0] != 0 || buf[1] != 0 || buf[2] != 0 {
			continue
		}
		// 同一目标连续发包时复用已校验的完整地址头，避免逐包转换地址字符串。
		if header == nil || !bytes.HasPrefix(buf[:n], header) {
			packet, err := statute.ParseDatagram(buf[:n])
			if err != nil || packet.DstAddr.Port == 0 || (packet.DstAddr.IP == nil && packet.DstAddr.FQDN == "") {
				continue
			}
			header = append(header[:0], buf[:n-len(packet.Data)]...)
			addr = packet.DstAddr.String()
		}
		// 只有合法数据报才能确定客户端的来源端口。
		if port == 0 {
			r.port.Store(uint32(src.Port()))
		}
		if err := r.up.Send(addr, buf[len(header):n]); err != nil {
			if errors.Is(err, ErrTooLarge) || errors.Is(err, protocol.ErrInvalidRequest) {
				header = nil
				continue
			}
			return relayError(err)
		}
		r.lastActive.Store(time.Now().UnixNano())
	}
}

func (r *relay) receive() error {
	buf := packets.Get().(*[65535]byte)
	defer packets.Put(buf)
	// 为最长的 IPv6 地址头预留空间，IPv4 回包从缓冲区中间开始。
	const start = 22
	for {
		n, src, err := r.up.Receive(buf[start:])
		if err != nil {
			return relayError(err)
		}
		port := uint16(r.port.Load())
		if port == 0 || !src.IsValid() || src.Port() == 0 || n < 0 || n > len(buf)-start {
			continue
		}
		ip := src.Addr().Unmap()
		head := start - 6 - ip.BitLen()/8
		if start+n-head > maxPacket {
			continue
		}
		data := buf[head : start+n]
		clear(data[:3])
		data[3] = statute.ATYPIPv6
		if ip.Is4() {
			data[3] = statute.ATYPIPv4
		}
		copy(data[4:], ip.AsSlice())
		binary.BigEndian.PutUint16(buf[start-2:start], src.Port())
		if _, err := r.socket.WriteToUDPAddrPort(data, netip.AddrPortFrom(r.ip, port)); err != nil {
			return relayError(err)
		}
		r.lastActive.Store(time.Now().UnixNano())
	}
}

func relayError(err error) error {
	if errors.Is(err, net.ErrClosed) || errors.Is(err, io.EOF) {
		return nil
	}
	return err
}

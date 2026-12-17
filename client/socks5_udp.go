package client

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync/atomic"
	"time"

	"github.com/orgmio/mio/protocol"
	"github.com/things-go/go-socks5"
	"github.com/things-go/go-socks5/statute"
)

const (
	socksUDPHeaderSize  = 3
	socksUDPIdleTimeout = 5 * time.Second
)

func (node *SOCKS5Node) associateUDP(ctx context.Context, writer io.Writer, request *socks5.Request) error {
	local, localOK := request.LocalAddr.(*net.TCPAddr)
	peer, peerOK := request.RemoteAddr.(*net.TCPAddr)
	if !localOK || !peerOK {
		return socks5.SendReply(writer, statute.RepServerFailure, nil)
	}

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := context.AfterFunc(node.dialer.ctx, cancel)
	defer stop()
	go func() {
		// 在 UDP 关联存续期间，TCP 控制连接保持空闲。
		var unexpected [1]byte
		request.Reader.Read(unexpected[:])
		cancel()
	}()

	relay, err := net.ListenUDP("udp", &net.UDPAddr{IP: local.IP, Zone: local.Zone})
	if err != nil {
		return socks5.SendReply(writer, statute.RepServerFailure, nil)
	}
	defer relay.Close()
	tunnel, mux, assocID, rx, unregister, err := node.dialer.dialUDP(ctx)
	if err != nil {
		return socks5.SendReply(writer, statute.RepServerFailure, nil)
	}
	if unregister != nil {
		defer unregister()
	}
	defer tunnel.Close()
	unblock := context.AfterFunc(ctx, func() {
		relay.Close()
		tunnel.SetDeadline(time.Now())
	})
	defer unblock()

	if err := socks5.SendReply(writer, statute.RepSuccess, relay.LocalAddr()); err != nil {
		return err
	}
	relay.SetReadDeadline(time.Now().Add(socksUDPIdleTimeout))

	var client atomic.Pointer[netip.AddrPort]
	var forwardErr error
	sent := make(chan struct{})
	go func() {
		defer close(sent)
		defer cancel()
		forwardErr = forwardSOCKSDatagrams(relay, tunnel, mux, assocID, peer.AddrPort().Addr().Unmap(), request.RawDestAddr.Port, &client)
	}()

	reply := make([]byte, socksUDPHeaderSize+protocol.MaxDatagramSize)
	for {
		clear(reply[:socksUDPHeaderSize])
		var datagram []byte
		if mux != nil {
			select {
			case <-ctx.Done():
				<-sent
				return forwardErr
			case pkt, ok := <-rx:
				if !ok {
					cancel()
					<-sent
					return forwardErr
				}
				if len(pkt) > protocol.MaxDatagramSize {
					continue
				}
				n := copy(reply[socksUDPHeaderSize:], pkt)
				datagram = reply[socksUDPHeaderSize : socksUDPHeaderSize+n]
			}
		} else {
			var err error
			datagram, err = protocol.ReadDatagram(tunnel, reply[socksUDPHeaderSize:])
			if err != nil {
				cancel()
				<-sent
				if forwardErr != nil {
					return forwardErr
				}
				if errors.Is(err, io.EOF) || errors.Is(err, net.ErrClosed) {
					return nil
				}
				return err
			}
		}
		if _, _, err := protocol.ParseDatagram(datagram); err != nil {
			continue
		}
		if addr := client.Load(); addr != nil {
			relay.WriteToUDPAddrPort(reply[:socksUDPHeaderSize+len(datagram)], *addr)
		}
	}
}

func forwardSOCKSDatagrams(relay *net.UDPConn, tunnel net.Conn, mux *protocol.DatagramMux, assocID uint32, peer netip.Addr, port int, client *atomic.Pointer[netip.AddrPort]) error {
	// 多预留 1 个字节，用于识别超长或被截断的数据报。
	packet := make([]byte, socksUDPHeaderSize+protocol.MaxDatagramSize+1)
	for {
		n, addr, err := relay.ReadFromUDPAddrPort(packet)
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}
		if addr.Addr().Unmap() != peer || (port != 0 && int(addr.Port()) != port) {
			continue
		}
		if pinned := client.Load(); pinned != nil && *pinned != addr {
			continue
		}
		if n <= socksUDPHeaderSize || n == len(packet) || packet[0] != 0 || packet[1] != 0 || packet[2] != 0 {
			continue
		}
		datagram := packet[socksUDPHeaderSize:n]
		if _, _, err := protocol.ParseDatagram(datagram); err != nil {
			continue
		}
		if client.Load() == nil {
			client.Store(&addr)
		}
		if mux != nil {
			if err := mux.Send(assocID, datagram); err != nil {
				return err
			}
			continue
		}
		relay.SetReadDeadline(time.Now().Add(socksUDPIdleTimeout))
		tunnel.SetWriteDeadline(time.Now().Add(socksUDPIdleTimeout))
		err = protocol.WriteDatagram(tunnel, datagram)
		tunnel.SetWriteDeadline(time.Time{})
		if err != nil {
			return err
		}
	}
}

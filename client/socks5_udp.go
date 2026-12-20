package client

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"sync/atomic"
	"time"

	"github.com/apernet/quic-go"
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
	if mux != nil {
		// QUIC 数据报不经过控制流，单独监听对端结束关联的通知。
		go func() {
			var b [1]byte
			tunnel.Read(b[:])
			cancel()
		}()
	}

	if err := socks5.SendReply(writer, statute.RepSuccess, relay.LocalAddr()); err != nil {
		return err
	}
	var client socksUDPClient
	var forwardErr error
	sent := make(chan struct{})
	go func() {
		defer close(sent)
		defer cancel()
		forwardErr = forwardSOCKSDatagrams(relay, tunnel, mux, assocID, peer.AddrPort().Addr().Unmap(), request.RawDestAddr.Port, &client, socksUDPIdleTimeout)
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
		if h, _ := protocol.SplitDatagram(datagram); h == nil {
			continue
		}
		if addr := client.addr.Load(); addr != nil {
			if _, err := relay.WriteToUDPAddrPort(reply[:socksUDPHeaderSize+len(datagram)], *addr); err == nil {
				client.last.Store(time.Now().UnixNano())
			}
		}
	}
}

type socksUDPClient struct {
	addr atomic.Pointer[netip.AddrPort]
	last atomic.Int64
}

func forwardSOCKSDatagrams(relay *net.UDPConn, tunnel net.Conn, mux *protocol.DatagramMux, assocID uint32, peer netip.Addr, port int, client *socksUDPClient, idle time.Duration) error {
	// 只在原期限到达时检查双向活跃时间，避免每个包都重设读定时器。
	client.last.Store(time.Now().UnixNano())
	if err := relay.SetReadDeadline(time.Now().Add(idle)); err != nil {
		return err
	}

	// 多预留 1 个字节，用于识别超长或被截断的数据报。
	buf := make([]byte, protocol.DatagramPrefix+protocol.MaxDatagramSize+1)
	packet := buf[protocol.DatagramPrefix-socksUDPHeaderSize:]
	var refreshWrite time.Time
	for {
		n, addr, err := relay.ReadFromUDPAddrPort(packet)
		if err != nil {
			if errors.Is(err, os.ErrDeadlineExceeded) {
				deadline := time.Unix(0, client.last.Load()).Add(idle)
				if time.Now().Before(deadline) {
					if err := relay.SetReadDeadline(deadline); err != nil {
						return err
					}
					continue
				}
			}
			if errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}
		if addr.Addr().Unmap() != peer || (port != 0 && int(addr.Port()) != port) {
			continue
		}
		if pinned := client.addr.Load(); pinned != nil && *pinned != addr {
			continue
		}
		if n <= socksUDPHeaderSize || n == len(packet) || packet[0] != 0 || packet[1] != 0 || packet[2] != 0 {
			continue
		}
		datagram := packet[socksUDPHeaderSize:n]
		if h, _ := protocol.SplitDatagram(datagram); h == nil {
			continue
		}
		if client.addr.Load() == nil {
			pinned := addr
			client.addr.Store(&pinned)
		}
		now := time.Now()
		client.last.Store(now.UnixNano())
		frame := buf[:protocol.DatagramPrefix+len(datagram)]
		if mux != nil {
			if err := mux.SendInPlace(assocID, frame); err != nil {
				if _, ok := errors.AsType[*quic.DatagramTooLargeError](err); ok {
					continue
				}
				return err
			}
			continue
		}
		// TCP 关联独占这条流，持续发送时每秒最多更新一次写期限。
		if !now.Before(refreshWrite) {
			if err := tunnel.SetWriteDeadline(now.Add(socksUDPIdleTimeout)); err != nil {
				return err
			}
			refreshWrite = now.Add(time.Second)
		}
		if err := protocol.WriteDatagramInPlace(tunnel, frame); err != nil {
			return err
		}
	}
}

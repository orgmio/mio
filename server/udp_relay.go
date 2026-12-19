package server

import (
	"log/slog"
	"net"
	"net/netip"
	"time"
)

// openRelay 为这个客户端建立到真站的 UDP 连接，由收包循环登记后启动回包转发。
func (d *demux) openRelay() *net.UDPConn {
	dests := d.dest.Load()
	if dests == nil {
		return nil
	}
	var relay *net.UDPConn
	var err error
	for _, dest := range *dests {
		relay, err = net.DialUDP("udp", nil, dest)
		if err == nil {
			break
		}
	}
	if relay == nil {
		slog.Warn("inbound/mio: open udp connection to dest", "err", err)
		return nil
	}
	return relay
}

func (d *demux) readRelay(client netip.AddrPort, relay *net.UDPConn) {
	defer func() {
		relay.Close()
		d.mu.Lock()
		if f := d.flows[client]; f != nil && f.relay == relay {
			f.relay = nil
		}
		d.mu.Unlock()
	}()
	buf := make([]byte, maxUDPPacket)
	for {
		n, err := relay.Read(buf)
		if err != nil {
			return
		}
		d.mu.Lock()
		f := d.flows[client]
		if f == nil || f.relay != relay {
			d.mu.Unlock()
			return
		}
		f.last.Store(time.Now().UnixNano())
		d.relays.MoveToBack(f.element)
		d.mu.Unlock()
		d.sock.WriteToUDPAddrPort(buf[:n], client)
	}
}

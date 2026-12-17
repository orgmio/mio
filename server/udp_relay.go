package server

import (
	"log/slog"
	"net"
	"net/netip"
	"time"
)

// openRelay 为这个客户端建立到真站的 UDP 连接，并把真站的回包转回客户端。
func (d *demux) openRelay(client netip.AddrPort) *net.UDPConn {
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
	relay.SetReadDeadline(time.Now().Add(relayIdle))
	d.readers.Add(1)
	go func() {
		defer d.readers.Done()
		defer relay.Close()
		buf := make([]byte, packetSize)
		for {
			n, err := relay.Read(buf)
			if err != nil {
				return
			}
			if f := d.lookupRelay(client, relay); f != nil {
				f.last.Store(time.Now().UnixNano())
				relay.SetReadDeadline(time.Now().Add(relayIdle))
			}
			d.sock.WriteToUDPAddrPort(buf[:n], client)
		}
	}()
	return relay
}

func (d *demux) lookupRelay(client netip.AddrPort, relay *net.UDPConn) *flow {
	d.mu.RLock()
	defer d.mu.RUnlock()
	if f := d.flows[client]; f != nil && f.relay == relay {
		return f
	}
	return nil
}

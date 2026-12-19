//go:build !(linux || darwin || freebsd)

package server

import (
	"context"
	"log/slog"
	"time"
)

// readPackets 在不支持 x/net ReadBatch 的平台（如 Windows）上回落到逐包读取。
func (d *demux) readPackets(ctx context.Context) {
	p := getPacket()
	defer func() { putPacket(p) }()
	buf := make([]byte, maxUDPPacket)
	for {
		n, addr, err := d.sock.ReadFromUDP(buf)
		if err != nil {
			if ctx.Err() == nil {
				slog.Warn("inbound/mio: udp read", "err", err)
			}
			return
		}
		if addr == nil {
			continue
		}
		p.n, p.oobn, p.addr = n, 0, addr
		if n > packetSize {
			p.large = buf[:n]
		} else {
			copy(p.data[:], buf[:n])
		}
		if d.dispatch(p, time.Now()) {
			p = getPacket()
		}
	}
}

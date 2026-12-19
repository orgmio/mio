//go:build linux || darwin || freebsd

package server

import (
	"context"
	"log/slog"
	"net"
	"time"

	"golang.org/x/net/ipv4"
)

// readPackets 在支持的平台上用 ReadBatch 批量读取 UDP 数据报及控制消息。
func (d *demux) readPackets(ctx context.Context) {
	conn := ipv4.NewPacketConn(d.sock)
	msgs := make([]ipv4.Message, readBatch)
	pkts := make([]*udpPacket, readBatch)
	spill := make([][maxUDPPacket]byte, readBatch)
	for i := range msgs {
		pkts[i] = getPacket()
		msgs[i].Buffers = [][]byte{pkts[i].data[:], spill[i][packetSize:]}
		msgs[i].OOB = pkts[i].oob[:]
	}
	defer func() {
		for _, p := range pkts {
			putPacket(p)
		}
	}()
	for {
		n, err := conn.ReadBatch(msgs, 0)
		if err != nil {
			if ctx.Err() == nil {
				slog.Warn("inbound/mio: udp read", "err", err)
			}
			return
		}
		now := time.Now()
		for i := range n {
			addr, ok := msgs[i].Addr.(*net.UDPAddr)
			if !ok {
				continue
			}
			p := pkts[i]
			p.n, p.oobn, p.addr = msgs[i].N, msgs[i].NN, addr
			if p.n > packetSize {
				// 前 2 KiB 已直接写入池化小包，大包才需要拼接。
				copy(spill[i][:packetSize], p.data[:])
				p.large = spill[i][:p.n]
			}
			if d.dispatch(p, now) {
				pkts[i] = getPacket()
				msgs[i].Buffers[0] = pkts[i].data[:]
				msgs[i].OOB = pkts[i].oob[:]
			}
		}
	}
}

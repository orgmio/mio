//go:build linux || darwin || freebsd

package server

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"runtime"
	"syscall"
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
		n, err := readUDPBatch(d.sock, conn, msgs, spill[0][:])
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
		if err != nil {
			if ctx.Err() == nil {
				slog.Warn("inbound/mio: udp read", "err", err)
			}
			return
		}
	}
}

// Linux 的 ReadBatch 已使用 recvmmsg。Darwin 和 FreeBSD 每次只读一个包，
// 遇到大包时顺便取走已到达的突发数据，避免每个包都唤醒一次 QUIC 收包协程。
func readUDPBatch(sock *net.UDPConn, conn *ipv4.PacketConn, msgs []ipv4.Message, scratch []byte) (int, error) {
	if runtime.GOOS == "linux" {
		return conn.ReadBatch(msgs, 0)
	}
	// 首包直接用 net 读取，减少单包时 x/net 的临时分配。
	first := &msgs[0]
	size, oobn, flags, addr, err := sock.ReadMsgUDP(scratch, first.OOB)
	if err != nil {
		return 0, err
	}
	first.N, first.NN, first.Flags, first.Addr = size, oobn, flags, addr
	// 首包的扩展缓冲直接引用 scratch 中的尾部。
	copy(first.Buffers[0], scratch[:size])
	first.Buffers[1] = scratch[len(first.Buffers[0]):]
	// 小包（例如下载方向的 ACK）直接交付，不额外调用 recvmsg。
	const bulkPacketSize = 1200
	if first.N < bulkPacketSize {
		return 1, nil
	}
	n := 1
	for n < len(msgs) {
		k, err := conn.ReadBatch(msgs[n:], syscall.MSG_DONTWAIT)
		if errors.Is(err, syscall.EAGAIN) {
			break
		}
		if err != nil || k == 0 {
			return n, err
		}
		n += k
	}
	return n, nil
}

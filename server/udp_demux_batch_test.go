//go:build linux || darwin || freebsd

package server

import (
	"bytes"
	"net"
	"testing"
	"time"

	"golang.org/x/net/ipv4"
)

// 一批已在内核队列里的数据报应一次交付，不能为了凑满一批而等待后续数据。
func TestReadQueuedPackets(t *testing.T) {
	sock, peer := listenLoopbackUDP(t), listenLoopbackUDP(t)
	conn := ipv4.NewPacketConn(sock)
	msgs := make([]ipv4.Message, readBatch)
	for i := range msgs {
		msgs[i].Buffers = [][]byte{make([]byte, packetSize), make([]byte, packetSize)}
		msgs[i].OOB = make([]byte, oobSize)
	}
	scratch := make([]byte, maxUDPPacket)
	msgs[0].Buffers[1] = scratch[packetSize:]
	for _, sizes := range [][]int{{1250, 1450, 2049, 35}, {2049, 1450, 2049, 35}, {1250}, {35}} {
		for i, size := range sizes {
			if _, err := peer.WriteToUDP(bytes.Repeat([]byte{byte(i + 1)}, size), sock.LocalAddr().(*net.UDPAddr)); err != nil {
				t.Fatal(err)
			}
		}
		sock.SetReadDeadline(time.Now().Add(time.Second))
		n, err := readUDPBatch(sock, conn, msgs, scratch)
		if err != nil || n != len(sizes) {
			t.Fatalf("read %d/%d queued packets: %v", n, len(sizes), err)
		}
		for i, m := range msgs[:n] {
			want := bytes.Repeat([]byte{byte(i + 1)}, sizes[i])
			if m.N != sizes[i] || m.Addr.String() != peer.LocalAddr().String() || !bytes.Equal(bytes.Join(m.Buffers, nil)[:m.N], want) {
				t.Fatalf("wrong datagram %d", i)
			}
		}
	}
}

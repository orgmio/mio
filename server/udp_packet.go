package server

import (
	"net"
	"sync"
)

const (
	// 大包使用收包循环的扩展缓冲，常规 QUIC 队列仅持有小缓冲。
	maxUDPPacket = 1 << 16
	packetSize   = 2048
	// oobSize 是控制消息缓冲的大小，与 quic-go 相同，装得下 ECN 和 数据包信息。
	oobSize = 128
	// readBatch 是一次 recvmmsg 最多读取的数据报数。
	readBatch = 32
)

// udpPacket 是从套接字读到的一个数据报，连同内核给的控制消息（ECN、数据包信息），放在池里复用。
type udpPacket struct {
	data  [packetSize]byte
	large []byte
	n     int
	oob   [oobSize]byte
	oobn  int
	addr  *net.UDPAddr // 内核给出的原始地址，原样交给 quic-go
}

var packetPool = sync.Pool{New: func() any { return new(udpPacket) }}

func getPacket() *udpPacket { return packetPool.Get().(*udpPacket) }
func putPacket(p *udpPacket) {
	p.large = nil
	p.addr = nil
	packetPool.Put(p)
}

func (p *udpPacket) payload() []byte {
	if p.n > packetSize {
		return p.large[:p.n]
	}
	return p.data[:p.n]
}

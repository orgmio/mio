package protocol

import (
	"context"
	"encoding/binary"
	"sync"
	"sync/atomic"
)

// DatagramConn 抽象支持不可靠数据报收发的底层连接（如 *quic.Conn）。
type DatagramConn interface {
	SendDatagram([]byte) error
	ReceiveDatagram(context.Context) ([]byte, error)
}

var muxBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, 4096)
		return &b
	},
}

// DatagramMux 在单条 QUIC 连接上按 4 字节 assocID 多路复用无序 UDP 数据报。
type DatagramMux struct {
	conn   DatagramConn
	mu     sync.RWMutex
	assocs map[uint32]chan []byte
	nextID atomic.Uint32
}

func NewDatagramMux(conn DatagramConn) *DatagramMux {
	return &DatagramMux{
		conn:   conn,
		assocs: make(map[uint32]chan []byte),
	}
}

// Run 持续接收底层无序数据报并分发到对应的 assocID 通道，直到 ctx 取消或连接关闭。
func (m *DatagramMux) Run(ctx context.Context) {
	for {
		pkt, err := m.conn.ReceiveDatagram(ctx)
		if err != nil {
			return
		}
		if len(pkt) < 4 {
			continue
		}
		id := binary.BigEndian.Uint32(pkt[:4])
		m.mu.RLock()
		ch := m.assocs[id]
		m.mu.RUnlock()
		if ch == nil {
			continue
		}
		select {
		case ch <- pkt[4:]:
		default:
			// 接收队列满时直接丢弃，保持无序 UDP 的非阻塞语义。
		}
	}
}

// Register 注册一个已知的 assocID（客户端使用）。
func (m *DatagramMux) Register(id uint32) (<-chan []byte, func()) {
	ch := make(chan []byte, 256)
	m.mu.Lock()
	m.assocs[id] = ch
	m.mu.Unlock()
	return ch, func() {
		m.mu.Lock()
		delete(m.assocs, id)
		m.mu.Unlock()
	}
}

// Allocate 分配并注册一个新的 assocID（服务端使用）。
func (m *DatagramMux) Allocate() (uint32, <-chan []byte, func()) {
	for {
		id := m.nextID.Add(1)
		if id == 0 {
			continue
		}
		ch := make(chan []byte, 256)
		m.mu.Lock()
		if _, exists := m.assocs[id]; exists {
			m.mu.Unlock()
			continue
		}
		m.assocs[id] = ch
		m.mu.Unlock()
		return id, ch, func() {
			m.mu.Lock()
			delete(m.assocs, id)
			m.mu.Unlock()
		}
	}
}

// Send 发送带 4 字节 assocID 前缀的无序数据报。
func (m *DatagramMux) Send(id uint32, payload []byte) error {
	need := 4 + len(payload)
	bp := muxBufPool.Get().(*[]byte)
	buf := *bp
	if cap(buf) < need {
		buf = make([]byte, need)
	} else {
		buf = buf[:need]
	}
	binary.BigEndian.PutUint32(buf[:4], id)
	copy(buf[4:], payload)
	err := m.conn.SendDatagram(buf)
	muxBufPool.Put(bp)
	return err
}

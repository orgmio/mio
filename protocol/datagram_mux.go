package protocol

import (
	"context"
	"encoding/binary"
	"net"
	"sync"
)

// DatagramConn 抽象支持不可靠数据报收发的底层连接（如 *quic.Conn）。
type DatagramConn interface {
	SendDatagram([]byte) error
	ReceiveDatagram(context.Context) ([]byte, error)
}

// DatagramMux 在单条 QUIC 连接上按 4 字节 assocID 多路复用无序 UDP 数据报。
type DatagramMux struct {
	conn   DatagramConn
	mu     sync.Mutex
	assocs map[uint32]chan []byte
	nextID uint32
	done   chan struct{}
}

func NewDatagramMux(conn DatagramConn) *DatagramMux {
	return &DatagramMux{
		conn:   conn,
		assocs: make(map[uint32]chan []byte),
		done:   make(chan struct{}),
	}
}

// Done 在接收循环退出时关闭。
func (m *DatagramMux) Done() <-chan struct{} { return m.done }

// Run 持续接收底层无序数据报并分发到对应的 assocID 通道，直到 ctx 取消或连接关闭。
func (m *DatagramMux) Run(ctx context.Context) {
	defer func() {
		m.mu.Lock()
		defer m.mu.Unlock()
		if m.assocs != nil {
			close(m.done)
			for _, ch := range m.assocs {
				close(ch)
			}
			m.assocs = nil
		}
	}()
	for {
		pkt, err := m.conn.ReceiveDatagram(ctx)
		if err != nil {
			return
		}
		if len(pkt) < 4 {
			continue
		}
		id := binary.BigEndian.Uint32(pkt[:4])
		// 发送与关闭通道共用一把锁。未知编号对应 nil 通道，直接走 default。
		m.mu.Lock()
		select {
		case m.assocs[id] <- pkt[4:]:
		default:
			// 接收队列满时直接丢弃，保持无序 UDP 的非阻塞语义。
		}
		m.mu.Unlock()
	}
}

// Register 注册一个已知的 assocID。编号为零、重复或已断开时返回 nil 通道。
func (m *DatagramMux) Register(id uint32) (<-chan []byte, func()) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if id == 0 || m.assocs == nil || m.assocs[id] != nil {
		return nil, func() {}
	}
	return m.registerLocked(id)
}

func (m *DatagramMux) registerLocked(id uint32) (<-chan []byte, func()) {
	ch := make(chan []byte, 256)
	m.assocs[id] = ch
	return ch, func() {
		m.mu.Lock()
		if m.assocs[id] == ch {
			delete(m.assocs, id)
			close(ch)
		}
		m.mu.Unlock()
	}
}

// Allocate 分配并注册一个新的 assocID。已断开时返回编号 0。
func (m *DatagramMux) Allocate() (uint32, <-chan []byte, func()) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.assocs == nil {
		return 0, nil, func() {}
	}
	for {
		m.nextID++
		if m.nextID == 0 || m.assocs[m.nextID] != nil {
			continue
		}
		ch, unregister := m.registerLocked(m.nextID)
		return m.nextID, ch, unregister
	}
}

// SendInPlace 在调用方预留的 DatagramPrefix 字节中写入关联编号。
func (m *DatagramMux) SendInPlace(id uint32, packet []byte) error {
	select {
	case <-m.done:
		return net.ErrClosed
	default:
	}
	if len(packet) < DatagramPrefix+minDatagramSize || len(packet) > DatagramPrefix+MaxDatagramSize {
		return errDatagramSize
	}
	binary.BigEndian.PutUint32(packet, id)
	return m.conn.SendDatagram(packet)
}

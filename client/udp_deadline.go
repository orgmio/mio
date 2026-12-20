package client

import (
	"net"
	"os"
	"sync"
	"time"
)

// 复用同一通知通道，使更新截止时间也作用于已经阻塞的操作。
type packetDeadline struct {
	mu      sync.Mutex
	timer   *time.Timer
	expired chan struct{}
}

func (d *packetDeadline) wait() <-chan struct{} {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.expired == nil {
		d.expired = make(chan struct{})
	}
	return d.expired
}

func (d *packetDeadline) set(t time.Time) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.timer != nil {
		if !d.timer.Stop() {
			<-d.expired
		}
		d.timer = nil
	}
	select {
	case <-d.expired:
		d.expired = nil
	default:
	}
	if t.IsZero() {
		return
	}
	if d.expired == nil {
		d.expired = make(chan struct{})
	}
	ch := d.expired
	if delay := time.Until(t); delay > 0 {
		d.timer = time.AfterFunc(delay, func() { close(ch) })
	} else {
		close(ch)
	}
}

func (c *udpPacketConn) check(expired <-chan struct{}) error {
	select {
	case <-c.closed:
		return net.ErrClosed
	case <-c.mux.Done():
		return net.ErrClosed
	case <-expired:
		return os.ErrDeadlineExceeded
	default:
		return nil
	}
}

func (c *udpPacketConn) SetDeadline(t time.Time) error {
	if c.mux == nil {
		return c.stream.SetDeadline(t)
	}
	if err := c.SetReadDeadline(t); err != nil {
		return err
	}
	return c.SetWriteDeadline(t)
}

func (c *udpPacketConn) SetReadDeadline(t time.Time) error {
	if c.mux == nil {
		return c.stream.SetReadDeadline(t)
	}
	return c.setDeadline(&c.readDeadline, t)
}

func (c *udpPacketConn) SetWriteDeadline(t time.Time) error {
	if c.mux == nil {
		return c.stream.SetWriteDeadline(t)
	}
	return c.setDeadline(&c.writeDeadline, t)
}

func (c *udpPacketConn) setDeadline(d *packetDeadline, t time.Time) error {
	d.set(t)
	if err := c.check(nil); err != nil {
		d.set(time.Time{})
		return err
	}
	return nil
}

type packetWrite struct {
	packet []byte
	result chan error
}

// quic-go 的 SendDatagram 在队列满时阻塞，没有单次取消接口。
// 每个关联最多一个发送协程，超时后仍由它持有已提交的缓冲区。
func (c *udpPacketConn) sendLoop() {
	for {
		select {
		case <-c.closed:
			return
		case <-c.mux.Done():
			return
		case w := <-c.sends:
			w.result <- c.mux.SendInPlace(c.assocID, w.packet)
		}
	}
}

// 调用方持有 writeMu。
func (c *udpPacketConn) sendPacket(packet []byte) error {
	expired := c.writeDeadline.wait()
	if err := c.check(expired); err != nil {
		return err
	}
	if c.sends == nil {
		c.sends = make(chan packetWrite)
		go c.sendLoop()
	}
	// writeMu 串行化提交和等待。只有收到本次结果后才能复用通道。
	if c.writeResult == nil {
		c.writeResult = make(chan error, 1)
	}
	w := packetWrite{packet, c.writeResult}
	select {
	case <-c.closed:
		return net.ErrClosed
	case <-c.mux.Done():
		return net.ErrClosed
	case <-expired:
		return os.ErrDeadlineExceeded
	case c.sends <- w:
	}
	select {
	case err := <-w.result:
		return err
	case <-c.closed:
		c.writeBuf, c.writeResult = nil, nil
		return net.ErrClosed
	case <-c.mux.Done():
		c.writeBuf, c.writeResult = nil, nil
		return net.ErrClosed
	case <-expired:
		// 已提交的发送可能稍后才返回，丢弃它的缓冲和结果通道。
		c.writeBuf, c.writeResult = nil, nil
		return os.ErrDeadlineExceeded
	}
}

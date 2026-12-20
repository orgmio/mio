package protocol

import (
	"io"
	"net"
	"sync"
	"time"
)

// Stream 是 QUIC 流需要满足的最小接口。
type Stream interface {
	io.ReadWriteCloser
	SetDeadline(time.Time) error
	SetReadDeadline(time.Time) error
	SetWriteDeadline(time.Time) error
}

// StreamConn 把 QUIC 流适配成 net.Conn，CloseWrite 只关闭发送方向。
type StreamConn struct {
	Stream
	cancelRead  func()
	writeMu     sync.Mutex
	deadlineMu  sync.Mutex
	closed      bool // guarded by deadlineMu
	writeClosed bool // guarded by writeMu
	local       net.Addr
	remote      net.Addr
}

func NewStreamConn(s Stream, cancelRead func(), local, remote net.Addr) *StreamConn {
	return &StreamConn{Stream: s, cancelRead: cancelRead, local: local, remote: remote}
}

func (c *StreamConn) LocalAddr() net.Addr  { return c.local }
func (c *StreamConn) RemoteAddr() net.Addr { return c.remote }

func (c *StreamConn) Write(p []byte) (int, error) {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if c.writeClosed {
		return 0, net.ErrClosed
	}
	return c.Stream.Write(p)
}

func (c *StreamConn) CloseWrite() error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if c.writeClosed {
		return nil
	}
	c.writeClosed = true
	return c.Stream.Close()
}

func (c *StreamConn) SetWriteDeadline(t time.Time) error {
	c.deadlineMu.Lock()
	defer c.deadlineMu.Unlock()
	if c.closed {
		return net.ErrClosed
	}
	return c.Stream.SetWriteDeadline(t)
}

func (c *StreamConn) SetDeadline(t time.Time) error {
	c.deadlineMu.Lock()
	defer c.deadlineMu.Unlock()
	if c.closed {
		return net.ErrClosed
	}
	return c.Stream.SetDeadline(t)
}

func (c *StreamConn) Close() error {
	// Interrupt flow-control-blocked writes before waiting for the writer.
	// A concurrent deadline reset must not undo this interruption.
	c.deadlineMu.Lock()
	if !c.closed {
		c.closed = true
		c.cancelRead()
		c.Stream.SetWriteDeadline(time.Now())
	}
	c.deadlineMu.Unlock()
	return c.CloseWrite()
}

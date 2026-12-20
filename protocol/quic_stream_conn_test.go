package protocol

import (
	"net"
	"sync/atomic"
	"testing"
	"time"
)

type stalledStream struct {
	net.Conn
	entered          chan struct{}
	writing, overlap atomic.Bool
}

func (s *stalledStream) Write(b []byte) (int, error) {
	s.writing.Store(true)
	defer s.writing.Store(false)
	close(s.entered)
	return s.Conn.Write(b)
}
func (s *stalledStream) Close() error {
	if s.writing.Load() {
		s.overlap.Store(true)
	}
	return s.Conn.Close()
}
func TestCloseDuringStreamWrite(t *testing.T) {
	a, b := net.Pipe()
	defer b.Close()
	s := &stalledStream{Conn: a, entered: make(chan struct{})}
	c := NewStreamConn(s, func() {}, nil, nil)
	done := make(chan error, 1)
	go func() { _, err := c.Write([]byte{1}); done <- err }()
	<-s.entered
	timer := time.AfterFunc(2*time.Second, func() { b.Close() })
	defer timer.Stop()
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	if <-done == nil || s.overlap.Load() || !timer.Stop() {
		t.Fatal("close overlapped or failed to interrupt write")
	}
}

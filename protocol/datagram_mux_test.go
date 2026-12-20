package protocol

import (
	"context"
	"net"
	"sync"
	"testing"
)

type muxTestTransport struct{}

func (muxTestTransport) SendDatagram([]byte) error { return nil }
func (muxTestTransport) ReceiveDatagram(ctx context.Context) ([]byte, error) {
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	return []byte{0, 0, 0, 1, 0}, nil
}

func TestDatagramMuxRegistration(t *testing.T) {
	m := NewDatagramMux(muxTestTransport{})
	if ch, _ := m.Register(0); ch != nil {
		t.Fatal("registered zero ID")
	}
	first, remove := m.Register(1)
	if ch, _ := m.Register(1); ch != nil {
		t.Fatal("duplicate ID")
	}
	id, _, release := m.Allocate()
	if id != 2 {
		t.Fatal(id)
	}
	defer release()
	remove()
	if _, ok := <-first; ok {
		t.Fatal("still open")
	}
	second, cleanup := m.Register(1)
	defer cleanup()
	remove()
	select {
	case <-second:
		t.Fatal("stale unregister removed replacement")
	default:
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	m.Run(ctx)
	if _, ok := <-second; ok {
		t.Fatal("receiver not closed")
	}
	if ch, _ := m.Register(3); ch != nil {
		t.Fatal("registration after shutdown")
	}
	if id, _, _ := m.Allocate(); id != 0 {
		t.Fatal("allocation after shutdown")
	}
	if err := m.SendInPlace(1, make([]byte, 16)); err != net.ErrClosed {
		t.Fatal(err)
	}
}

func TestDatagramMuxConcurrentUnregister(t *testing.T) {
	m := NewDatagramMux(muxTestTransport{})
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	var wg sync.WaitGroup
	ch, remove := m.Register(1)
	wg.Go(func() { m.Run(ctx) })
	<-ch
	remove()
	for range 200 {
		_, remove = m.Register(1)
		remove()
	}
	cancel()
	wg.Wait()
}

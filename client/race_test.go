package client

import (
	"context"
	"net"
	"testing"
	"time"
)

type delayedUDP struct {
	*fakePath
	started chan struct{}
}

func (p delayedUDP) OpenUDP(ctx context.Context) (Association, error) {
	close(p.started)
	<-ctx.Done()
	return nil, ctx.Err()
}

func TestUDPReconnectRace(t *testing.T) {
	started := make(chan struct{})
	q := &fakePath{}
	tcp := delayedUDP{&fakePath{}, started}
	r, err := NewRouter(RouterConfig{TCP: tcp, DisableNetMonitor: true, MaxRaceDelay: time.Millisecond, DialQUIC: func(ctx context.Context) (PathSession, error) {
		select {
		case <-started:
			return q, nil
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}})
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	old := &fakePath{}
	r.promoteQUIC(old, time.Millisecond)
	old.Close()
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	a, err := r.OpenUDP(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	if r.State() != StateQUICActive || q.Closed() {
		t.Fatal("错过延迟窗口后仍应允许 QUIC 胜出")
	}
}

func TestSharedRaceKeepsWinner(t *testing.T) {
	started := make(chan struct{})
	q := &fakePath{onDial: func(ctx context.Context, addr string) (net.Conn, error) {
		close(started)
		<-ctx.Done()
		return nil, ctx.Err()
	}}
	tcp := &fakePath{onDial: func(ctx context.Context, addr string) (net.Conn, error) {
		select {
		case <-started:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
		return (&fakePath{}).DialTCP(ctx, addr)
	}}
	r, err := NewRouter(RouterConfig{TCP: tcp, DisableNetMonitor: true, MaxRaceDelay: time.Millisecond, DialQUIC: func(context.Context) (PathSession, error) { return q, nil }})
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	old := &fakePath{}
	r.promoteQUIC(old, time.Millisecond)
	old.Close()
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	c, err := r.DialTCP(ctx, "localhost:80")
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
	r.handleQUICHardFailure(old)
	if r.State() != StateQUICActive || q.Closed() {
		t.Fatal("迟到的失败关闭了共享会话")
	}
}

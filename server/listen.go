package server

import (
	"bufio"
	"context"
	"errors"
	"log"
	"net"
	"sync"
)

// Session 保存单条连接的握手状态。Inspect 遵循 Forward 的判定约定。
// Handle 从 r 继续读取，返回后由监听器关闭连接。
type Session interface {
	Inspect(r *bufio.Reader) (n int, take bool, err error)
	Handle(ctx context.Context, client *net.TCPConn, r *bufio.Reader) error
}

// Listen 将 TCP 连接转发到固定的 dest。newSession 为 nil 时只做透传。
// 取消 ctx 后停止接入，等待所有连接退出，再返回取消原因。
func Listen(ctx context.Context, addr, dest string, newSession func() Session) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if _, _, err := net.SplitHostPort(dest); err != nil {
		return err
	}
	l, err := new(net.ListenConfig).Listen(ctx, "tcp", addr)
	if err != nil {
		return err
	}
	return serve(ctx, l.(*net.TCPListener), dest, newSession)
}

func serve(ctx context.Context, l *net.TCPListener, dest string, newSession func() Session) error {
	ctx, cancel := context.WithCancel(ctx)
	closed := make(chan error, 1)
	context.AfterFunc(ctx, func() { closed <- l.Close() })

	var wg sync.WaitGroup
	for {
		client, err := l.AcceptTCP()
		if err != nil {
			if errors.Is(err, net.ErrClosed) && ctx.Err() != nil {
				err = ctx.Err()
			}
			cancel()
			wg.Wait()
			return errors.Join(err, <-closed)
		}
		wg.Go(func() {
			if err := handle(ctx, client, dest, newSession); err != nil && ctx.Err() == nil {
				log.Printf("TCP %s: %v", client.RemoteAddr(), err)
			}
		})
	}
}

func handle(ctx context.Context, client *net.TCPConn, dest string, newSession func() Session) error {
	var session Session
	var inspect Inspect
	if newSession != nil {
		session = newSession()
		if session == nil {
			return errors.Join(errors.New("missing TCP session"), client.Close())
		}
		inspect = session.Inspect
	}
	r, err := Forward(ctx, client, dest, inspect)
	if err != nil || r == nil {
		return err
	}

	// 接管后 Forward 已退出，取消时仍需中断阻塞的读写。
	closeConn := sync.OnceValue(client.Close)
	stop := context.AfterFunc(ctx, func() { closeConn() })
	err = session.Handle(ctx, client, r)
	stop()
	return errors.Join(err, closeConn())
}

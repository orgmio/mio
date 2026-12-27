package server

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"sync"
	"time"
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
	return Serve(ctx, l.(*net.TCPListener), dest, newSession)
}

// Serve 在已绑定的 TCP 监听器上转发连接，行为与 Listen 相同。
func Serve(ctx context.Context, l *net.TCPListener, dest string, newSession func() Session) error {
	if err := ctx.Err(); err != nil {
		return errors.Join(err, l.Close())
	}
	if _, _, err := net.SplitHostPort(dest); err != nil {
		return errors.Join(err, l.Close())
	}
	return serve(ctx, l, dest, newSession)
}

func serve(ctx context.Context, l *net.TCPListener, dest string, newSession func() Session) error {
	ctx, cancel := context.WithCancel(ctx)
	closed := make(chan error, 1)
	context.AfterFunc(ctx, func() { closed <- l.Close() })

	var wg sync.WaitGroup
	var tempDelay time.Duration
	for {
		client, err := l.AcceptTCP()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				if errors.Is(err, net.ErrClosed) && ctx.Err() != nil {
					err = ctx.Err()
				}
				cancel()
				wg.Wait()
				return errors.Join(err, <-closed)
			}
			if tempDelay == 0 {
				tempDelay = 5 * time.Millisecond
			} else {
				tempDelay = min(tempDelay*2, time.Second)
			}
			slog.Error(fmt.Sprintf("inbound/tcp: accept error: %s; retrying in %v", failure(err), tempDelay))
			timer := time.NewTimer(tempDelay)
			select {
			case <-ctx.Done():
				timer.Stop()
				cancel()
				wg.Wait()
				return errors.Join(ctx.Err(), <-closed)
			case <-timer.C:
			}
			continue
		}
		tempDelay = 0
		wg.Go(func() {
			if err := handle(ctx, client, dest, newSession); err != nil && ctx.Err() == nil {
				slog.Warn(fmt.Sprintf("inbound/tcp: %s: %s", client.RemoteAddr(), failure(err)))
			}
		})
	}
}

func handle(ctx context.Context, client *net.TCPConn, dest string, newSession func() Session) error {
	var session Session
	var inspect Inspect
	var observer Observer
	if newSession != nil {
		session = newSession()
		if session == nil {
			return errors.Join(errors.New("missing TCP session"), client.Close())
		}
		inspect = session.Inspect
		observer, _ = session.(Observer)
	}
	r, err := forward(ctx, client, dest, inspect, observer)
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

// 仅输出固定类别，避免库错误或会话错误夹带握手内容。
func failure(err error) string {
	var op *net.OpError
	switch {
	case errors.Is(err, context.DeadlineExceeded), errors.Is(err, os.ErrDeadlineExceeded):
		return "timeout"
	case errors.Is(err, net.ErrClosed):
		return "connection closed"
	case errors.As(err, &op):
		switch op.Op {
		case "dial":
			return "dial failed"
		case "read":
			return "read failed"
		case "write":
			return "write failed"
		}
		return "network error"
	default:
		return "connection failed"
	}
}

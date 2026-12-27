package server

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"os"
	"sync/atomic"
	"time"

	"github.com/orgmio/mio/v2/protocol"
)

const (
	dialTimeout    = 10 * time.Second
	inspectTimeout = 10 * time.Second
)

// Inspect 只用 Peek 查看前缀。take 为真时消费前 n 字节并接管，否则转发前 n 字节。
// 返回 0, false, nil 或 protocol.ErrInvalidRequest 后永久透传。判定器不得消耗数据或保留缓冲区。
type Inspect func(*bufio.Reader) (n int, take bool, err error)

// Observer 由需要下行握手信息的 Session 实现。Observe 在转发前收到任意分段，
// 不得修改、保留切片或等待上行。它可能与 Inspect 并发，返回 false 后停止观察。
type Observer interface {
	Observe(data []byte) bool
}

type observation struct {
	Observer
	stopped atomic.Bool
}

// Forward 接管 client 并向固定的 host:port 双向转发。普通结束或出错时关闭两端。
// 返回非空 reader 表示握手已消费，调用方负责关闭 client，并从 reader 继续读取。
func Forward(ctx context.Context, client *net.TCPConn, dest string, inspect Inspect) (*bufio.Reader, error) {
	return forward(ctx, client, dest, inspect, nil)
}

func forward(ctx context.Context, client *net.TCPConn, dest string, inspect Inspect, observer Observer) (*bufio.Reader, error) {
	conn, err := (&net.Dialer{Timeout: dialTimeout}).DialContext(ctx, "tcp", dest)
	if err != nil {
		return nil, errors.Join(err, client.Close())
	}
	site := conn.(*net.TCPConn)

	var watch *observation
	if observer != nil {
		watch = &observation{Observer: observer}
	}

	type result struct {
		next *bufio.Reader
		err  error
	}
	up := make(chan result, 1)
	down := make(chan error, 1)
	go func() {
		next, err := send(site, client, inspect, watch)
		up <- result{next, err}
	}()
	if watch == nil {
		go func() {
			_, err := io.Copy(client, site)
			down <- err
		}()
	} else {
		go func() { down <- receive(client, site, watch) }()
	}

	var next *bufio.Reader
	for (up != nil || down != nil) && err == nil && next == nil {
		select {
		case <-ctx.Done():
			err = ctx.Err()
		case res := <-up:
			up = nil
			next, err = res.next, res.err
			if next == nil && err == nil {
				err = site.CloseWrite()
			}
		case err = <-down:
			down = nil
			if err == nil {
				err = client.CloseWrite()
			}
		}
	}

	err = errors.Join(err, site.Close())
	if next != nil && err == nil {
		if down == nil {
			return nil, errors.Join(io.ErrClosedPipe, client.Close())
		}
		// 旧站点可能阻塞在写客户端，先中断写入，再等下行协程退出。
		// 若写入被超时打断，说明可能产生了半条记录写入，必须中止接管而非继续发错位响应。
		if err = client.SetWriteDeadline(time.Now()); err == nil {
			err = <-down
			down = nil
			if errors.Is(err, net.ErrClosed) {
				err = nil
			}
			if err = errors.Join(err, client.SetWriteDeadline(time.Time{}), ctx.Err()); err == nil {
				return next, nil
			}
		}
	}

	err = errors.Join(err, client.Close())
	if up != nil {
		if e := (<-up).err; !errors.Is(e, net.ErrClosed) {
			err = errors.Join(err, e)
		}
	}
	if down != nil {
		if e := <-down; !errors.Is(e, net.ErrClosed) {
			err = errors.Join(err, e)
		}
	}
	return nil, err
}

func receive(client, site *net.TCPConn, watch *observation) error {
	buf := make([]byte, 16<<10)
	for !watch.stopped.Load() {
		n, err := site.Read(buf)
		if n > 0 {
			if !watch.stopped.Load() && !watch.Observe(buf[:n]) {
				watch.stopped.Store(true)
			}
			if _, writeErr := client.Write(buf[:n]); writeErr != nil {
				return writeErr
			}
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}
			return err
		}
	}
	_, err := io.Copy(client, site)
	return err
}

func send(site, client *net.TCPConn, inspect Inspect, watch *observation) (*bufio.Reader, error) {
	if inspect == nil {
		_, err := io.Copy(site, client)
		return nil, err
	}
	if err := client.SetReadDeadline(time.Now().Add(inspectTimeout)); err != nil {
		return nil, err
	}
	r := bufio.NewReaderSize(client, 32<<10)
	for {
		n, take, err := inspect(r)
		if (err == nil && n == 0 && !take) || errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) ||
			errors.Is(err, bufio.ErrBufferFull) || errors.Is(err, os.ErrDeadlineExceeded) || errors.Is(err, protocol.ErrInvalidRequest) {
			// 判定窗口只覆盖握手，透传及接管后均不能遗留读超时。
			if watch != nil {
				watch.stopped.Store(true)
			}
			if err := client.SetReadDeadline(time.Time{}); err != nil {
				return nil, err
			}
			_, err = r.WriteTo(site)
			return nil, err
		}
		if err != nil {
			return nil, err
		}
		if n <= 0 || n > r.Buffered() {
			return nil, errors.New("invalid inspected prefix length")
		}
		data, err := r.Peek(n)
		if err != nil {
			return nil, err
		}
		if !take {
			if _, err := site.Write(data); err != nil {
				return nil, err
			}
		}
		if _, err := r.Discard(n); err != nil {
			return nil, err
		}
		if take {
			if watch != nil {
				watch.stopped.Store(true)
			}
			if err := client.SetReadDeadline(time.Time{}); err != nil {
				return nil, err
			}
			return r, nil
		}
	}
}

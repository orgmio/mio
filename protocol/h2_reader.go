package protocol

import (
	"io"
	"net"
	"os"
	"sync"
	"time"
)

// HTTP/2 响应体不支持单独中断 Read。用有界队列解耦读取，超时后仍可继续消费。
type h2Reader struct {
	mu    sync.Mutex
	ready sync.Cond
	queue [4]struct {
		buf *[]byte
		n   int
	}
	head, count, offset int
	err                 error
	deadline            time.Time
	timer               *time.Timer
	closed              bool
}

func (r *h2Reader) receive(body io.Reader) {
	for {
		buf := copyPool.Get().(*[]byte)
		n, err := body.Read(*buf)
		r.mu.Lock()
		for !r.closed && r.count == len(r.queue) {
			r.ready.Wait()
		}
		if r.closed || n == 0 {
			copyPool.Put(buf)
		} else {
			q := &r.queue[(r.head+r.count)%len(r.queue)]
			q.buf, q.n = buf, n
			r.count++
		}
		r.err = err
		done := r.closed || err != nil
		r.ready.Broadcast()
		r.mu.Unlock()
		if done {
			return
		}
	}
}

func (r *h2Reader) release() {
	q := &r.queue[r.head]
	copyPool.Put(q.buf)
	q.buf = nil
	r.offset = 0
	r.head = (r.head + 1) % len(r.queue)
	r.count--
}

func (r *h2Reader) Read(p []byte) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for {
		if r.closed {
			return 0, net.ErrClosed
		}
		if !r.deadline.IsZero() && !time.Now().Before(r.deadline) {
			return 0, os.ErrDeadlineExceeded
		}
		if len(p) == 0 {
			return 0, nil
		}
		if r.count > 0 {
			q := &r.queue[r.head]
			n := copy(p, (*q.buf)[r.offset:q.n])
			r.offset += n
			if r.offset == q.n {
				full := r.count == len(r.queue)
				r.release()
				if full {
					r.ready.Broadcast()
				}
			}
			return n, nil
		}
		if r.err != nil {
			return 0, r.err
		}
		r.ready.Wait()
	}
}

func (r *h2Reader) SetReadDeadline(d time.Time) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return net.ErrClosed
	}
	r.deadline = d
	if d.IsZero() {
		if r.timer != nil {
			r.timer.Stop()
		}
	} else if r.timer == nil {
		r.timer = time.AfterFunc(time.Until(d), func() {
			r.mu.Lock()
			r.ready.Broadcast()
			r.mu.Unlock()
		})
	} else {
		r.timer.Reset(time.Until(d))
	}
	return nil
}

func (r *h2Reader) close() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.closed = true
	if r.timer != nil {
		r.timer.Stop()
	}
	for r.count > 0 {
		r.release()
	}
	r.ready.Broadcast()
}

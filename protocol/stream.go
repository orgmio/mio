package protocol

import (
	"errors"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/orgmio/mio/protocol/padding"
)

// ErrStreamReset 表示对端已放弃这条流。
var ErrStreamReset = errors.New("stream reset by peer")

// stream 是会话上的一条流。
type stream struct {
	sess *Session

	readLock  sync.Mutex // 保证 Read 与 WriteTo 按流内字节顺序消费数据
	writeLock sync.Mutex // 让同一条流上的 Write、CloseWrite 按调用顺序发出

	mu              sync.Mutex
	id              uint32     // 流编号；客户端的流在第一次发送数据前为 0
	buf             ringBuffer // 已收到、还没被读走的数据
	spare           ringBuffer // WriteTo 交换缓冲时复用，避免频繁进出缓冲池
	recvWindow      int        // 对端还可以发送的字节数
	unacked         int        // 已被读走、还没通过 window 帧还给对端的字节数
	recvClosed      bool       // 对端已发来 close 帧
	reset           bool       // 对端已发来 reset 帧
	sendCredit      int        // 还可以向对端发送的字节数
	sendClosed      bool       // 已发出 close 帧，或不需要再发
	closed          bool       // 本端已调用 Close
	sentData        uint64     // 已发出的 data 帧数
	nextPadding     *padding.Range
	readDeadline    time.Time
	writeDeadline   time.Time
	frameWriteLimit atomic.Int64 // 当前正在写出批次的超时（UnixNano），0 表示空闲

	readNotify  chan struct{}
	writeNotify chan struct{}
}

func newStream(sess *Session, id uint32) *stream {
	return &stream{
		sess:        sess,
		id:          id,
		recvWindow:  StreamWindow,
		sendCredit:  StreamWindow,
		readNotify:  make(chan struct{}, 1),
		writeNotify: make(chan struct{}, 1),
	}
}

func notify(ch chan struct{}) {
	select {
	case ch <- struct{}{}:
	default:
	}
}

// wait 等到 ch 被通知、deadline 到期或会话关闭。
func (st *stream) wait(ch, creditReady <-chan struct{}, deadline time.Time) error {
	select {
	case <-ch:
		return nil
	case <-creditReady:
		return nil
	default:
	}
	var timeout <-chan time.Time
	if !deadline.IsZero() {
		remaining := time.Until(deadline)
		if remaining <= 0 {
			return os.ErrDeadlineExceeded
		}
		timer := time.NewTimer(remaining)
		defer timer.Stop()
		timeout = timer.C
	}
	select {
	case <-ch:
		return nil
	case <-creditReady:
		return nil
	case <-timeout:
		return os.ErrDeadlineExceeded
	case <-st.sess.done:
		return st.sess.closeError()
	}
}

// CloseWrite 通知对端本端不再发送数据，之后仍可继续读取。
func (st *stream) CloseWrite() error {
	st.writeLock.Lock()
	defer st.writeLock.Unlock()
	st.mu.Lock()
	if st.sendClosed || st.closed {
		st.mu.Unlock()
		return nil
	}
	st.sendClosed = true
	id, reset := st.id, st.reset
	st.mu.Unlock()
	// 没有编号的流对端并不知道，也就不需要通知。
	if reset || id == 0 {
		return nil
	}
	return st.sess.writeFrame(FrameClose, id, nil, 0)
}

// Close 关闭这条流：还没半关闭就先发 close 帧，让对端能读完已发出的数据；
// 对端还没半关闭就再发 reset 帧，告诉它不必再发。
func (st *stream) Close() error {
	st.mu.Lock()
	if st.closed {
		st.mu.Unlock()
		return nil
	}
	st.closed = true
	discarded := st.buf.Len()
	st.buf.release()
	st.spare.release()
	// 没有编号的流对端并不知道，也就不需要通知。
	id := st.id
	known := id != 0
	sendClose := known && !st.sendClosed && !st.reset
	sendReset := known && !st.recvClosed && !st.reset
	st.sendClosed = true
	st.mu.Unlock()
	st.sess.releaseReceiveCredit(discarded)

	notify(st.readNotify)
	notify(st.writeNotify)
	st.sess.removeStream(id)

	st.writeLock.Lock()
	defer st.writeLock.Unlock()
	if sendClose {
		st.sess.writeFrame(FrameClose, id, nil, 0)
	}
	if sendReset {
		st.sess.writeFrame(FrameReset, id, nil, 0)
	}
	return nil
}

func (st *stream) LocalAddr() net.Addr  { return st.sess.conn.LocalAddr() }
func (st *stream) RemoteAddr() net.Addr { return st.sess.conn.RemoteAddr() }

func (st *stream) SetDeadline(t time.Time) error {
	st.SetReadDeadline(t)
	return st.SetWriteDeadline(t)
}

func (st *stream) SetReadDeadline(t time.Time) error {
	st.mu.Lock()
	st.readDeadline = t
	st.mu.Unlock()
	notify(st.readNotify)
	return nil
}

func (st *stream) SetWriteDeadline(t time.Time) error {
	st.mu.Lock()
	st.writeDeadline = t
	var err error
	if limitNano := st.frameWriteLimit.Load(); limitNano != 0 {
		st.sess.connWriteDeadline.Store(0)
		err = st.sess.conn.SetWriteDeadline(st.socketWriteDeadline(time.Unix(0, limitNano)))
	}
	st.mu.Unlock()
	notify(st.writeNotify)
	return err
}

package protocol

import (
	"io"
	"net"
	"os"
	"sync"
	"time"

	"github.com/orgmio/mio/protocol/padding"
)

var readFromPool = sync.Pool{
	New: func() any {
		b := make([]byte, maxWriteBatchPayload)
		return &b
	},
}

func (st *stream) addCredit(increment int) bool {
	st.mu.Lock()
	if increment > StreamWindow-st.sendCredit {
		st.mu.Unlock()
		return false
	}
	st.sendCredit += increment
	st.mu.Unlock()
	notify(st.writeNotify)
	return true
}

// Write 发送数据，对端的接收窗口用完时会等待。单次最多打包 maxWriteBatchFrames 个帧合并写出。
func (st *stream) Write(p []byte) (int, error) {
	st.writeLock.Lock()
	defer st.writeLock.Unlock()
	total := 0
	for len(p) > 0 {
		st.mu.Lock()
		if st.closed || st.sendClosed {
			st.mu.Unlock()
			return total, net.ErrClosed
		}
		if st.reset {
			st.mu.Unlock()
			return total, ErrStreamReset
		}
		if !st.writeDeadline.IsZero() && !time.Now().Before(st.writeDeadline) {
			st.mu.Unlock()
			return total, os.ErrDeadlineExceeded
		}
		n := min(len(p), st.sendCredit, maxWriteBatchPayload)
		var creditReady <-chan struct{}
		if n > 0 {
			n, creditReady = st.sess.takeSendCredit(n)
		}
		if n == 0 {
			deadline := st.writeDeadline
			st.mu.Unlock()
			if err := st.wait(st.writeNotify, creditReady, deadline); err != nil {
				return total, err
			}
			continue
		}
		frames := uint64((n + MaxFramePayload - 1) / MaxFramePayload)
		st.sendCredit -= n
		baseDataFrames := st.sentData
		st.sentData += frames
		next := st.nextPadding
		st.nextPadding = nil
		st.mu.Unlock()

		if err := st.writeDataBatch(p[:n], baseDataFrames, next); err != nil {
			st.sess.addSendCredit(n)
			st.mu.Lock()
			st.sendCredit += n
			st.sentData -= frames
			if st.nextPadding == nil {
				st.nextPadding = next
			}
			st.mu.Unlock()
			return total, err
		}
		total += n
		p = p[n:]
	}
	return total, nil
}

// ReadFrom 把 r 的数据发到流上，每次最多读 maxWriteBatchFrames 个帧的负载（对齐帧边界），并复用缓冲池减少分配和系统调用。
func (st *stream) ReadFrom(r io.Reader) (int64, error) {
	bp := readFromPool.Get().(*[]byte)
	buf := *bp
	defer readFromPool.Put(bp)

	var total int64
	for {
		n, err := r.Read(buf)
		if n > 0 {
			written, writeErr := st.Write(buf[:n])
			total += int64(written)
			if writeErr != nil {
				return total, writeErr
			}
		}
		if err == io.EOF {
			return total, nil
		}
		if err != nil {
			return total, err
		}
	}
}

// takeWriteSlot 等待获取共享 TCP 连接的写入锁，并跟踪当前流的写入截止时间变化。
func (st *stream) takeWriteSlot() error {
	for {
		st.mu.Lock()
		deadline := st.writeDeadline
		closed := st.closed
		st.mu.Unlock()
		if closed {
			return net.ErrClosed
		}
		if !deadline.IsZero() && !time.Now().Before(deadline) {
			return os.ErrDeadlineExceeded
		}
		select {
		case st.sess.writeMu <- struct{}{}:
			return nil
		default:
		}
		var timeout <-chan time.Time
		var timer *time.Timer
		if !deadline.IsZero() {
			timer = time.NewTimer(time.Until(deadline))
			timeout = timer.C
		}
		var err error
		acquired := false
		select {
		case st.sess.writeMu <- struct{}{}:
			acquired = true
		case <-st.writeNotify:
		case <-timeout:
			// 再次检查截止时间，以防它在定时器触发时已被修改。
		case <-st.sess.done:
			err = st.sess.closeError()
		}
		if timer != nil {
			timer.Stop()
		}
		if acquired || err != nil {
			return err
		}
	}
}

func (st *stream) socketWriteDeadline(limit time.Time) time.Time {
	if !st.writeDeadline.IsZero() && st.writeDeadline.Before(limit) {
		return st.writeDeadline
	}
	return limit
}

// writeDataBatch 在同一次持有写入锁期间分配新流编号并批量发送该批次的 data 帧。
func (st *stream) writeDataBatch(payload []byte, baseDataFrames uint64, firstPad *padding.Range) error {
	sess := st.sess
	if err := st.takeWriteSlot(); err != nil {
		return err
	}
	defer func() { <-sess.writeMu }()

	st.mu.Lock()
	if st.closed || st.reset {
		st.mu.Unlock()
		return net.ErrClosed
	}
	now := time.Now()
	if !st.writeDeadline.IsZero() && !now.Before(st.writeDeadline) {
		st.mu.Unlock()
		return os.ErrDeadlineExceeded
	}
	limit := now.Add(sessionWriteTimeout)
	st.frameWriteLimit.Store(limit.UnixNano())
	desired := st.socketWriteDeadline(limit)
	if err := sess.ensureWriteDeadline(now, desired, !st.writeDeadline.IsZero()); err != nil {
		st.frameWriteLimit.Store(0)
		st.mu.Unlock()
		return err
	}
	defer st.frameWriteLimit.Store(0)

	sess.mu.Lock()
	if sess.err != nil {
		err := sess.err
		sess.mu.Unlock()
		st.mu.Unlock()
		return err
	}
	if st.id == 0 {
		if sess.streamLimitHit || sess.nextID == 0 {
			sess.retiring.Store(true)
			sess.mu.Unlock()
			st.mu.Unlock()
			return ErrStreamLimit
		}
		st.id = sess.nextID
		sess.nextID++
		if sess.nextID == 0 {
			sess.streamLimitHit = true
			sess.retiring.Store(true)
		}
		sess.unopened--
		sess.streams[st.id] = st
	}
	sess.mu.Unlock()
	id := st.id
	st.mu.Unlock()
	return sess.writeDataBatchLocked(id, payload, baseDataFrames, firstPad)
}

// SetNextPadding 让下一个 data 帧的填充长度在 [minimum, maximum] 内随机，只生效一次，优先于填充策略。
func (st *stream) SetNextPadding(minimum, maximum int) {
	if minimum < 0 || maximum < minimum {
		return
	}
	st.mu.Lock()
	st.nextPadding = &padding.Range{Minimum: minimum, Maximum: maximum}
	st.mu.Unlock()
}

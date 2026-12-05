package protocol

import (
	"encoding/binary"
	"errors"
	"io"
	"net"
)

func (st *stream) receive(payload []byte) error {
	st.mu.Lock()
	if st.closed || st.recvClosed || st.reset {
		st.mu.Unlock()
		st.sess.releaseReceiveCredit(len(payload))
		return nil
	}
	if len(payload) > st.recvWindow {
		st.mu.Unlock()
		return errors.New("peer exceeded the stream window")
	}
	st.recvWindow -= len(payload)
	st.buf.Write(payload)
	st.mu.Unlock()
	notify(st.readNotify)
	return nil
}

func (st *stream) receiveClose() {
	st.mu.Lock()
	st.recvClosed = true
	st.mu.Unlock()
	notify(st.readNotify)
}

func (st *stream) receiveReset() {
	st.mu.Lock()
	st.reset = true
	st.mu.Unlock()
	notify(st.readNotify)
	notify(st.writeNotify)
}

// Read 读取对端发来的数据。对端半关闭后，读完剩余数据返回 io.EOF；对端放弃这条流后，读完剩余数据返回 ErrStreamReset。
func (st *stream) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	st.readLock.Lock()
	defer st.readLock.Unlock()
	for {
		st.mu.Lock()
		if st.closed {
			st.mu.Unlock()
			return 0, net.ErrClosed
		}
		if st.buf.Len() > 0 {
			n := st.buf.Read(p)
			st.buf.maybeShrink(st.recvClosed || st.reset)
			// 读走的数据攒够半个窗口再还给对端，避免每次读都发一个 window 帧。
			st.unacked += n
			id := st.id
			increment := 0
			if st.unacked >= StreamWindow/2 && !st.recvClosed && !st.reset {
				increment = st.unacked
				st.unacked = 0
				st.recvWindow += increment
			}
			st.mu.Unlock()
			st.sess.releaseReceiveCredit(n)
			if increment > 0 {
				var winBuf [4]byte
				binary.BigEndian.PutUint32(winBuf[:], uint32(increment))
				st.sess.writeFrame(FrameWindow, id, winBuf[:], 0)
			}
			return n, nil
		}
		if st.recvClosed {
			st.buf.release()
			st.spare.release()
			st.mu.Unlock()
			return 0, io.EOF
		}
		if st.reset {
			st.buf.release()
			st.spare.release()
			st.mu.Unlock()
			return 0, ErrStreamReset
		}
		deadline := st.readDeadline
		st.mu.Unlock()
		if err := st.wait(st.readNotify, nil, deadline); err != nil {
			return 0, err
		}
	}
}

func writeAllCount(w io.Writer, p []byte) (int, error) {
	total := 0
	for len(p) > 0 {
		n, err := w.Write(p)
		total += n
		if err != nil {
			return total, err
		}
		if n == 0 {
			return total, io.ErrShortWrite
		}
		p = p[n:]
	}
	return total, nil
}

// WriteTo 把接收缓冲中的数据直接写出到 w，省去中间拷贝与临时缓冲区分配。
func (st *stream) WriteTo(w io.Writer) (int64, error) {
	st.readLock.Lock()
	defer st.readLock.Unlock()
	var total int64
	for {
		st.mu.Lock()
		if st.closed {
			st.mu.Unlock()
			return total, net.ErrClosed
		}
		if st.buf.Len() > 0 {
			r := st.buf
			st.buf = st.spare
			st.spare = ringBuffer{}
			st.mu.Unlock()

			s1, s2 := r.slices()
			nWritten, writeErr := writeAllCount(w, s1)
			if writeErr == nil && len(s2) > 0 {
				var n2 int
				n2, writeErr = writeAllCount(w, s2)
				nWritten += n2
			}
			total += int64(nWritten)
			r.consume(nWritten)

			st.mu.Lock()
			if st.closed {
				discarded := r.Len() + st.buf.Len()
				r.release()
				st.buf.release()
				st.spare.release()
				st.mu.Unlock()
				if release := nWritten + discarded; release > 0 {
					st.sess.releaseReceiveCredit(release)
				}
				if writeErr != nil {
					return total, writeErr
				}
				return total, net.ErrClosed
			}
			if r.Len() > 0 {
				if st.buf.Len() == 0 {
					st.buf.release()
					st.buf = r
				} else {
					var merged ringBuffer
					merged.grow(r.Len() + st.buf.Len())
					rs1, rs2 := r.slices()
					bs1, bs2 := st.buf.slices()
					merged.Write(rs1)
					merged.Write(rs2)
					merged.Write(bs1)
					merged.Write(bs2)
					r.release()
					st.buf.release()
					st.buf = merged
				}
			} else {
				r.maybeShrink(st.recvClosed || st.reset)
				if st.buf.Cap() == 0 {
					st.buf = r
				} else {
					st.spare.release()
					st.spare = r
				}
			}
			var id uint32
			var increment int
			if nWritten > 0 {
				st.unacked += nWritten
				id = st.id
				if st.unacked >= StreamWindow/2 && !st.recvClosed && !st.reset {
					increment = st.unacked
					st.unacked = 0
					st.recvWindow += increment
				}
			}
			st.mu.Unlock()
			if nWritten > 0 {
				st.sess.releaseReceiveCredit(nWritten)
			}
			if increment > 0 {
				var winBuf [4]byte
				binary.BigEndian.PutUint32(winBuf[:], uint32(increment))
				st.sess.writeFrame(FrameWindow, id, winBuf[:], 0)
			}
			if writeErr != nil {
				return total, writeErr
			}
			continue
		}
		if st.recvClosed {
			st.buf.release()
			st.spare.release()
			st.mu.Unlock()
			return total, nil
		}
		if st.reset {
			st.buf.release()
			st.spare.release()
			st.mu.Unlock()
			return total, ErrStreamReset
		}
		deadline := st.readDeadline
		st.mu.Unlock()
		if err := st.wait(st.readNotify, nil, deadline); err != nil {
			return total, err
		}
	}
}

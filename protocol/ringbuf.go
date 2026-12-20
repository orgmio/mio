package protocol

import "sync"

const ringRetainedCap = 256 << 10

// 按容量分池，最大档位覆盖单流窗口。池中存放数组指针，归还切片时
// 不必为切片头分配内存，环形缓冲仍可直接使用原切片读写。
var (
	pool64K  = sync.Pool{New: func() any { return new([64 << 10]byte) }}
	pool256K = sync.Pool{New: func() any { return new([256 << 10]byte) }}
	pool1M   = sync.Pool{New: func() any { return new([1 << 20]byte) }}
	pool2M   = sync.Pool{New: func() any { return new([2 << 20]byte) }}
	pool4M   = sync.Pool{New: func() any { return new([4 << 20]byte) }}
	pool8M   = sync.Pool{New: func() any { return new([8 << 20]byte) }}
	pool16M  = sync.Pool{New: func() any { return new([StreamWindow]byte) }}
)

func getRingBuf(minCap int) []byte {
	switch {
	case minCap <= 64<<10:
		return pool64K.Get().(*[64 << 10]byte)[:]
	case minCap <= 256<<10:
		return pool256K.Get().(*[256 << 10]byte)[:]
	case minCap <= 1<<20:
		return pool1M.Get().(*[1 << 20]byte)[:]
	case minCap <= 2<<20:
		return pool2M.Get().(*[2 << 20]byte)[:]
	case minCap <= 4<<20:
		return pool4M.Get().(*[4 << 20]byte)[:]
	case minCap <= 8<<20:
		return pool8M.Get().(*[8 << 20]byte)[:]
	case minCap <= StreamWindow:
		return pool16M.Get().(*[StreamWindow]byte)[:]
	default:
		return make([]byte, minCap)
	}
}

func putRingBuf(b []byte) {
	b = b[:cap(b)]
	switch len(b) {
	case 64 << 10:
		pool64K.Put((*[64 << 10]byte)(b))
	case 256 << 10:
		pool256K.Put((*[256 << 10]byte)(b))
	case 1 << 20:
		pool1M.Put((*[1 << 20]byte)(b))
	case 2 << 20:
		pool2M.Put((*[2 << 20]byte)(b))
	case 4 << 20:
		pool4M.Put((*[4 << 20]byte)(b))
	case 8 << 20:
		pool8M.Put((*[8 << 20]byte)(b))
	case StreamWindow:
		pool16M.Put((*[StreamWindow]byte)(b))
	}
}

// ringBuffer 是流接收端使用的环形字节缓冲，避免 bytes.Buffer 反复丢弃与搬移内存。
type ringBuffer struct {
	buf  []byte
	head int
	size int
}

func (r *ringBuffer) Len() int { return r.size }
func (r *ringBuffer) Cap() int { return len(r.buf) }

func (r *ringBuffer) grow(need int) {
	next := getRingBuf(max(len(r.buf)*2, r.size+need))
	if r.size > 0 {
		s1, s2 := r.slices()
		n := copy(next, s1)
		copy(next[n:], s2)
	}
	if r.buf != nil {
		putRingBuf(r.buf)
	}
	r.buf = next
	r.head = 0
}

func (r *ringBuffer) Write(p []byte) {
	if len(p) == 0 {
		return
	}
	if r.size+len(p) > len(r.buf) {
		r.grow(len(p))
	}
	tail := r.head + r.size
	if tail >= len(r.buf) {
		tail -= len(r.buf)
	}
	first := min(len(p), len(r.buf)-tail)
	copy(r.buf[tail:], p[:first])
	if first < len(p) {
		copy(r.buf, p[first:])
	}
	r.size += len(p)
}

func (r *ringBuffer) Read(p []byte) int {
	n := min(len(p), r.size)
	if n == 0 {
		return 0
	}
	first := min(n, len(r.buf)-r.head)
	copy(p, r.buf[r.head:r.head+first])
	if first < n {
		copy(p[first:], r.buf[:n-first])
	}
	r.consume(n)
	return n
}

func (r *ringBuffer) slices() (s1, s2 []byte) {
	if r.size == 0 {
		return nil, nil
	}
	first := min(r.size, len(r.buf)-r.head)
	s1 = r.buf[r.head : r.head+first]
	if first < r.size {
		s2 = r.buf[:r.size-first]
	}
	return s1, s2
}

func (r *ringBuffer) consume(n int) {
	if n <= 0 {
		return
	}
	if n >= r.size {
		r.head = 0
		r.size = 0
		return
	}
	r.head += n
	if r.head >= len(r.buf) {
		r.head -= len(r.buf)
	}
	r.size -= n
}

func (r *ringBuffer) maybeShrink(closing bool) {
	if r.size == 0 && r.buf != nil && (closing || len(r.buf) > ringRetainedCap) {
		putRingBuf(r.buf)
		r.buf = nil
		r.head = 0
	}
}

func (r *ringBuffer) release() {
	if r.buf != nil {
		putRingBuf(r.buf)
		r.buf = nil
	}
	r.head = 0
	r.size = 0
}

package server

import "sync"

type unauthTracker struct {
	mu      sync.Mutex
	limit   int
	nextSeq uint64
	active  map[uint64]func()
}

func newUnauthTracker(limit int) *unauthTracker {
	return &unauthTracker{
		limit:  limit,
		active: make(map[uint64]func()),
	}
}

// track 登记一条未认证连接；若达到上限则淘汰最早的一条未认证连接，避免拒绝新连接产生探测特征或阻塞合法握手。
func (t *unauthTracker) track(abort func()) func() {
	var evict func()
	t.mu.Lock()
	if len(t.active) >= t.limit {
		var oldest uint64
		first := true
		for id := range t.active {
			if first || id < oldest {
				oldest = id
				first = false
			}
		}
		if !first {
			evict = t.active[oldest]
			delete(t.active, oldest)
		}
	}
	t.nextSeq++
	id := t.nextSeq
	t.active[id] = abort
	t.mu.Unlock()

	if evict != nil {
		evict()
	}
	return sync.OnceFunc(func() {
		t.mu.Lock()
		delete(t.active, id)
		t.mu.Unlock()
	})
}

//go:build !race

package protocol

import "testing"

// 竞态检测器会随机丢弃 sync.Pool 中的对象。
func TestRingBurstAllocs(t *testing.T) {
	var r ringBuffer
	p := make([]byte, MaxFramePayload)
	allocs := testing.AllocsPerRun(20, func() {
		for n := 4 << 20; n > 0; n -= len(p) {
			r.Write(p[:min(n, len(p))])
		}
		r.consume(r.Len())
		r.maybeShrink(false)
	})
	if allocs > 0 {
		t.Fatalf("allocations per repeated 4 MiB burst: %g", allocs)
	}
}

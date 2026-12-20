package protocol

import (
	"bytes"
	"strconv"
	"testing"
)

func TestRingBurst(t *testing.T) {
	var r ringBuffer
	defer r.release()
	data := make([]byte, (1<<20)+1)
	for i := range data {
		data[i] = byte(i % 251)
	}
	for range 3 {
		r.Write(data[:1<<20])
		r.consume(13)
		r.Write(data[:13])
		r.Write(data[13:14])
		got := make([]byte, r.Len())
		if r.Read(got) != len(data) || !bytes.Equal(got[:(1<<20)-13], data[13:1<<20]) || !bytes.Equal(got[(1<<20)-13:], data[:14]) {
			t.Fatal("wrapped data changed on growth")
		}
		r.maybeShrink(false)
		if r.Cap() != 0 {
			t.Fatal("idle stream retained a large buffer")
		}
	}
}

func BenchmarkRingBurst(b *testing.B) {
	for _, size := range []int{64 << 10, 1 << 20, (1 << 20) + 1, 4 << 20} {
		b.Run(strconv.Itoa(size), func(b *testing.B) {
			var r ringBuffer
			defer r.release()
			p := make([]byte, MaxFramePayload)
			b.SetBytes(int64(size))
			b.ReportAllocs()
			for b.Loop() {
				for n := size; n > 0; n -= len(p) {
					r.Write(p[:min(n, len(p))])
				}
				r.consume(size)
				r.maybeShrink(false)
			}
		})
	}
}

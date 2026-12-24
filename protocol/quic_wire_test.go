package protocol

import (
	"bytes"
	"encoding/binary"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

func TestDefraggerFullTable(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const addr = "127.0.0.1:9999"
		df := NewDefragger()
		last := make([]QUICDatagram, defragMaxEntries)
		payload := make([]byte, defaultDatagramMT+1)
		for i := range last {
			binary.BigEndian.PutUint32(payload, uint32(i))
			binary.BigEndian.PutUint32(payload[len(payload)-4:], uint32(i))
			err := SendFragmentedDatagram(func(raw []byte) error {
				d, err := DecodeDatagram(raw)
				if err != nil {
					return err
				}
				if d.FragCount != 2 {
					t.Fatalf("got %d fragments, want 2", d.FragCount)
				}
				if d.FragID == 0 {
					if _, _, ok := df.Feed(d); ok {
						t.Fatal("completed on first fragment")
					}
				} else {
					d.Payload = bytes.Clone(d.Payload)
					last[i] = d
				}
				return nil
			}, uint32(i), 7, addr, payload, defaultDatagramMT)
			if err != nil {
				t.Fatal(err)
			}
			// 用虚拟时钟明确各包的先后顺序。
			time.Sleep(time.Microsecond)
		}
		completed := 0
		for i, d := range last {
			gotAddr, got, ok := df.Feed(d)
			if !ok {
				continue
			}
			binary.BigEndian.PutUint32(payload, uint32(i))
			binary.BigEndian.PutUint32(payload[len(payload)-4:], uint32(i))
			if gotAddr != addr || !bytes.Equal(got, payload) {
				t.Fatalf("invalid reassembly for session %d", i)
			}
			completed++
		}
		if completed != len(last) || len(df.entries) != 0 {
			t.Fatalf("completed %d/%d packets, %d pending", completed, len(last), len(df.entries))
		}
	})
}

func TestDefraggerEviction(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		df := NewDefragger()
		d := QUICDatagram{SessionID: 1, FragCount: 2, Addr: "127.0.0.1:53", Payload: []byte("a")}
		for i := range defragMaxEntries {
			d.PacketID = uint16(i)
			df.Feed(d)
			time.Sleep(time.Microsecond)
		}
		df.Feed(d)
		if len(df.entries) != defragMaxEntries {
			t.Fatal("duplicate evicted a pending packet")
		}
		d.PacketID = 0
		d.FragCount = 3
		df.Feed(d)
		if len(df.entries) != defragMaxEntries {
			t.Fatal("replacement evicted another packet")
		}
		d.PacketID = defragMaxEntries
		df.Feed(d)
		if len(df.entries) != defragMaxEntries || df.entries[defragKey{1, 1}] != nil || df.entries[defragKey{1, 0}] == nil {
			t.Fatal("new packet must evict only the oldest pending packet")
		}
	})
}

func TestDefraggerExpiry(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		df := NewDefragger()
		d := QUICDatagram{FragCount: 2, Addr: "127.0.0.1:53", Payload: []byte("old")}
		df.Feed(d)
		time.Sleep(defragTTL)
		df.Feed(d)
		time.Sleep(time.Nanosecond)
		d.FragID, d.Payload = 1, []byte("b")
		if _, _, ok := df.Feed(d); ok {
			t.Fatal("duplicate extended the lifetime of an expired packet")
		}
		d.FragID, d.Payload = 0, []byte("a")
		if _, got, ok := df.Feed(d); !ok || string(got) != "ab" {
			t.Fatalf("reused packet ID returned %q, complete=%v", got, ok)
		}
	})
}

func TestDefraggerReusedBuffer(t *testing.T) {
	df := NewDefragger()
	buf := make([]byte, 1)
	d := QUICDatagram{FragCount: 3, Addr: "127.0.0.1:53", Payload: buf}
	for _, id := range []uint8{2, 0, 2} {
		d.FragID, buf[0] = id, 'a'+id
		if _, _, ok := df.Feed(d); ok {
			t.Fatal("duplicate counted toward completion")
		}
	}
	d.FragID, buf[0] = 1, 'b'
	_, got, ok := df.Feed(d)
	buf[0] = 'x'
	if !ok || string(got) != "abc" {
		t.Fatalf("got %q, complete=%v", got, ok)
	}
}

func TestDefraggerExpiryOrder(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		df := NewDefragger()
		d := QUICDatagram{FragCount: 2, Addr: "127.0.0.1:53", Payload: []byte("a")}
		for i := range 4 {
			d.PacketID = uint16(i)
			df.Feed(d)
		}
		d.FragID, d.Payload = 1, []byte("b")
		for _, id := range []uint16{1, 3} {
			d.PacketID = id
			if _, got, ok := df.Feed(d); !ok || string(got) != "ab" {
				t.Fatalf("failed to complete packet %d", id)
			}
		}
		time.Sleep(time.Second)
		d.PacketID = 4
		df.Feed(d)
		time.Sleep(defragTTL - time.Second + time.Nanosecond)
		d.FragID, d.Payload = 0, []byte("a")
		if _, got, ok := df.Feed(d); !ok || string(got) != "ab" {
			t.Fatal("expired a live packet")
		}
		if len(df.entries) != 0 || df.oldest != nil || df.newest != nil {
			t.Fatal("expired or completed entries retained")
		}
	})
}

func TestDefraggerConcurrent(t *testing.T) {
	df := NewDefragger()
	var wg sync.WaitGroup
	completed := make(chan []byte, maxQUICFragments)
	want := make([]byte, maxQUICFragments)
	for i := range want {
		want[i] = byte(i)
		wg.Go(func() {
			d := QUICDatagram{FragID: uint8(i), FragCount: maxQUICFragments, Addr: "[::1]:53", Payload: []byte{byte(i)}}
			if _, got, ok := df.Feed(d); ok {
				completed <- got
			}
		})
	}
	wg.Wait()
	if len(completed) != 1 || !bytes.Equal(<-completed, want) {
		t.Fatal("expected exactly one packet in fragment order")
	}
}

func BenchmarkDefragger(b *testing.B) {
	d := QUICDatagram{SessionID: 1, FragCount: 2, Addr: "127.0.0.1:53", Payload: make([]byte, 1100)}
	b.Run("TwoFragments", func(b *testing.B) {
		df := NewDefragger()
		end := d
		end.FragID, end.Payload = 1, make([]byte, 300)
		b.ReportAllocs()
		for b.Loop() {
			df.Feed(d)
			if _, _, ok := df.Feed(end); !ok {
				b.Fatal("incomplete packet")
			}
		}
	})
	b.Run("FullTableNewPacket", func(b *testing.B) {
		df := NewDefragger()
		first := d
		for i := range defragMaxEntries {
			first.PacketID = uint16(i)
			df.Feed(first)
		}
		b.ReportAllocs()
		for b.Loop() {
			first.PacketID++
			df.Feed(first)
		}
	})
}

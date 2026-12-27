package protocol

import (
	"bytes"
	"encoding/binary"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/apernet/quic-go"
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

func TestDefraggerLimitsAndAddrConsistency(t *testing.T) {
	df := NewDefragger()
	// 1. 同一 (SessionID, PacketID) 后续分片地址不一致应被忽略，不污染原重组。
	df.Feed(QUICDatagram{SessionID: 1, PacketID: 10, FragID: 0, FragCount: 2, Addr: "127.0.0.1:53", Payload: []byte("hello")})
	if _, _, ok := df.Feed(QUICDatagram{SessionID: 1, PacketID: 10, FragID: 1, FragCount: 2, Addr: "127.0.0.2:53", Payload: []byte("evil")}); ok {
		t.Fatal("地址不一致的分片不应完成重组")
	}
	gotAddr, got, ok := df.Feed(QUICDatagram{SessionID: 1, PacketID: 10, FragID: 1, FragCount: 2, Addr: "127.0.0.1:53", Payload: []byte("world")})
	if !ok || gotAddr != "127.0.0.1:53" || string(got) != "helloworld" {
		t.Fatalf("原分片被异常污染: ok=%v addr=%q got=%q", ok, gotAddr, got)
	}

	// 2. 单包累计长度超过最大 UDP 载荷应被拒绝并清理条目。
	bigChunk := make([]byte, 33000)
	df.Feed(QUICDatagram{SessionID: 2, PacketID: 1, FragID: 0, FragCount: 2, Addr: "127.0.0.1:53", Payload: bigChunk})
	if _, _, ok := df.Feed(QUICDatagram{SessionID: 2, PacketID: 1, FragID: 1, FragCount: 2, Addr: "127.0.0.1:53", Payload: bigChunk}); ok {
		t.Fatal("超 65535 字节单包不应完成重组")
	}
	if len(df.entries) != 0 || df.totalBytes != 0 {
		t.Fatalf("超限单包未清理: entries=%d totalBytes=%d", len(df.entries), df.totalBytes)
	}

	// 3. 总分片缓存不得超过 defragMaxTotalBytes，超限时淘汰最老条目。
	chunk := make([]byte, 16384)
	for i := range 300 {
		df.Feed(QUICDatagram{SessionID: 3, PacketID: uint16(i), FragID: 0, FragCount: 2, Addr: "127.0.0.1:53", Payload: chunk})
	}
	if df.totalBytes > defragMaxTotalBytes {
		t.Fatalf("总缓存超限: got %d want <= %d", df.totalBytes, defragMaxTotalBytes)
	}
	if df.entries[defragKey{3, 0}] != nil {
		t.Fatal("最老条目未被淘汰")
	}
}

func TestSendDatagramAdaptiveAndTooLarge(t *testing.T) {
	payload := bytes.Repeat([]byte("m"), 2500)
	var pid atomic.Uint32
	var maxDgram atomic.Int32
	maxDgram.Store(defaultDatagramMT)

	var sent [][]byte
	const pathLimit = 800
	err := SendDatagramAdaptive(func(p []byte) error {
		if len(p) > pathLimit {
			return &quic.DatagramTooLargeError{MaxDatagramPayloadSize: pathLimit}
		}
		sent = append(sent, bytes.Clone(p))
		return nil
	}, 9, &pid, []byte("127.0.0.1:5353"), payload, &maxDgram)
	if err != nil {
		t.Fatalf("自适应重分片发送失败: %v", err)
	}
	if got := maxDgram.Load(); got != pathLimit {
		t.Fatalf("maxDgram 未下调: got %d want %d", got, pathLimit)
	}
	df := NewDefragger()
	var gotAddr string
	var gotPayload []byte
	var complete bool
	for _, raw := range sent {
		d, err := DecodeDatagram(raw)
		if err != nil {
			t.Fatal(err)
		}
		gotAddr, gotPayload, complete = df.Feed(d)
	}
	if !complete || gotAddr != "127.0.0.1:5353" || !bytes.Equal(gotPayload, payload) {
		t.Fatalf("自适应重分片重组失败: complete=%v addr=%q len=%d", complete, gotAddr, len(gotPayload))
	}

	// 超最大分片容量应返回 ErrDatagramTooLarge。
	var smallMax atomic.Int32
	smallMax.Store(64)
	err = SendDatagramAdaptive(func([]byte) error { return nil }, 9, &pid, []byte("127.0.0.1:5353"), make([]byte, 30000), &smallMax)
	if !errors.Is(err, ErrDatagramTooLarge) {
		t.Fatalf("超限错误未包装 ErrDatagramTooLarge: %v", err)
	}

	// H2 UDP 帧编码超限也应返回 ErrDatagramTooLarge。
	var dst [maxUDPPayload + 64]byte
	if _, err := EncodeUDPFrame(dst[:], "127.0.0.1:53", make([]byte, maxUDPPayload+1)); !errors.Is(err, ErrDatagramTooLarge) {
		t.Fatalf("EncodeUDPFrame 未包装 ErrDatagramTooLarge: %v", err)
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

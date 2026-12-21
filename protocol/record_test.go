package protocol

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sync"
	"testing"
)

func testTunnelPair(t testing.TB, clientPad, serverPad *PaddingScheme) (*TunnelConn, *TunnelConn) {
	t.Helper()
	var k1, k2 [32]byte
	var iv1, iv2 [12]byte
	_, _ = rand.Read(k1[:])
	_, _ = rand.Read(k2[:])
	_, _ = rand.Read(iv1[:])
	_, _ = rand.Read(iv2[:])

	a1, err := NewAEAD(AES256GCM, k1[:])
	if err != nil {
		t.Fatal(err)
	}
	a2, err := NewAEAD(AES256GCM, k2[:])
	if err != nil {
		t.Fatal(err)
	}
	cRaw, sRaw := net.Pipe()
	c := newTunnelConn(cRaw, nil, trafficKey{aead: a2, iv: iv2}, trafficKey{aead: a1, iv: iv1}, clientPad)
	s := newTunnelConn(sRaw, nil, trafficKey{aead: a1, iv: iv1}, trafficKey{aead: a2, iv: iv2}, serverPad)
	t.Cleanup(func() {
		_ = c.Close()
		_ = s.Close()
	})
	return c, s
}

func TestTunnelRecordRoundTripAndPadding(t *testing.T) {
	c, s := testTunnelPair(t, DefaultPadding(), nil)

	// 连续写入 12 批数据，跨越 stop=8 的整形窗口与稳态直通区间，含超大块 >16 KiB。
	var sent bytes.Buffer
	sizes := []int{24, 180, 600, 1200, 50, 700, 300, 900, 4096, 20000, 16384, 512}
	errCh := make(chan error, 1)
	go func() {
		for _, sz := range sizes {
			chunk := make([]byte, sz)
			_, _ = rand.Read(chunk)
			sent.Write(chunk)
			if _, err := c.Write(chunk); err != nil {
				errCh <- err
				return
			}
		}
		errCh <- c.Close()
	}()

	got, err := io.ReadAll(s)
	if err != nil {
		t.Fatalf("read failed: %v", err)
	}
	if werr := <-errCh; werr != nil {
		t.Fatalf("write failed: %v", werr)
	}
	if !bytes.Equal(got, sent.Bytes()) {
		t.Fatalf("payload mismatch: got %d bytes, want %d bytes", len(got), sent.Len())
	}
}

type recordRecorder struct {
	net.Conn
	mu      sync.Mutex
	records []int
}

func (r *recordRecorder) Write(p []byte) (int, error) {
	r.mu.Lock()
	// 每次 sealAndWriteLocked 写入单条完整 0x17 记录。
	if len(p) >= headerLen && p[0] == 0x17 && p[1] == 0x03 && p[2] == 0x03 {
		r.records = append(r.records, int(binary.BigEndian.Uint16(p[3:headerLen])))
	}
	r.mu.Unlock()
	return r.Conn.Write(p)
}

func TestPaddingCheckMarkAndStopSwitch(t *testing.T) {
	scheme, err := ParsePadding(
		"stop=2",
		"0=100-100,c,300-300",
		"1=200-200",
	)
	if err != nil {
		t.Fatal(err)
	}
	var key [32]byte
	var iv [12]byte
	_, _ = rand.Read(key[:])
	_, _ = rand.Read(iv[:])
	aead, _ := NewAEAD(AES256GCM, key[:])

	cRaw, sRaw := net.Pipe()
	rec := &recordRecorder{Conn: cRaw}
	c := newTunnelConn(rec, nil, trafficKey{aead: aead, iv: iv}, trafficKey{aead: aead, iv: iv}, scheme)
	s := newTunnelConn(sRaw, nil, trafficKey{aead: aead, iv: iv}, trafficKey{aead: aead, iv: iv}, nil)
	defer c.Close()
	defer s.Close()

	go func() {
		_, _ = io.Copy(io.Discard, s)
	}()

	// 第 0 次写入 40 字节：首段 100 字节发完后缓冲区为空，检查符 c 应立即终止，不发 300 字节冗余包。
	if _, err := c.Write(make([]byte, 40)); err != nil {
		t.Fatal(err)
	}
	// 第 1 次写入 10 字节：填充到 200 字节，随后达到 stop=2。
	if _, err := c.Write(make([]byte, 10)); err != nil {
		t.Fatal(err)
	}
	// 第 2 次写入 1024 字节：已过 stop，应直接走 RAW_DATA（1 字节类型头 + 1024 + 16 字节标签 = 1041）。
	if _, err := c.Write(make([]byte, 1024)); err != nil {
		t.Fatal(err)
	}

	rec.mu.Lock()
	got := append([]int(nil), rec.records...)
	rec.mu.Unlock()

	if len(got) != 3 {
		t.Fatalf("expected exactly 3 records (CheckMark stopped dummy packet), got %d: %v", len(got), got)
	}
	// PADDED_DATA = 3B 头 + target + 16B tag
	if got[0] != 3+100+16 {
		t.Fatalf("record 0 len = %d, want %d", got[0], 3+100+16)
	}
	if got[1] != 3+200+16 {
		t.Fatalf("record 1 len = %d, want %d", got[1], 3+200+16)
	}
	// RAW_DATA = 1B 头 + 1024 + 16B tag
	if got[2] != 1+1024+16 {
		t.Fatalf("record 2 len = %d, want %d (RAW_DATA)", got[2], 1+1024+16)
	}
}

func TestTunnelRejectsTamperedFirstRecord(t *testing.T) {
	var key [32]byte
	var iv [12]byte
	_, _ = rand.Read(key[:])
	_, _ = rand.Read(iv[:])
	aead, _ := NewAEAD(AES256GCM, key[:])

	cRaw, sRaw := net.Pipe()
	s := newTunnelConn(sRaw, nil, trafficKey{aead: aead, iv: iv}, trafficKey{aead: aead, iv: iv}, nil)
	defer s.Close()

	go func() {
		defer cRaw.Close()
		// 构造合法外层 0x17 头部但密文/标签损坏的首条记录。
		bad := make([]byte, headerLen+32)
		bad[0], bad[1], bad[2] = 0x17, 0x03, 0x03
		binary.BigEndian.PutUint16(bad[3:headerLen], 32)
		_, _ = cRaw.Write(bad)
	}()

	err := s.VerifyFirst()
	if !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("VerifyFirst error = %v, want ErrInvalidRequest", err)
	}
}

func TestTunnelSeqExhausted(t *testing.T) {
	c, _ := testTunnelPair(t, nil, nil)
	c.txSeq = maxRecordSeq
	_, err := c.Write([]byte("hello"))
	if !errors.Is(err, ErrSeqExhausted) {
		t.Fatalf("Write error = %v, want ErrSeqExhausted", err)
	}
	if !c.Exhausted() {
		t.Fatal("expected Exhausted() == true")
	}
}

func BenchmarkTunnelRecord(b *testing.B) {
	for _, tc := range []struct {
		name string
		size int
	}{
		{"256B", 256},
		{"1KiB", 1024},
		{"16KiB", 16384},
	} {
		b.Run(tc.name, func(b *testing.B) {
			var k1, k2 [32]byte
			var iv1, iv2 [12]byte
			_, _ = rand.Read(k1[:])
			_, _ = rand.Read(k2[:])
			a1, _ := NewAEAD(AES256GCM, k1[:])
			a2, _ := NewAEAD(AES256GCM, k2[:])

			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				b.Fatal(err)
			}
			defer ln.Close()

			sCh := make(chan net.Conn, 1)
			go func() {
				conn, _ := ln.Accept()
				sCh <- conn
			}()
			cRaw, err := net.Dial("tcp", ln.Addr().String())
			if err != nil {
				b.Fatal(err)
			}
			sRaw := <-sCh

			c := newTunnelConn(cRaw, nil, trafficKey{aead: a2, iv: iv2}, trafficKey{aead: a1, iv: iv1}, nil)
			s := newTunnelConn(sRaw, nil, trafficKey{aead: a1, iv: iv1}, trafficKey{aead: a2, iv: iv2}, nil)
			defer c.Close()
			defer s.Close()

			payload := make([]byte, tc.size)
			recv := make([]byte, tc.size)
			done := make(chan struct{})
			go func() {
				defer close(done)
				for {
					if _, err := io.ReadFull(s, recv); err != nil {
						return
					}
				}
			}()

			b.SetBytes(int64(tc.size))
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				if _, err := c.Write(payload); err != nil {
					b.Fatal(err)
				}
			}
			b.StopTimer()
			_ = c.Close()
			_ = s.Close()
			<-done
		})
	}
}

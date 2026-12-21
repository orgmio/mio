package protocol

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"testing"
)

func tlsRecord(kind byte, body []byte) []byte {
	return append(binary.BigEndian.AppendUint16([]byte{kind, 3, 3}, uint16(len(body))), body...)
}

func helloBytes(kind byte, random [32]byte) []byte {
	return append(append([]byte{kind, 0, 0, 36, 3, 3}, random[:]...), 0, 0)
}

func TestHelloRetry(t *testing.T) {
	retry := helloBytes(2, retryRandom)
	want := [32]byte{1, 2, 3}
	final := helloBytes(2, want)
	var h hello
	for _, record := range [][]byte{
		tlsRecord(22, retry[:39]), tlsRecord(22, retry[39:]),
		tlsRecord(20, []byte{1}), tlsRecord(22, final[:12]),
	} {
		for _, v := range record {
			h.feed([]byte{v}, 2)
		}
		if h.invalid || h.ready {
			t.Fatal("最终 ServerHello 到达前已结束观察")
		}
	}
	h.feed(tlsRecord(22, final[12:]), 2)
	if !h.ready || h.random() != want {
		t.Fatal("未取到最终 ServerHello 随机数")
	}
}

func TestPeekRecord(t *testing.T) {
	for _, tc := range []struct {
		data []byte
		want error
	}{
		{[]byte{23, 3}, io.EOF},
		{[]byte{23, 3, 3, 0, 2, 1}, io.EOF},
		{[]byte{23, 2, 3, 0, 1, 1}, ErrInvalidRequest},
		{[]byte{23, 3, 3, 0, 0}, ErrInvalidRequest},
		{tlsRecord(23, make([]byte, maxRecord+1)), ErrInvalidRequest},
		{tlsRecord(23, make([]byte, maxRecord)), nil},
	} {
		r := bufio.NewReaderSize(bytes.NewReader(tc.data), 32<<10)
		p, err := peekRecord(r)
		if !errors.Is(err, tc.want) || err == nil && !bytes.Equal(p, tc.data) {
			t.Fatalf("记录长度 %d，返回 %v", len(tc.data), err)
		}
		all, err := io.ReadAll(r)
		requireOK(t, err)
		if !bytes.Equal(all, tc.data) {
			t.Fatal("检查记录消耗了数据")
		}
	}
}

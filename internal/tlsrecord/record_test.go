package tlsrecord

import (
	"bufio"
	"bytes"
	"io"
	"os"
	"strings"
	"testing"
	"testing/iotest"
)

type timeoutOnce bool

func (r *timeoutOnce) Read([]byte) (int, error) {
	if *r {
		return 0, io.EOF
	}
	*r = true
	return 0, os.ErrDeadlineExceeded
}

func TestPartialRecordTimeout(t *testing.T) {
	for _, prefix := range []string{"\x16\x03", "\x16\x03\x03\x00\x10abc"} {
		src := bufio.NewReader(io.MultiReader(strings.NewReader(prefix), new(timeoutOnce), strings.NewReader("rest")))
		var out bytes.Buffer
		resumed := false
		err := CopyRecords(&out, src, func(waiting bool) {
			resumed = !waiting
		}, func([]byte, []byte) Action { t.Fatal("inspected partial record"); return Claim })
		if !CleanEOF(err) || !resumed || out.String() != prefix+"rest" {
			t.Fatalf("got %q, %v", out.String(), err)
		}
	}
}

func TestForwardRecordsAcrossReads(t *testing.T) {
	first := "\x16\x03\x03\x00\x01A"
	next := "\x17\x03\x03\x00\x03BCD"
	for cut := 0; cut <= len(next); cut++ {
		src := bufio.NewReader(iotest.OneByteReader(strings.NewReader(first + next + next[:cut])))
		var out bytes.Buffer
		calls := 0
		err := CopyRecords(&out, src, func(bool) {}, func([]byte, []byte) Action { calls++; return ForwardRecords })
		want := first + next
		if cut == len(next) {
			want += next
		}
		if !CleanEOF(err) || calls != 1 || out.String() != want {
			t.Fatalf("cut %d: got %x, inspections=%d, err=%v", cut, out.Bytes(), calls, err)
		}
	}
}

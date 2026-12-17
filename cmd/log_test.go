package cmd

import (
	"bytes"
	"context"
	"log/slog"
	"strings"
	"testing"
)

func TestLogHandlerEscapesControlCharacters(t *testing.T) {
	var out bytes.Buffer
	h := newLogHandler(&out, slog.LevelDebug, false, timestampNone)
	logger := slog.New(h)

	logger.InfoContext(context.Background(), "inbound/mio: inbound connection to evil.com\nINFO fake-line\x1b[31mred", "k\ney", "v\ral\t\x7f")

	got := out.String()
	if strings.Count(got, "\n") != 1 {
		t.Fatalf("expected exactly 1 trailing newline, got %q", got)
	}
	if strings.Contains(got, "\x1b") || strings.Contains(got, "\r") || strings.Contains(got, "\x7f") {
		t.Fatalf("raw control characters leaked into log output: %q", got)
	}
	wantSub := `evil.com\nINFO fake-line\x1b[31mred k\ney=v\ral\t\x7f`
	if !strings.Contains(got, wantSub) {
		t.Fatalf("got %q, want substring %q", got, wantSub)
	}
}

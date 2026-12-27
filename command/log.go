package command

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"log"
	"log/slog"
	"os"
	"strings"
	"sync"
	"time"
)

const (
	logTimeLayout = "-0700 2006-01-02 15:04:05"
	hexDigits     = "0123456789abcdef"
)

type logConfig struct {
	Enable    bool   `toml:"enable"`
	Level     string `toml:"level"`
	Output    string `toml:"output"`
	Timestamp bool   `toml:"timestamp"`
}

func parseLogLevel(s string) slog.Level {
	switch s {
	case "debug":
		return slog.LevelDebug
	case "warn":
		return slog.LevelWarn
	case "error":
		return slog.LevelError
	default:
		return slog.LevelInfo
	}
}

func setupLog(cfg logConfig, console io.Writer) (func() error, error) {
	prevSlog := slog.Default()
	prevOut := log.Writer()
	prevFlags := log.Flags()

	if !cfg.Enable {
		slog.SetDefault(slog.New(slog.DiscardHandler))
		log.SetOutput(io.Discard)
		return func() error {
			slog.SetDefault(prevSlog)
			log.SetOutput(prevOut)
			log.SetFlags(prevFlags)
			return nil
		}, nil
	}

	w := console
	if w == nil {
		w = os.Stderr
	}
	var f *os.File
	isFile := false
	if cfg.Output != "" {
		file, err := os.OpenFile(cfg.Output, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
		if err != nil {
			return nil, fmt.Errorf("open log output %q: %w", cfg.Output, err)
		}
		f = file
		w = file
		isFile = true
	}

	color := !isFile && useColor(w)
	h := newLogHandler(w, parseLogLevel(cfg.Level), cfg.Timestamp, isFile, color)
	logger := slog.New(h)
	slog.SetDefault(logger)
	log.SetFlags(0)
	log.SetOutput(&stdLogBridge{logger: logger})

	return func() error {
		slog.SetDefault(prevSlog)
		log.SetOutput(prevOut)
		log.SetFlags(prevFlags)
		if f != nil {
			return f.Close()
		}
		return nil
	}, nil
}

func useColor(w io.Writer) bool {
	if os.Getenv("NO_COLOR") != "" || os.Getenv("TERM") == "dumb" {
		return false
	}
	f, ok := w.(*os.File)
	if !ok {
		return false
	}
	fi, err := f.Stat()
	return err == nil && fi.Mode()&os.ModeCharDevice != 0
}

type stdLogBridge struct {
	logger *slog.Logger
}

func (b *stdLogBridge) Write(p []byte) (int, error) {
	msg := strings.TrimRight(string(p), "\r\n")
	if msg != "" {
		b.logger.Warn(msg)
	}
	return len(p), nil
}

type logHandler struct {
	mu        *sync.Mutex
	w         io.Writer
	level     slog.Level
	timestamp bool
	isFile    bool
	color     bool
	start     time.Time
	attrs     []slog.Attr
	group     string
}

func newLogHandler(w io.Writer, level slog.Level, timestamp, isFile, color bool) *logHandler {
	return &logHandler{
		mu:        &sync.Mutex{},
		w:         w,
		level:     level,
		timestamp: timestamp,
		isFile:    isFile,
		color:     color,
		start:     time.Now(),
	}
}

func (h *logHandler) Enabled(_ context.Context, level slog.Level) bool {
	return level >= h.level
}

func (h *logHandler) Handle(_ context.Context, r slog.Record) error {
	var line bytes.Buffer
	lvl := levelTag(r.Level, h.color)
	switch {
	case h.timestamp:
		t := r.Time
		if t.IsZero() {
			t = time.Now()
		}
		line.WriteString(t.Format(logTimeLayout))
		line.WriteByte(' ')
		line.WriteString(lvl)
		line.WriteByte(' ')
	case !h.isFile:
		secs := max(int64(time.Since(h.start)/time.Second), 0)
		fmt.Fprintf(&line, "%s[%04d] ", lvl, secs)
	default:
		line.WriteString(lvl)
		line.WriteByte(' ')
	}
	writeSanitized(&line, r.Message)
	for _, a := range h.attrs {
		writeAttr(&line, h.group, a)
	}
	r.Attrs(func(a slog.Attr) bool {
		writeAttr(&line, h.group, a)
		return true
	})
	line.WriteByte('\n')

	h.mu.Lock()
	_, err := h.w.Write(line.Bytes())
	h.mu.Unlock()
	return err
}

func (h *logHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	cp := *h
	cp.attrs = append(append([]slog.Attr(nil), h.attrs...), attrs...)
	return &cp
}

func (h *logHandler) WithGroup(name string) slog.Handler {
	if name == "" {
		return h
	}
	cp := *h
	cp.group = h.group + name + "."
	return &cp
}

func levelTag(l slog.Level, color bool) string {
	var tag, code string
	switch {
	case l < slog.LevelInfo:
		tag, code = "DEBUG", "\x1b[37m"
	case l < slog.LevelWarn:
		tag, code = "INFO", "\x1b[36m"
	case l < slog.LevelError:
		tag, code = "WARN", "\x1b[33m"
	default:
		tag, code = "ERROR", "\x1b[31m"
	}
	if !color {
		return tag
	}
	return code + tag + "\x1b[0m"
}

func writeSanitized(line *bytes.Buffer, s string) {
	start := 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 0x20 && c != 0x7f {
			continue
		}
		if i > start {
			line.WriteString(s[start:i])
		}
		switch c {
		case '\n':
			line.WriteString(`\n`)
		case '\r':
			line.WriteString(`\r`)
		case '\t':
			line.WriteString(`\t`)
		default:
			line.WriteString(`\x`)
			line.WriteByte(hexDigits[c>>4])
			line.WriteByte(hexDigits[c&0x0f])
		}
		start = i + 1
	}
	if start < len(s) {
		line.WriteString(s[start:])
	}
}

func writeAttr(line *bytes.Buffer, group string, attr slog.Attr) {
	val := attr.Value.Resolve()
	if val.Kind() == slog.KindGroup {
		if attr.Key != "" {
			group += attr.Key + "."
		}
		for _, m := range val.Group() {
			writeAttr(line, group, m)
		}
		return
	}
	if attr.Key == "" && val.Equal(slog.Value{}) {
		return
	}
	line.WriteByte(' ')
	writeSanitized(line, group)
	writeSanitized(line, attr.Key)
	line.WriteByte('=')
	writeSanitized(line, val.String())
}

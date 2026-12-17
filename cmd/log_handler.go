package cmd

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"os"
	"strconv"
	"sync"
	"time"
)

// timestampFormat 是完整时间戳的格式，例如 +0800 2026-11-15 19:00:37。
const timestampFormat = "-0700 2006-01-02 15:04:05"

// startTime 是相对时间戳（INFO[0012] 方括号里的秒数）的起点。
var startTime = time.Now()

type timestampMode uint8

const (
	timestampRelative timestampMode = iota // INFO[0012] 消息
	timestampFull                          // +0800 2026-11-15 19:00:37 INFO 消息
	timestampNone                          // INFO 消息
)

type logSink struct {
	mu   sync.Mutex
	out  io.Writer
	file *os.File
}

// logHandler 把 slog 记录写成一行：级别、时间戳、消息。
// 名为 err 的属性接在消息后面写成 ": 错误"，其余属性写成 " 键=值"。
type logHandler struct {
	sink      *logSink
	level     slog.Level
	color     bool
	timestamp timestampMode
	bound     string
	group     string
}

func newLogHandler(out io.Writer, level slog.Level, color bool, timestamp timestampMode) *logHandler {
	return &logHandler{sink: &logSink{out: out}, level: level, color: color, timestamp: timestamp}
}

func (h *logHandler) Enabled(_ context.Context, level slog.Level) bool { return level >= h.level }

var logBufPool = sync.Pool{
	New: func() any { return bytes.NewBuffer(make([]byte, 0, 256)) },
}

func (h *logHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	child := *h
	var fields bytes.Buffer
	fields.WriteString(h.bound)
	for _, attr := range attrs {
		writeAttr(&fields, h.group, attr)
	}
	child.bound = fields.String()
	return &child
}

func (h *logHandler) WithGroup(name string) slog.Handler {
	if name == "" {
		return h
	}
	child := *h
	child.group += name + "."
	return &child
}

func (h *logHandler) Handle(_ context.Context, record slog.Record) error {
	name, color := "DEBUG", "37"
	switch {
	case record.Level >= levelFatal:
		name, color = "FATAL", "31"
	case record.Level >= slog.LevelError:
		name, color = "ERROR", "31"
	case record.Level >= slog.LevelWarn:
		name, color = "WARN", "33"
	case record.Level >= slog.LevelInfo:
		name, color = "INFO", "36"
	}

	line := logBufPool.Get().(*bytes.Buffer)
	line.Reset()
	defer logBufPool.Put(line)

	writeLevel := func() {
		if h.color {
			line.WriteString("\x1b[")
			line.WriteString(color)
			line.WriteByte('m')
			line.WriteString(name)
			line.WriteString("\x1b[0m")
		} else {
			line.WriteString(name)
		}
	}

	switch h.timestamp {
	case timestampFull:
		buf := record.Time.AppendFormat(line.AvailableBuffer(), timestampFormat)
		line.Write(buf)
		line.WriteByte(' ')
		writeLevel()
		line.WriteByte(' ')
	case timestampNone:
		writeLevel()
		line.WriteByte(' ')
	default:
		writeLevel()
		line.WriteByte('[')
		secs := max(0, int64(record.Time.Sub(startTime)/time.Second))
		if secs < 1000 {
			line.WriteByte('0')
		}
		if secs < 100 {
			line.WriteByte('0')
		}
		if secs < 10 {
			line.WriteByte('0')
		}
		line.Write(strconv.AppendInt(line.AvailableBuffer(), secs, 10))
		line.WriteString("] ")
	}
	writeSanitized(line, record.Message)
	line.WriteString(h.bound)
	record.Attrs(func(attr slog.Attr) bool {
		writeAttr(line, h.group, attr)
		return true
	})
	line.WriteByte('\n')

	h.sink.mu.Lock()
	_, err := h.sink.out.Write(line.Bytes())
	h.sink.mu.Unlock()
	return err
}

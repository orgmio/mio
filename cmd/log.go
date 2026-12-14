package cmd

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"strconv"
	"sync"
	"syscall"
	"time"

	"golang.org/x/term"

	"github.com/orgmio/mio/config"
)

// levelFatal 是导致程序退出的错误，显示为 FATAL。
const levelFatal = slog.LevelError + 4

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

const hexDigits = "0123456789abcdef"

// writeSanitized 将字符串写入单行日志缓冲，转义 ASCII 控制字符以防止换行伪造日志或终端 ANSI 序列注入。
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
	value := attr.Value.Resolve()
	if value.Kind() == slog.KindGroup {
		if attr.Key != "" {
			group += attr.Key + "."
		}
		for _, member := range value.Group() {
			writeAttr(line, group, member)
		}
		return
	}
	if attr.Key == "" && value.Equal(slog.Value{}) {
		return
	}
	if group == "" && attr.Key == "err" {
		line.WriteString(": ")
	} else {
		line.WriteByte(' ')
		writeSanitized(line, group)
		writeSanitized(line, attr.Key)
		line.WriteByte('=')
	}
	writeSanitized(line, value.String())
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

// consoleHandler 写到标准错误，时间戳是程序启动以来的秒数。
func consoleHandler(level slog.Level) *logHandler {
	return newLogHandler(os.Stderr, level, !disableColor && term.IsTerminal(int(os.Stderr.Fd())), timestampRelative)
}

// useConsoleLog 是读到配置之前使用的日志。
func useConsoleLog() {
	slog.SetDefault(slog.New(consoleHandler(slog.LevelInfo)))
}

// fatal 把 err 打印到标准错误并以状态码 1 退出，不受配置文件里日志设置的影响。
func fatal(err error) {
	slog.New(consoleHandler(slog.LevelInfo)).Log(context.Background(), levelFatal, err.Error())
	os.Exit(1)
}

// setupLog 按配置文件的 [log] 设置日志，返回的函数用于在退出时关闭日志文件。
//
// timestamp 为 true 时每行带完整时间戳；为 false 时，输出到终端的日志带启动以来的秒数，输出到文件的日志不带时间。
// 颜色只在输出到终端且没有 --disable-color 时使用。
func setupLog(cfg config.Log) (func(), error) {
	if !cfg.Enable {
		slog.SetDefault(slog.New(slog.DiscardHandler))
		return func() {}, nil
	}
	level, err := cfg.SlogLevel()
	if err != nil {
		return nil, err
	}

	if cfg.Output == "" {
		handler := consoleHandler(level)
		if cfg.Timestamp {
			handler.timestamp = timestampFull
		}
		slog.SetDefault(slog.New(handler))
		return func() {}, nil
	}

	openFile := func() (*os.File, error) {
		return os.OpenFile(cfg.Output, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	}
	file, err := openFile()
	if err != nil {
		return nil, fmt.Errorf("open log file %q: %w", cfg.Output, err)
	}
	timestamp := timestampNone
	if cfg.Timestamp {
		timestamp = timestampFull
	}
	handler := newLogHandler(file, level, false, timestamp)
	handler.sink.file = file
	slog.SetDefault(slog.New(handler))

	hup := make(chan os.Signal, 1)
	signal.Notify(hup, syscall.SIGHUP)
	done := make(chan struct{})
	var wg sync.WaitGroup
	wg.Go(func() {
		for {
			select {
			case <-done:
				return
			case <-hup:
				next, err := openFile()
				if err != nil {
					slog.Warn("reopen log file", "path", cfg.Output, "err", err)
					continue
				}
				handler.sink.mu.Lock()
				old := handler.sink.file
				handler.sink.file = next
				handler.sink.out = next
				handler.sink.mu.Unlock()
				if old != nil {
					old.Close()
				}
			}
		}
	})
	var closeOnce sync.Once
	return func() {
		closeOnce.Do(func() {
			signal.Stop(hup)
			close(done)
			wg.Wait()
			handler.sink.mu.Lock()
			if handler.sink.file != nil {
				handler.sink.file.Close()
				handler.sink.file = nil
				handler.sink.out = io.Discard
			}
			handler.sink.mu.Unlock()
		})
	}, nil
}

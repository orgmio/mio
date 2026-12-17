package cmd

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"sync"
	"syscall"

	"golang.org/x/term"

	"github.com/orgmio/mio/config"
)

// levelFatal 是导致程序退出的错误，显示为 FATAL。
const levelFatal = slog.LevelError + 4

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

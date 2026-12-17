package cmd

import (
	"bytes"
	"log/slog"
)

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

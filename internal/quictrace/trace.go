package quictrace

import (
	"context"

	"github.com/apernet/quic-go/qlogwriter"
)

// Key 仅供代理模拟在建连时注入客户端追踪器。
type Key struct{}

func From(ctx context.Context) qlogwriter.Trace {
	trace, _ := ctx.Value(Key{}).(qlogwriter.Trace)
	return trace
}

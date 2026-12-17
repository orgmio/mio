// Package client 提供 MIO 客户端拨号器和 SOCKS5 代理入口。
//
// 使用 [NewDialer] 创建可复用的拨号器，通过 [Dialer.Dial] 连接 TCP 目标，
// 或通过 [Dialer.ListenUDP] 建立 UDP 关联。使用完毕后调用 [Dialer.Close]。
// 需要本地 SOCKS5 监听端口时，使用 [NewSOCKS5]。
package client

import (
	"context"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/orgmio/mio/config"
	"github.com/orgmio/mio/protocol"
)

const dialTimeLimit = 25 * time.Second

// Dialer 最初使用 TCP，让首选传输先尝试打开请求所需的流。
// TCP 使用期间定期验证 QUIC 会话，成功后用于后续请求。
type Dialer struct {
	peer      protocol.Peer
	tcp       *tcpPool
	transport config.Transport
	ctx       context.Context
	cancel    context.CancelFunc
	early     atomic.Bool

	mu         sync.Mutex
	retryDelay time.Duration
	retryTimer *time.Timer
	quic       *quicSession
	quicDial   *quicDialAttempt
}

func NewDialer(peer protocol.Peer) *Dialer {
	return newDialer(peer, config.TransportAuto)
}

func newDialer(peer protocol.Peer, transport config.Transport) *Dialer {
	ctx, cancel := context.WithCancel(context.Background())
	d := &Dialer{peer: peer, transport: transport, ctx: ctx, cancel: cancel}
	d.tcp = newTCPPool(ctx, peer, &d.early)
	return d
}

func (d *Dialer) Dial(ctx context.Context, target string) (net.Conn, error) {
	return d.dial(ctx, protocol.StreamRequest{Target: target})
}

func (d *Dialer) dial(ctx context.Context, request protocol.StreamRequest) (net.Conn, error) {
	conn, _, err := d.dialWithMux(ctx, request)
	return conn, err
}

// Close 取消尚未完成的拨号，并关闭两种传输。
func (d *Dialer) Close() {
	d.cancel()
	d.mu.Lock()
	if d.retryTimer != nil {
		d.retryTimer.Stop()
	}
	quic := d.quic
	d.mu.Unlock()
	if quic != nil {
		quic.Close()
	}
	d.tcp.close()
}

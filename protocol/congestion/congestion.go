// Package congestion 为 mio 的 QUIC 连接提供 cubo 拥塞控制。
package congestion

import (
	"github.com/apernet/quic-go"

	"github.com/orgmio/mio/protocol/congestion/cubo"
)

// UseCubo 在 QUIC 握手完成后为 conn 安装 cubo 拥塞控制器。
func UseCubo(conn *quic.Conn) {
	conn.SetCongestionControl(cubo.NewSender(conn.InitialPacketSize()))
}

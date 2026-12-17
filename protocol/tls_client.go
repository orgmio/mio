package protocol

import (
	"net"

	utls "github.com/refraction-networking/utls"
)

// 使用 Go 风格的 ClientHello。mio 认证仍需通过 uTLS 读取首个 X25519 份额的私钥。
func newTLSClient(raw net.Conn, config *utls.Config) *utls.UConn {
	config.MinVersion = utls.VersionTLS13
	config.NextProtos = []string{"h2"}
	return utls.UClient(raw, config, utls.HelloGolang)
}

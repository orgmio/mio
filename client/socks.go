package client

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"

	"github.com/things-go/go-socks5"
)

// Upstream 由选路器实现，域名交给远端解析。每次调用只为新流或新关联选路。
type Upstream interface {
	DialTCP(ctx context.Context, addr string) (net.Conn, error)
	OpenUDP(ctx context.Context) (Association, error)
}

// NewSOCKS 创建无密码的本地入口，udp 对应客户端的 socks5_udp。
func NewSOCKS(up Upstream, udp bool) (*socks5.Server, error) {
	if up == nil {
		return nil, errors.New("SOCKS5 requires an upstream")
	}
	s := &socks{up: up, udp: udp}
	return socks5.NewServer(
		socks5.WithLogger(socksLogger{}),
		socks5.WithResolver(s),
		socks5.WithDialAndRequest(s.dial),
		socks5.WithAssociateHandle(s.associate),
	), nil
}

type socksLogger struct{}

func (socksLogger) Errorf(format string, args ...any) {
	slog.Error(fmt.Sprintf("outbound/socks5: "+format, args...))
}

type socks struct {
	up  Upstream
	udp bool
}

// 保留 FQDN，避免 go-socks5 默认在本地查询 DNS。
func (*socks) Resolve(ctx context.Context, _ string) (context.Context, net.IP, error) {
	return ctx, nil, nil
}

func (s *socks) dial(ctx context.Context, _ string, addr string, req *socks5.Request) (net.Conn, error) {
	if req.Reserved != 0 || req.DestAddr.Port == 0 || (req.DestAddr.FQDN == "" && req.DestAddr.IP == nil) {
		return nil, errors.New("invalid SOCKS5 CONNECT request")
	}
	conn, err := s.up.DialTCP(ctx, addr)
	if err != nil {
		return nil, err
	}
	if conn == nil {
		return nil, errors.New("upstream returned no TCP stream")
	}
	return stream{conn}, nil
}

// 隧道子流没有独立的 TCP 绑定地址，成功应答中使用 0.0.0.0:0。
type stream struct{ net.Conn }

func (stream) LocalAddr() net.Addr { return &net.TCPAddr{IP: net.IPv4zero} }

func (s stream) CloseWrite() error {
	if c, ok := s.Conn.(interface{ CloseWrite() error }); ok {
		return c.CloseWrite()
	}
	return s.Close()
}

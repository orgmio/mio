package bench

import (
	"context"
	"crypto/x509"
	"errors"
	"net"
	"net/http/httptest"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/orgmio/mio/protocol"
	"github.com/orgmio/mio/server"
)

var trustLoopback sync.Once

// 仅测速进程使用本地测试证书。冷连接必须走真实的双向透传与接管。
func (e *benchEnv) coldPool(t testing.TB) func() *protocol.H2Pool {
	t.Helper()
	site := httptest.NewTLSServer(nil)
	t.Cleanup(site.Close)
	t.Setenv("GODEBUG", os.Getenv("GODEBUG")+",x509usefallbackroots=1")
	trustLoopback.Do(func() {
		roots := x509.NewCertPool()
		roots.AddCert(site.Certificate())
		x509.SetFallbackRoots(roots)
	})
	srv, err := protocol.NewServer(e.privKey, func(ctx context.Context, c *protocol.Conn) error {
		return protocol.ServeH2(ctx, c.Tunnel(nil), nil)
	})
	if err != nil {
		t.Fatal(err)
	}
	cli, err := protocol.NewClient(e.pubKey)
	if err != nil {
		t.Fatal(err)
	}
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(e.ctx)
	done := make(chan struct{})
	var serveErr error
	go func() {
		defer close(done)
		serveErr = server.Listen(ctx, addr, site.Listener.Addr().String(), func() server.Session { return srv.Session() })
	}()
	t.Cleanup(func() {
		cancel()
		<-done
		if !errors.Is(serveErr, context.Canceled) {
			t.Errorf("冷启动监听退出 %v", serveErr)
		}
	})
	ready, stop := context.WithTimeout(ctx, 3*time.Second)
	defer stop()
	for {
		select {
		case <-done:
			t.Fatal(serveErr)
		case <-ready.Done():
			t.Fatal(ready.Err())
		default:
		}
		c, err := new(net.Dialer).DialContext(ready, "tcp", addr)
		if err == nil {
			if err := c.Close(); err != nil {
				t.Fatal(err)
			}
			break
		}
	}
	return func() *protocol.H2Pool {
		return protocol.NewH2Pool(func(ctx context.Context) (*protocol.TunnelConn, error) {
			c, err := cli.Dial(ctx, addr, "127.0.0.1")
			if err != nil {
				return nil, err
			}
			return c.Tunnel(protocol.DefaultPadding()), nil
		}, "127.0.0.1", protocol.H2PoolSize)
	}
}

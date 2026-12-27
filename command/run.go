package command

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"strconv"
	"sync"
	"syscall"

	"github.com/apernet/quic-go"
	"github.com/spf13/cobra"

	mioclient "github.com/orgmio/mio/v2/client"
	"github.com/orgmio/mio/v2/protocol"
	mioserver "github.com/orgmio/mio/v2/server"
)

func listenQUICAddr(addr string, tlsConf *tls.Config) (*quic.Listener, error) {
	return quic.ListenAddr(addr, tlsConf, protocol.DefaultQUICConfig())
}

// Run 返回启动 MIO 客户端/服务端的 run 子命令。
func Run() *cobra.Command {
	var path string
	cmd := &cobra.Command{
		Use:          "run",
		Short:        "Run mio service",
		Args:         cobra.NoArgs,
		SilenceUsage: true,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg, err := loadConfig(path)
			if err != nil {
				return err
			}
			closeLog, err := setupLog(logConfig{
				Enable:    cfg.Log.Enable,
				Level:     cfg.Log.Level,
				Output:    cfg.Log.Output,
				Timestamp: cfg.Log.Timestamp,
			}, cmd.ErrOrStderr())
			if err != nil {
				return err
			}
			defer closeLog()

			baseCtx := cmd.Context()
			if baseCtx == nil {
				baseCtx = context.Background()
			}
			ctx, stop := signal.NotifyContext(baseCtx, os.Interrupt, syscall.SIGTERM)
			defer stop()

			return runConfig(ctx, cfg)
		},
	}
	cmd.Flags().StringVarP(&path, "config", "c", "config.toml", "set configuration file path")
	return cmd
}

func runConfig(ctx context.Context, cfg *config) error {
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	var wg sync.WaitGroup
	errCh := make(chan error, 4)
	report := func(err error) {
		if err == nil || errors.Is(err, context.Canceled) || errors.Is(err, net.ErrClosed) {
			return
		}
		select {
		case errCh <- err:
		default:
		}
		cancel()
	}

	if in := cfg.In; in != nil {
		if err := startInbound(runCtx, in, &wg, report); err != nil {
			cancel()
			wg.Wait()
			return err
		}
	}

	if out := cfg.Out; out != nil {
		if err := startOutbound(runCtx, out, &wg, report); err != nil {
			cancel()
			wg.Wait()
			return err
		}
	}

	var firstErr error
	select {
	case firstErr = <-errCh:
	case <-ctx.Done():
	}
	cancel()
	wg.Wait()
	return firstErr
}

func startInbound(ctx context.Context, in *inbound, wg *sync.WaitGroup, report func(error)) error {
	listenAddr := net.JoinHostPort(in.Listen, strconv.Itoa(int(in.ListenPort)))
	destAddr := net.JoinHostPort(in.Dest, strconv.Itoa(int(*in.DestPort)))

	if in.Transport == "auto" || in.Transport == "tcp" {
		protoSrv, err := protocol.NewServer(in.PrivateKey, func(sctx context.Context, c *protocol.Conn) error {
			return protocol.ServeH2(sctx, c.Tunnel(nil), nil)
		})
		if err != nil {
			return fmt.Errorf("init TCP server: %w", err)
		}
		protoSrv.SetDest(in.Dest)
		rawLn, err := new(net.ListenConfig).Listen(ctx, "tcp", listenAddr)
		if err != nil {
			return fmt.Errorf("listen TCP %s: %w", listenAddr, err)
		}
		tcpLn := rawLn.(*net.TCPListener)
		slog.Info(fmt.Sprintf("inbound/tcp: listening on %s (dest %s)", listenAddr, destAddr))
		wg.Go(func() {
			err := mioserver.Serve(ctx, tcpLn, destAddr, func() mioserver.Session {
				return protoSrv.Session()
			})
			report(err)
		})
	}

	if in.Transport == "auto" || in.Transport == "udp" {
		// 同步预检证书与端口绑定，保证 auto 模式下 UDP 不可用时只告警、继续提供 TCP。
		tlsConf, err := protocol.QUICServerTLSWithCert(in.PrivateKey, in.Dest, in.QUICCert, in.QUICKey)
		if err != nil {
			return fmt.Errorf("init QUIC TLS: %w", err)
		}
		certHash, err := protocol.QUICServerCertHash(tlsConf)
		if err != nil {
			return fmt.Errorf("hash QUIC cert: %w", err)
		}
		ln, err := listenQUICAddr(listenAddr, tlsConf)
		if err != nil {
			if in.Transport == "auto" {
				slog.Warn(fmt.Sprintf("inbound/quic: unavailable on %s, continuing with TCP only: %v", listenAddr, err))
				return nil
			}
			return fmt.Errorf("listen QUIC %s: %w", listenAddr, err)
		}
		slog.Info(fmt.Sprintf("inbound/quic: listening on %s (dest %s)", listenAddr, destAddr))
		wg.Go(func() {
			err := mioserver.ServeQUIC(ctx, ln, in.Dest, destAddr, in.PrivateKey, certHash, nil)
			if in.Transport == "auto" && ctx.Err() == nil {
				slog.Warn(fmt.Sprintf("inbound/quic: stopped, continuing with TCP only: %v", err))
				return
			}
			report(err)
		})
	}
	return nil
}

func startOutbound(ctx context.Context, out *outbound, wg *sync.WaitGroup, report func(error)) error {
	socksAddr := net.JoinHostPort(out.SocksListen, strconv.Itoa(int(out.SocksListenPort)))
	serverAddr := net.JoinHostPort(out.Server, strconv.Itoa(int(out.ServerPort)))

	router, err := mioclient.NewRouter(mioclient.RouterConfig{
		Transport: out.Transport,
		Server:    serverAddr,
		PortJump:  out.jump,
		Dest:      out.Dest,
		PublicKey: out.PublicKey,
	})
	if err != nil {
		return fmt.Errorf("init router: %w", err)
	}
	socksSrv, err := mioclient.NewSOCKS(router, out.Socks5UDP)
	if err != nil {
		_ = router.Close()
		return fmt.Errorf("init SOCKS5: %w", err)
	}
	ln, err := new(net.ListenConfig).Listen(ctx, "tcp", socksAddr)
	if err != nil {
		_ = router.Close()
		return fmt.Errorf("listen SOCKS5 %s: %w", socksAddr, err)
	}
	slog.Info(fmt.Sprintf("outbound/socks5: listening on %s (server %s, transport %s)", socksAddr, serverAddr, out.Transport))

	wg.Go(func() {
		stop := context.AfterFunc(ctx, func() {
			_ = ln.Close()
			_ = router.Close()
		})
		defer stop()
		defer router.Close()
		defer ln.Close()

		err := socksSrv.Serve(ln)
		if ctx.Err() != nil {
			return
		}
		report(err)
	})
	return nil
}

package client

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"strconv"
	"time"

	"github.com/apernet/quic-go"

	"github.com/orgmio/mio/protocol"
	"github.com/orgmio/mio/protocol/congestion"
	"github.com/orgmio/mio/protocol/quicauth"
)

const (
	quicDialTimeout = 15 * time.Second
	replyTimeout    = 15 * time.Second
)

// 保留标准 TLS exporter 供 MIO 认证；传输参数使用 Brave 首连样本中的数值。
func quicClientConfig() *quic.Config {
	return &quic.Config{
		HandshakeIdleTimeout:           8 * time.Second,
		InitialPacketSize:              1250,
		MaxIdleTimeout:                 30 * time.Second,
		InitialStreamReceiveWindow:     6 << 20,
		InitialConnectionReceiveWindow: 15 << 20,
		MaxIncomingStreams:             100,
		MaxIncomingUniStreams:          103,
		KeepAlivePeriod:                15 * time.Second,
		MaxStreamReceiveWindow:         32 << 20,
		MaxConnectionReceiveWindow:     64 << 20,
		EnableDatagrams:                true,
	}
}

func dialQUIC(ctx context.Context, peer protocol.Peer) (_ *quicSession, err error) {
	address := net.JoinHostPort(peer.Server, strconv.Itoa(peer.ServerPort))
	started := time.Now()

	slog.InfoContext(ctx, "outbound/mio: QUIC (UDP) dialing", "peer", address)
	defer func() {
		if err == nil {
			return
		}
		if errors.Is(ctx.Err(), context.Canceled) {
			slog.InfoContext(ctx, "outbound/mio: QUIC dial canceled", "peer", address, "elapsed", time.Since(started))
			return
		}
		slog.WarnContext(ctx, "outbound/mio: QUIC dial failed", "peer", address, "elapsed", time.Since(started), "err", err)
	}()
	dialCtx, cancel := context.WithTimeout(ctx, quicDialTimeout)
	defer cancel()
	addrs, err := net.DefaultResolver.LookupIPAddr(dialCtx, peer.Server)
	if err != nil {
		return nil, err
	}
	if len(addrs) == 0 {
		return nil, errors.New("no IP address for QUIC peer")
	}
	// 首选第一个 IPv4，其他地址按解析顺序回退。
	for i, candidate := range addrs {
		if candidate.IP.To4() != nil {
			copy(addrs[1:i+1], addrs[:i])
			addrs[0] = candidate
			break
		}
	}
	deadline, _ := dialCtx.Deadline()
	var failures error
	for i, ip := range addrs {
		if err := dialCtx.Err(); err != nil {
			return nil, errors.Join(failures, err)
		}
		// 每次只占用剩余预算的一份并保留最低单次拨号时间，避免无响应的地址耗尽整个拨号时限。
		remaining := time.Until(deadline)
		if remaining <= 0 {
			return nil, errors.Join(failures, dialCtx.Err())
		}
		budget := min(remaining, max(8*time.Second, remaining/time.Duration(len(addrs)-i)))
		attempt, stop := context.WithTimeout(dialCtx, budget)
		session, err := dialQUICAddress(attempt, peer, ip)
		stop()
		if err == nil {
			return session, nil
		}
		failures = errors.Join(failures, fmt.Errorf("%s: %w", ip.String(), err))
	}
	return nil, failures
}

func dialQUICAddress(ctx context.Context, peer protocol.Peer, ip net.IPAddr) (*quicSession, error) {
	addr := &net.UDPAddr{IP: ip.IP, Port: peer.ServerPort, Zone: ip.Zone}
	network := "udp6"
	if ip.IP.To4() != nil {
		network = "udp4"
	}
	udp, err := net.ListenUDP(network, nil)
	if err != nil {
		return nil, err
	}
	marker, err := quicauth.NewMarker(peer.PublicKey)
	if err != nil {
		udp.Close()
		return nil, err
	}

	transport := &quic.Transport{Conn: udp, ConnectionIDGenerator: quic.ZeroLengthConnectionIDGenerator{}}
	tlsConf := &tls.Config{
		ServerName: peer.Dest,
		NextProtos: []string{"h3"},
		MinVersion: tls.VersionTLS13,
		// 服务端证书是自签的，对端身份由 authenticate 里绑定通道的 HMAC 校验。
		InsecureSkipVerify: true,
		Rand:               quicauth.NewRand(marker),
	}
	conn, err := transport.Dial(ctx, addr, tlsConf, quicClientConfig())
	if err != nil {
		transport.Close()
		udp.Close()
		return nil, fmt.Errorf("quic handshake: %w", err)
	}

	slog.InfoContext(ctx, "outbound/mio: QUIC handshake complete, starting mio authentication", "peer", addr.String())
	congestion.UseCubo(conn)
	session := &quicSession{conn: conn, transport: transport, udp: udp}
	if err := session.authenticate(ctx, peer.PublicKey); err != nil {
		session.Close()
		return nil, fmt.Errorf("quic auth failed (wrong public key, or incompatible with local mio protocol %s): %w", protocol.Version, err)
	}
	session.mux = protocol.NewDatagramMux(conn)
	go session.mux.Run(conn.Context())
	context.AfterFunc(conn.Context(), session.Close)
	slog.InfoContext(ctx, "outbound/mio: QUIC mio session ready", "peer", addr.String())
	return session, nil
}

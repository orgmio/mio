package server

import (
	"context"
	"log/slog"
	"net"
	"strconv"
	"time"
)

const (
	// destRefresh 是重新解析真站 UDP 地址的间隔：真站常在 CDN 后面，IP 会变，TCP 每次连接都重新解析，UDP 也要跟上。
	destRefresh = 5 * time.Minute
)

// resolveDest 解析真站的 UDP 地址。失败时保留上一次的结果。
func (d *demux) resolveDest(parent context.Context) {
	host, portText, err := net.SplitHostPort(d.destName)
	if err != nil {
		return
	}
	port, err := strconv.Atoi(portText)
	if err != nil {
		return
	}
	ctx, cancel := context.WithTimeout(parent, 5*time.Second)
	defer cancel()
	ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil || len(ips) == 0 {
		if d.dest.Load() == nil && parent.Err() == nil {
			if err != nil {
				slog.Warn("inbound/mio: resolve dest udp, unmarked quic traffic will be dropped", "err", err)
			} else {
				slog.Warn("inbound/mio: resolve dest udp, unmarked quic traffic will be dropped")
			}
		}
		return
	}
	addrs := make([]*net.UDPAddr, len(ips))
	for i, ip := range ips {
		addrs[i] = &net.UDPAddr{IP: ip.IP, Port: port, Zone: ip.Zone}
	}
	d.dest.Store(&addrs)
}

func (d *demux) refreshDest(ctx context.Context) {
	ticker := time.NewTicker(destRefresh)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			d.resolveDest(ctx)
		}
	}
}

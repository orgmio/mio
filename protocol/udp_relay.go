package protocol

import (
	"context"
	"net"
	"net/netip"
	"sync"
	"time"
)

const (
	udpDNSTimeout  = 3 * time.Second
	udpDNSCacheTTL = 30 * time.Second
	udpDNSMaxCache = 1024
)

var udpRecvBufPool = sync.Pool{
	New: func() any {
		return new([65535]byte)
	},
}

// AcquireUDPBuffer 从共享缓冲池借出 64 KiB UDP 收包缓冲。
func AcquireUDPBuffer() *[65535]byte {
	return udpRecvBufPool.Get().(*[65535]byte)
}

// ReleaseUDPBuffer 将借出的 UDP 收包缓冲归还缓冲池。
func ReleaseUDPBuffer(b *[65535]byte) {
	if b != nil {
		udpRecvBufPool.Put(b)
	}
}

// UnmapAddrPort 将 IPv4-mapped IPv6 地址（::ffff:a.b.c.d）还原为纯 IPv4，避免线协议膨胀与兼容问题。
func UnmapAddrPort(ap netip.AddrPort) netip.AddrPort {
	if !ap.IsValid() {
		return ap
	}
	return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
}

// NextIdleDeadline 按最近活跃时间计算精确的下一次空闲超时点；若已超时则返回 expired=true。
func NextIdleDeadline(lastActiveNs int64, idle time.Duration) (time.Time, bool) {
	rem := idle - time.Since(time.Unix(0, lastActiveNs))
	if rem <= 0 {
		return time.Time{}, true
	}
	return time.Now().Add(rem), false
}

// WriteUDPWithFallback 依次尝试候选目标 IP，兼容仅 IPv4 或仅 IPv6 宿主机上的双栈域名解析。
func WriteUDPWithFallback(sock *net.UDPConn, ips []netip.Addr, port uint16, payload []byte) error {
	var lastErr error
	for _, ip := range ips {
		if _, err := sock.WriteToUDPAddrPort(payload, netip.AddrPortFrom(ip, port)); err == nil {
			return nil
		} else {
			lastErr = err
		}
	}
	return lastErr
}

type udpDNSEntry struct {
	ips     []netip.Addr
	expires time.Time
}

// UDPResolver 为服务端 H2/QUIC UDP 转发提供带缓存的域名多地址解析。
type UDPResolver struct {
	mu    sync.Mutex
	cache map[string]udpDNSEntry
}

func NewUDPResolver() *UDPResolver {
	return &UDPResolver{cache: make(map[string]udpDNSEntry)}
}

func (r *UDPResolver) LookupCached(host string) ([]netip.Addr, bool) {
	now := time.Now()
	r.mu.Lock()
	entry, ok := r.cache[host]
	if ok && now.After(entry.expires) {
		delete(r.cache, host)
		ok = false
	}
	r.mu.Unlock()
	if !ok {
		return nil, false
	}
	return entry.ips, true
}

func (r *UDPResolver) Resolve(ctx context.Context, host string) ([]netip.Addr, error) {
	if ips, ok := r.LookupCached(host); ok {
		return ips, nil
	}
	resolveCtx, cancel := context.WithTimeout(ctx, udpDNSTimeout)
	raw, err := net.DefaultResolver.LookupNetIP(resolveCtx, "ip", host)
	cancel()
	if err != nil || len(raw) == 0 {
		return nil, err
	}
	ips := make([]netip.Addr, 0, len(raw))
	for _, ip := range raw {
		u := ip.Unmap()
		dup := false
		for _, seen := range ips {
			if seen == u {
				dup = true
				break
			}
		}
		if !dup {
			ips = append(ips, u)
		}
	}
	r.mu.Lock()
	if len(r.cache) >= udpDNSMaxCache {
		clear(r.cache)
	}
	r.cache[host] = udpDNSEntry{ips: ips, expires: time.Now().Add(udpDNSCacheTTL)}
	r.mu.Unlock()
	return ips, nil
}

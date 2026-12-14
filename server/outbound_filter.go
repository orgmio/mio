package server

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"syscall"
)

var (
	errBlockedAddress = errors.New("target resolves to blocked local or private address")
	cgnatPrefix       = netip.MustParsePrefix("100.64.0.0/10") // RFC 6598 (含阿里云元数据 100.100.100.200 与组网内网)
)

// isBlockedOutboundIP 判断解析后的目标 IP 是否属于本机环回、链路本地（含云元数据 169.254.169.254）、
// 私有局域网、CGNAT 共享网段、多播或未指定地址，防止共享密钥客户端通过服务端探测本机或内网（Post-Auth SSRF / DNS Rebinding）。
func isBlockedOutboundIP(addr netip.Addr) bool {
	if !addr.IsValid() {
		return true
	}
	addr = addr.Unmap()
	return addr.IsLoopback() ||
		addr.IsPrivate() ||
		cgnatPrefix.Contains(addr) ||
		addr.IsLinkLocalUnicast() ||
		addr.IsLinkLocalMulticast() ||
		addr.IsMulticast() ||
		addr.IsUnspecified()
}

func safeOutboundControl(_, address string, _ syscall.RawConn) error {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return err
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return fmt.Errorf("invalid dial address %q: %w", host, err)
	}
	if isBlockedOutboundIP(ip) {
		return fmt.Errorf("%w: %s", errBlockedAddress, ip.String())
	}
	return nil
}

func newOutboundDialer() net.Dialer {
	return net.Dialer{
		Timeout: dialTimeout,
		Control: safeOutboundControl,
	}
}

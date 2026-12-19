package server

import (
	"container/list"
	"context"
	"crypto/ecdh"
	"log/slog"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/orgmio/mio/protocol/quicauth"
)

// demux 按客户端地址把 UDP 流分流：带有效标记的交给 QUIC 服务，其余原样转发给真站。
type demux struct {
	sock     *net.UDPConn
	destName string
	dest     atomic.Pointer[[]*net.UDPAddr] // nil 表示还没解析成功，这时未标记的流量会被丢弃
	replay   *quicauth.ReplayCache
	virtual  *virtualConn

	readers sync.WaitGroup
	mu      sync.RWMutex
	flows   map[netip.AddrPort]*flow
	relays  list.List // 从最久未活跃到最近活跃的未认证来源
}

func newDemux(sock *net.UDPConn, server *ecdh.PublicKey, dest string) *demux {
	d := &demux{
		sock:     sock,
		destName: dest,
		replay:   quicauth.NewReplayCache(server),
		virtual:  newVirtualConn(sock),
		flows:    make(map[netip.AddrPort]*flow),
	}
	d.resolveDest(context.Background())
	return d
}

// run 读取数据报并分流。数据报缓冲来自池：交给 QUIC 的缓冲由接收方归还，这里换一个新的；
// 转发给真站的缓冲写完就能复用。
func (d *demux) run(ctx context.Context) {
	ctx, cancel := context.WithCancel(ctx)
	var bg sync.WaitGroup
	bg.Go(func() { d.cleanup(ctx) })
	bg.Go(func() { d.refreshDest(ctx) })
	d.readPackets(ctx)
	cancel()
	bg.Wait()
	d.readers.Wait()
}

func (d *demux) dispatch(p *udpPacket, now time.Time) bool {
	ap := p.addr.AddrPort()
	if ap.Addr().Is4In6() {
		ap = netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
	}
	return d.handle(ap, p, now)
}

// handle 由收包循环串行调用。返回 true 表示 QUIC 队列已接管 p。
func (d *demux) handle(addr netip.AddrPort, p *udpPacket, now time.Time) bool {
	d.mu.RLock()
	f := d.flows[addr]
	if f != nil && f.element == nil {
		f.last.Store(now.UnixNano())
		d.mu.RUnlock()
		return d.virtual.push(p)
	}
	d.mu.RUnlock()

	// 认证前每个包都有机会成为握手包，之前的普通流量不锁定分流结果。
	random := initialClientHelloRandom(p.payload())
	accepted := random != nil && d.replay.Check(random)
	d.mu.Lock()
	if d.flows == nil {
		d.mu.Unlock()
		return false
	}
	f = d.flows[addr]
	if accepted {
		if f != nil {
			d.removeFlowLocked(addr, f)
		}
		f = &flow{}
		f.last.Store(now.UnixNano())
		d.flows[addr] = f
		d.mu.Unlock()
		slog.Debug("inbound/mio: quic flow from " + addr.String() + " accepted")
		return d.virtual.push(p)
	}
	if f == nil {
		f = d.newRelayLocked(addr)
	} else {
		d.relays.MoveToBack(f.element)
	}
	f.last.Store(now.UnixNano())
	relay := f.relay
	d.mu.Unlock()

	// 不完整、无效或没有标记的数据报都立即转发，不暂存。
	if relay == nil {
		relay = d.openRelay()
		if relay == nil {
			return false
		}
		d.mu.Lock()
		if d.flows[addr] != f {
			d.mu.Unlock()
			relay.Close()
			return false
		}
		f.relay = relay
		d.mu.Unlock()
		d.readers.Go(func() { d.readRelay(addr, relay) })
		slog.Debug("inbound/mio: quic flow from " + addr.String() + " relayed to dest")
	}
	relay.Write(p.payload())
	return false
}

package server

import (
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

const (
	maxPending     = 4
	pendingTimeout = 5 * time.Second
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
	unknown int // flows 里不属于 mio 的流的数量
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

// run 读取数据报并分流。数据报缓冲来自池：交给 QUIC 或暂存起来的缓冲由接收方归还，这里换一个新的；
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

// handle 分流一个数据报，返回 true 表示 p 已被交出（进了 QUIC 队列或暂存），调用方不能再用它。
func (d *demux) handle(addr netip.AddrPort, p *udpPacket, now time.Time) bool {
	nowNano := now.UnixNano()

	d.mu.RLock()
	if d.flows == nil {
		d.mu.RUnlock()
		return false
	}
	if f := d.flows[addr]; f != nil && f.kind != flowPending {
		f.last.Store(nowNano)
		switch f.kind {
		case flowMio:
			d.mu.RUnlock()
			return d.virtual.push(p)
		case flowRelay:
			relay := f.relay
			d.mu.RUnlock()
			if relay != nil {
				relay.SetReadDeadline(now.Add(relayIdle))
				relay.Write(p.data[:p.n])
			}
			return false
		}
	}
	d.mu.RUnlock()

	// 锁外预先解析 QUIC Initial 标记，既缩短临界区，又保证合法 mio 首包不被未认证流满容阻塞。
	random, status := initialClientHelloRandom(p.data[:p.n])

	d.mu.Lock()
	if d.flows == nil {
		d.mu.Unlock()
		return false
	}
	f := d.flows[addr]
	if f != nil {
		f.last.Store(nowNano)
		switch f.kind {
		case flowMio:
			d.mu.Unlock()
			return d.virtual.push(p)
		case flowRelay:
			relay := f.relay
			d.mu.Unlock()
			if relay != nil {
				relay.SetReadDeadline(now.Add(relayIdle))
				relay.Write(p.data[:p.n])
			}
			return false
		}
	}

	switch {
	case status == initialRandom && d.replay.Check(random):
		var queued []*udpPacket
		if f == nil {
			f = &flow{kind: flowMio}
			f.last.Store(nowNano)
			d.flows[addr] = f
		} else {
			f.kind = flowMio
			d.unknown--
			queued = f.pending
			f.pending = nil
		}
		d.mu.Unlock()
		slog.Debug("inbound/mio: quic flow from " + addr.String() + " accepted")
		for _, q := range queued {
			if !d.virtual.push(q) {
				putPacket(q)
			}
		}
		return d.virtual.push(p)
	case status == initialIncomplete && (f == nil || len(f.pending) < maxPending):
		if f == nil {
			d.ensureUnknownCapacityLocked()
			f = &flow{kind: flowPending}
			f.last.Store(nowNano)
			d.flows[addr] = f
			d.unknown++
		}
		f.pending = append(f.pending, p)
		d.mu.Unlock()
		return true
	default:
		var queued []*udpPacket
		if f == nil {
			d.ensureUnknownCapacityLocked()
			f = &flow{kind: flowRelay}
			f.last.Store(nowNano)
			d.flows[addr] = f
			d.unknown++
		} else {
			queued = f.pending
			f.pending = nil
			f.kind = flowRelay
		}
		d.mu.Unlock()

		relay := d.openRelay(addr)
		d.mu.Lock()
		if d.flows == nil || d.flows[addr] != f {
			d.mu.Unlock()
			if relay != nil {
				relay.Close()
			}
			for _, q := range queued {
				putPacket(q)
			}
			return false
		}
		f.relay = relay
		d.mu.Unlock()
		slog.Debug("inbound/mio: quic flow from " + addr.String() + " relayed to dest")
		for _, q := range queued {
			if relay != nil {
				relay.Write(q.data[:q.n])
			}
			putPacket(q)
		}
		if relay != nil {
			relay.Write(p.data[:p.n])
		}
		return false
	}
}

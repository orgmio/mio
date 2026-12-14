package server

import (
	"context"
	"crypto/ecdh"
	"log/slog"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/orgmio/mio/protocol/quicauth"
)

const (
	maxPending     = 4
	pendingTimeout = 5 * time.Second
	relayIdle      = 2 * time.Minute
	mioFlowIdle    = 10 * time.Minute
	// maxUnknownFlows 是同时存在的未认证流（等待中的和转发给真站的）的上限，超出后新来源的包直接丢弃，
	// 以免有人换着源地址发包耗尽文件描述符和内存。
	maxUnknownFlows = 1024
	// packetSize 是一个数据报缓冲的大小。互联网上的 UDP 数据报不超过 1500 字节左右，quic-go 自己的收包缓冲也只有 1452 字节。
	packetSize = 2048
	// oobSize 是控制消息缓冲的大小，与 quic-go 相同，装得下 ECN 和 数据包信息。
	oobSize = 128
	// readBatch 是一次 recvmmsg 最多读取的数据报数。
	readBatch = 32
	// destRefresh 是重新解析真站 UDP 地址的间隔：真站常在 CDN 后面，IP 会变，TCP 每次连接都重新解析，UDP 也要跟上。
	destRefresh = 5 * time.Minute
)

// udpPacket 是从 套接字 读到的一个数据报，连同内核给的控制消息（ECN、数据包信息），放在池里复用。
type udpPacket struct {
	data [packetSize]byte
	n    int
	oob  [oobSize]byte
	oobn int
	addr *net.UDPAddr // 内核给出的原始地址，原样交给 quic-go
}

var packetPool = sync.Pool{New: func() any { return new(udpPacket) }}

func getPacket() *udpPacket  { return packetPool.Get().(*udpPacket) }
func putPacket(p *udpPacket) { packetPool.Put(p) }

type flowKind int

const (
	flowPending flowKind = iota
	flowMio
	flowRelay
)

type flow struct {
	kind    flowKind
	pending []*udpPacket
	relay   *net.UDPConn
	last    atomic.Int64 // UnixNano
}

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

// ensureUnknownCapacityLocked 在未认证流达到上限时淘汰最久未活跃的一条未认证流，
// 防止伪造源地址占满表后产生“静默丢包不回落真站”的主动探测旁路特征。调用时须持有 d.mu。
func (d *demux) ensureUnknownCapacityLocked() {
	for d.unknown >= maxUnknownFlows {
		var oldestAddr netip.AddrPort
		var oldestFlow *flow
		var oldestTime int64
		for addr, f := range d.flows {
			if f.kind == flowMio {
				continue
			}
			last := f.last.Load()
			if oldestFlow == nil || last < oldestTime {
				oldestAddr = addr
				oldestFlow = f
				oldestTime = last
			}
		}
		if oldestFlow == nil {
			return
		}
		oldestFlow.close()
		d.unknown--
		delete(d.flows, oldestAddr)
	}
}

// openRelay 为这个客户端建立到真站的 UDP 连接，并把真站的回包转回客户端。
func (d *demux) openRelay(client netip.AddrPort) *net.UDPConn {
	dests := d.dest.Load()
	if dests == nil {
		return nil
	}
	var relay *net.UDPConn
	var err error
	for _, dest := range *dests {
		relay, err = net.DialUDP("udp", nil, dest)
		if err == nil {
			break
		}
	}
	if relay == nil {
		slog.Warn("inbound/mio: open udp connection to dest", "err", err)
		return nil
	}
	relay.SetReadDeadline(time.Now().Add(relayIdle))
	d.readers.Add(1)
	go func() {
		defer d.readers.Done()
		defer relay.Close()
		buf := make([]byte, packetSize)
		for {
			n, err := relay.Read(buf)
			if err != nil {
				return
			}
			if f := d.lookupRelay(client, relay); f != nil {
				f.last.Store(time.Now().UnixNano())
				relay.SetReadDeadline(time.Now().Add(relayIdle))
			}
			d.sock.WriteToUDPAddrPort(buf[:n], client)
		}
	}()
	return relay
}

func (d *demux) lookupRelay(client netip.AddrPort, relay *net.UDPConn) *flow {
	d.mu.RLock()
	defer d.mu.RUnlock()
	if f := d.flows[client]; f != nil && f.relay == relay {
		return f
	}
	return nil
}

func (d *demux) cleanup(ctx context.Context) {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			d.mu.Lock()
			for _, f := range d.flows {
				f.close()
			}
			d.flows = nil // 已取出的最后一批数据报也不能再创建转发连接。
			d.mu.Unlock()
			return
		case <-ticker.C:
		}
		now := time.Now()
		nowNano := now.UnixNano()
		d.replay.Sweep(now)
		d.mu.Lock()
		for addr, f := range d.flows {
			idle := time.Duration(nowNano - f.last.Load())
			expired := false
			switch f.kind {
			case flowPending:
				expired = idle > pendingTimeout
			case flowRelay:
				expired = idle > relayIdle
			case flowMio:
				expired = idle > mioFlowIdle
			}
			if !expired {
				continue
			}
			f.close()
			if f.kind != flowMio {
				d.unknown--
			}
			delete(d.flows, addr)
		}
		d.mu.Unlock()
	}
}

func (f *flow) close() {
	if f.relay != nil {
		f.relay.Close()
	}
	for _, p := range f.pending {
		putPacket(p)
	}
}

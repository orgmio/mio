package server

import (
	"context"
	"net"
	"net/netip"
	"sync/atomic"
	"time"
)

const (
	relayIdle   = 2 * time.Minute
	mioFlowIdle = 10 * time.Minute
	// maxUnknownFlows 限制等待认证和转发到真站的流总数，达到上限时淘汰最久未活跃的流。
	maxUnknownFlows = 1024
)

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

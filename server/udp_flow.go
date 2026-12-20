package server

import (
	"container/list"
	"context"
	"log/slog"
	"net"
	"net/netip"
	"sync/atomic"
	"time"
)

const (
	relayIdle   = 2 * time.Minute
	mioFlowIdle = 10 * time.Minute
	// maxUnknownFlows 限制转发到真站的未认证流总数，达到上限时淘汰最久未活跃的流。
	maxUnknownFlows = 1024
)

type flow struct {
	// 只有未认证来源加入 LRU。认证后替换整条流，不再维护链表。
	element *list.Element
	relay   *net.UDPConn
	last    atomic.Int64
}

func (d *demux) removeFlowLocked(addr netip.AddrPort, f *flow) {
	if f.element != nil {
		d.relays.Remove(f.element)
	}
	delete(d.flows, addr)
	f.close()
}

func (d *demux) newRelayLocked(addr netip.AddrPort) *flow {
	if d.relays.Len() >= maxUnknownFlows {
		oldest := d.relays.Front().Value.(netip.AddrPort)
		d.removeFlowLocked(oldest, d.flows[oldest])
	}
	f := &flow{element: d.relays.PushBack(addr)}
	d.flows[addr] = f
	return f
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
			d.relays.Init()
			d.flows = nil // 已取出的最后一批数据报也不能再创建转发连接。
			d.mu.Unlock()
			return
		case <-ticker.C:
		}
		now := time.Now()
		nowNano := now.UnixNano()
		d.replay.Sweep(now)
		if drops := d.virtual.queueDrops.Swap(0); drops > 0 {
			slog.Warn("inbound/mio: QUIC receive queue full", "dropped_packets", drops, "queue_capacity", cap(d.virtual.in))
		}
		d.mu.Lock()
		for addr, f := range d.flows {
			idle := time.Duration(nowNano - f.last.Load())
			limit := relayIdle
			if f.element == nil {
				limit = mioFlowIdle
			}
			if idle <= limit {
				continue
			}
			d.removeFlowLocked(addr, f)
		}
		d.mu.Unlock()
	}
}

func (f *flow) close() {
	if f.relay != nil {
		f.relay.Close()
	}
}

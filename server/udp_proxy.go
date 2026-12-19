package server

import (
	"bytes"
	"context"
	"net"
	"sync"
	"time"

	"github.com/orgmio/mio/protocol"
)

const (
	maxUDPTargets = 64
	udpTargetIdle = time.Minute
	udpIOTimeout  = 5 * time.Second
	// 仅在目标拨号期间暂存，同一关联最多缓存 1 MiB。
	maxPendingPerTarget = 32
	maxPendingBytes     = 1 << 20
)

type udpTarget struct {
	socket   *net.UDPConn
	pending  [][]byte
	buffered int
	last     time.Time
}

type udpAssociation struct {
	ctx         context.Context
	dial        func(context.Context, string, string) (net.Conn, error)
	reply       func([]byte) error
	mu          sync.Mutex
	targets     map[string]*udpTarget
	queuedBytes int
	workers     sync.WaitGroup
}

// forward 用原始地址头查表，命中时不分配地址字符串。每个目标只启动一次拨号。
func (a *udpAssociation) forward(datagram []byte) {
	header, payload := protocol.SplitDatagram(datagram)
	if header == nil {
		return
	}
	a.mu.Lock()
	t := a.targets[string(header)]
	if t != nil && t.socket != nil {
		t.last = time.Now()
		socket := t.socket
		a.mu.Unlock()
		socket.Write(payload)
		return
	}
	if a.queuedBytes+len(payload) > maxPendingBytes {
		a.mu.Unlock()
		return
	}
	if t == nil {
		if len(a.targets) >= maxUDPTargets {
			a.mu.Unlock()
			return
		}
		key := string(header)
		t = &udpTarget{}
		a.targets[key] = t
		a.workers.Go(func() { a.runTarget(key, t) })
	}
	if len(t.pending) < maxPendingPerTarget {
		// TCP 收包缓冲会在下一次读取时复用。
		t.pending = append(t.pending, bytes.Clone(payload))
		a.queuedBytes += len(payload)
		t.buffered += len(payload)
	}
	a.mu.Unlock()
}

func (a *udpAssociation) runTarget(key string, t *udpTarget) {
	defer func() {
		a.mu.Lock()
		a.queuedBytes -= t.buffered
		if a.targets[key] == t {
			delete(a.targets, key)
		}
		a.mu.Unlock()
	}()
	conn, err := a.dial(a.ctx, "udp", protocol.DatagramTarget([]byte(key)))
	if err != nil {
		return
	}
	defer conn.Close()
	socket := conn.(*net.UDPConn)
	stop := context.AfterFunc(a.ctx, func() { socket.Close() })
	defer stop()

	// 先按接收顺序排空拨号期间的包，再开放直接发送。网络操作不占用关联锁。
	socket.SetWriteDeadline(time.Now().Add(udpIOTimeout))
	for {
		a.mu.Lock()
		batch := t.pending
		t.pending = nil
		if len(batch) == 0 {
			socket.SetWriteDeadline(time.Time{})
			t.last = time.Now()
			t.socket = socket
			a.mu.Unlock()
			break
		}
		a.mu.Unlock()
		sent := 0
		for _, p := range batch {
			if _, err := socket.Write(p); err != nil {
				return
			}
			sent += len(p)
		}
		a.mu.Lock()
		t.buffered -= sent
		a.queuedBytes -= sent
		a.mu.Unlock()
	}
	var source bytes.Buffer
	if protocol.WriteRequest(&source, socket.RemoteAddr().String()) != nil {
		return
	}
	reply := make([]byte, protocol.DatagramPrefix+protocol.MaxDatagramSize+1)
	nHeader := protocol.DatagramPrefix + copy(reply[protocol.DatagramPrefix:], source.Bytes())
	for {
		n, err := socket.Read(reply[nHeader:])
		if err != nil || a.ctx.Err() != nil {
			return
		}
		if nHeader+n == len(reply) {
			continue
		}
		a.mu.Lock()
		t.last = time.Now()
		a.mu.Unlock()
		if err := a.reply(reply[:nHeader+n]); err != nil {
			return
		}
	}
}

func (a *udpAssociation) reap() {
	ticker := time.NewTicker(15 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-a.ctx.Done():
			return
		case now := <-ticker.C:
			var expired []*net.UDPConn
			a.mu.Lock()
			for k, t := range a.targets {
				if t.socket != nil && now.Sub(t.last) >= udpTargetIdle {
					delete(a.targets, k)
					expired = append(expired, t.socket)
				}
			}
			a.mu.Unlock()
			for _, s := range expired {
				s.Close()
			}
		}
	}
}

// TCP 和 QUIC 共用目标表、异步拨号及空闲回收，仅关联的读写方式不同。
func relayUDPAssociation(parent context.Context, control net.Conn, mux *protocol.DatagramMux, id uint32, rx <-chan []byte) {
	ctx, cancel := context.WithCancel(parent)
	dialer := newOutboundDialer()
	a := udpAssociation{ctx: ctx, dial: dialer.DialContext, targets: make(map[string]*udpTarget)}
	stop := context.AfterFunc(ctx, func() { control.SetDeadline(time.Now()) })
	defer func() { cancel(); a.workers.Wait(); stop() }()
	a.workers.Go(a.reap)
	if mux != nil {
		a.reply = func(p []byte) error {
			// 单个不可靠数据报发送失败不应关闭整个关联。
			_ = mux.SendInPlace(id, p)
			return nil
		}
		a.workers.Go(func() {
			var b [1]byte
			control.Read(b[:])
			cancel()
		})
		for {
			select {
			case <-ctx.Done():
				return
			case pkt, ok := <-rx:
				if !ok {
					return
				}
				a.forward(pkt)
			}
		}
	}
	var writeMu sync.Mutex
	var refreshWrite time.Time
	a.reply = func(p []byte) error {
		writeMu.Lock()
		defer writeMu.Unlock()
		if err := ctx.Err(); err != nil {
			return err
		}
		now := time.Now()
		if !now.Before(refreshWrite) {
			if err := control.SetWriteDeadline(now.Add(udpIOTimeout)); err != nil {
				cancel()
				return err
			}
			refreshWrite = now.Add(time.Second)
		}
		err := protocol.WriteDatagramInPlace(control, p)
		if err != nil {
			cancel()
		}
		return err
	}
	buf := make([]byte, protocol.MaxDatagramSize)
	for ctx.Err() == nil {
		packet, err := protocol.ReadDatagram(control, buf)
		if err != nil {
			return
		}
		a.forward(packet)
	}
}

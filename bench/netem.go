package bench

import (
	"encoding/binary"
	"math/rand/v2"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"
)

// NetemConfig 定义固定种子的用户态弱网管道参数（无需 root，跨平台可复现）。
type NetemConfig struct {
	Seed     uint64
	RTT      time.Duration // 双向基础延迟，每方向施加 RTT/2
	RateBps  int64         // 单向带宽上限（字节/秒，0 表示不限）
	LossRate float64       // 丢包率 [0, 1]
}

// UDPNetem 在本地回环 UDP 上注入确定性延迟、带宽限速、随机丢包与黑洞阻断。
type UDPNetem struct {
	clientSide *net.UDPConn
	serverSide *net.UDPConn
	serverAddr netip.AddrPort

	mu        sync.Mutex
	clientAP  netip.AddrPort
	rtt       time.Duration
	rateBps   int64
	lossRate  float64
	blackhole bool
	rng       *rand.Rand

	c2sQueue chan netemPacket
	s2cQueue chan netemPacket
	closed   atomic.Bool
	wg       sync.WaitGroup

	Forwarded     atomic.Uint64
	Dropped       atomic.Uint64
	RandomDropped atomic.Uint64
	QueueDropped  atomic.Uint64
	PeakQueueNs   atomic.Int64
}

type netemPacket struct {
	data    []byte
	deliver time.Time
	to      netip.AddrPort
}

// NewUDPNetem 启动一个监听在 127.0.0.1:0、指向 targetAddr 的确定性 UDP 弱网管道。
func NewUDPNetem(targetAddr string, cfg NetemConfig) (*UDPNetem, error) {
	ap, err := netip.ParseAddrPort(targetAddr)
	if err != nil {
		ua, rerr := net.ResolveUDPAddr("udp", targetAddr)
		if rerr != nil {
			return nil, rerr
		}
		ap = ua.AddrPort()
	}
	cConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		return nil, err
	}
	sConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		_ = cConn.Close()
		return nil, err
	}

	var seed [32]byte
	binary.LittleEndian.PutUint64(seed[:8], cfg.Seed)
	binary.LittleEndian.PutUint64(seed[8:16], cfg.Seed^0x9e3779b97f4a7c15)

	n := &UDPNetem{
		clientSide: cConn,
		serverSide: sConn,
		serverAddr: ap,
		rtt:        cfg.RTT,
		rateBps:    cfg.RateBps,
		lossRate:   cfg.LossRate,
		rng:        rand.New(rand.NewChaCha8(seed)),
		c2sQueue:   make(chan netemPacket, 8192),
		s2cQueue:   make(chan netemPacket, 8192),
	}

	n.wg.Go(func() { n.readLoop(cConn, true) })
	n.wg.Go(func() { n.readLoop(sConn, false) })
	n.wg.Go(func() { n.deliverLoop(n.c2sQueue, sConn) })
	n.wg.Go(func() { n.deliverLoop(n.s2cQueue, cConn) })
	return n, nil
}

// Addr 返回客户端应连接的弱网代理 UDP 地址。
func (n *UDPNetem) Addr() string { return n.clientSide.LocalAddr().String() }

// SetRate 动态调整带宽上限（字节/秒，0 表示不限）。
func (n *UDPNetem) SetRate(bytesPerSec int64) {
	n.mu.Lock()
	n.rateBps = bytesPerSec
	n.mu.Unlock()
}

// SetLoss 动态调整随机丢包率 [0, 1]。
func (n *UDPNetem) SetLoss(loss float64) {
	n.mu.Lock()
	n.lossRate = loss
	n.mu.Unlock()
}

// SetBlackhole 动态开关 UDP 黑洞（彻底丢弃所有 UDP 包）。
func (n *UDPNetem) SetBlackhole(on bool) {
	n.mu.Lock()
	n.blackhole = on
	n.mu.Unlock()
}

// SetRTT 动态调整双向基础 RTT。
func (n *UDPNetem) SetRTT(rtt time.Duration) {
	n.mu.Lock()
	n.rtt = rtt
	n.mu.Unlock()
}

// Close 关闭弱网管道并等待后台协程退出。
func (n *UDPNetem) Close() error {
	if !n.closed.CompareAndSwap(false, true) {
		return nil
	}
	_ = n.clientSide.Close()
	_ = n.serverSide.Close()
	n.wg.Wait()
	return nil
}

func (n *UDPNetem) readLoop(conn *net.UDPConn, fromClient bool) {
	q := n.c2sQueue
	if !fromClient {
		q = n.s2cQueue
	}
	defer close(q)
	buf := make([]byte, 65535)
	var nextSerial time.Time
	for {
		sz, src, err := conn.ReadFromUDPAddrPort(buf)
		if err != nil {
			return
		}
		now := time.Now()

		n.mu.Lock()
		if fromClient {
			n.clientAP = src
		}
		dst := n.serverAddr
		if !fromClient {
			dst = n.clientAP
		}
		blackhole := n.blackhole
		loss := n.lossRate
		rate := n.rateBps
		halfRTT := n.rtt / 2
		drop := blackhole || (loss > 0 && n.rng.Float64() < loss)
		n.mu.Unlock()

		if drop || !dst.IsValid() {
			n.Dropped.Add(1)
			if drop {
				n.RandomDropped.Add(1)
			}
			continue
		}

		// 串行化传输时间（模拟瓶颈链路带宽与 FIFO 排队）+ 单向传播延迟。
		txStart := now
		if nextSerial.After(txStart) {
			txStart = nextSerial
		}
		var serialDur time.Duration
		if rate > 0 {
			serialDur = time.Duration(int64(sz) * int64(time.Second) / rate)
		}
		nextSerial = txStart.Add(serialDur)
		qDelay := txStart.Sub(now)
		for {
			cur := n.PeakQueueNs.Load()
			if qDelay.Nanoseconds() <= cur || n.PeakQueueNs.CompareAndSwap(cur, qDelay.Nanoseconds()) {
				break
			}
		}

		cp := make([]byte, sz)
		copy(cp, buf[:sz])
		pkt := netemPacket{
			data:    cp,
			deliver: nextSerial.Add(halfRTT),
			to:      dst,
		}
		if n.closed.Load() {
			return
		}
		select {
		case q <- pkt:
		default:
			// 队列溢出按队尾丢弃（模拟路由器缓冲满溢）。
			n.Dropped.Add(1)
			n.QueueDropped.Add(1)
		}
	}
}

func (n *UDPNetem) deliverLoop(q <-chan netemPacket, out *net.UDPConn) {
	var timer *time.Timer
	for pkt := range q {
		wait := time.Until(pkt.deliver)
		if wait > 0 {
			if timer == nil {
				timer = time.NewTimer(wait)
			} else {
				timer.Reset(wait)
			}
			<-timer.C
		}
		if n.closed.Load() {
			return
		}
		if _, err := out.WriteToUDPAddrPort(pkt.data, pkt.to); err == nil {
			n.Forwarded.Add(1)
		}
	}
	if timer != nil {
		timer.Stop()
	}
}

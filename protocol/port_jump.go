package protocol

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/apernet/quic-go"
)

const (
	hopPacketQueueSize = 1024
	hopPacketBufSize   = 2048
	minHopSocketBuf    = 256 << 10
)

// PortJump 的零值保留固定端口拨号。
type PortJump struct {
	first, last      int
	minWait, maxWait time.Duration
}

func ParsePortJump(ports, interval string) (PortJump, error) {
	if ports == "" {
		if interval != "" {
			return PortJump{}, errors.New("jump_time requires port_range")
		}
		return PortJump{}, nil
	}
	a, b, _ := strings.Cut(ports, "-")
	first, e1 := strconv.ParseUint(a, 10, 16)
	last, e2 := strconv.ParseUint(b, 10, 16)
	if e1 != nil || e2 != nil || first == 0 || first >= last {
		return PortJump{}, errors.New("port_range must be an increasing range within 1-65535")
	}
	if interval == "" {
		interval = "30s"
	}
	lo, hi, ranged := strings.Cut(interval, "-")
	if !ranged {
		hi = lo
	}
	minWait, e1 := time.ParseDuration(lo)
	maxWait, e2 := time.ParseDuration(hi)
	if e1 != nil || e2 != nil || minWait < 3*time.Second || maxWait > time.Hour || minWait > maxWait {
		return PortJump{}, errors.New("jump_time must be a duration or ascending range within 3s-1h")
	}
	return PortJump{int(first), int(last), minWait, maxWait}, nil
}

func (j PortJump) wait() time.Duration {
	if j.minWait == j.maxWait {
		return j.minWait
	}
	return j.minWait + rand.N(j.maxWait-j.minWait+1)
}

func (j PortJump) next(prev int) int {
	if prev == 0 {
		return j.first + rand.IntN(j.last-j.first+1)
	}
	p := j.first + rand.IntN(j.last-j.first)
	if p >= prev {
		p++
	}
	return p
}

func resolveUDPAddr(ctx context.Context, addr string) (*net.UDPAddr, error) {
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 0 || port > 65535 {
		return nil, fmt.Errorf("invalid UDP port %q", portStr)
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		return net.UDPAddrFromAddrPort(netip.AddrPortFrom(ip.Unmap(), uint16(port))), nil
	}
	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return nil, err
	}
	if len(ips) == 0 {
		return nil, fmt.Errorf("no IP address found for %q", host)
	}
	return net.UDPAddrFromAddrPort(netip.AddrPortFrom(ips[0].Unmap(), uint16(port))), nil
}

func (j PortJump) dial(ctx context.Context, addr string, tlsConf *tls.Config, cfg *quic.Config) (*quic.Conn, error) {
	remote, err := resolveUDPAddr(ctx, addr)
	if err != nil {
		return nil, err
	}
	if j.first == 0 {
		network := "udp6"
		if remote.AddrPort().Addr().Unmap().Is4() {
			network = "udp4"
		}
		udp, err := net.ListenUDP(network, nil)
		if err != nil {
			return nil, err
		}
		tr := &quic.Transport{
			Conn:                  udp,
			ConnectionIDGenerator: quic.ZeroLengthConnectionIDGenerator{},
		}
		conn, err := tr.Dial(ctx, remote, tlsConf, cfg)
		if err != nil {
			return nil, errors.Join(err, tr.Close(), udp.Close())
		}
		go func() {
			<-conn.Context().Done()
			_ = tr.Close()
			_ = udp.Close()
		}()
		return conn, nil
	}

	remote.Port = j.next(0)
	peer := *remote
	c, err := newHopConn(&peer, remote.AddrPort(), j)
	if err != nil {
		return nil, err
	}
	tr := &quic.Transport{
		Conn:                  c,
		ConnectionIDGenerator: quic.ZeroLengthConnectionIDGenerator{},
	}
	conn, err := tr.Dial(ctx, remote, tlsConf, cfg)
	if err != nil {
		return nil, errors.Join(err, tr.Close(), c.Close())
	}
	go func() {
		c.hopLoop(conn.Context())
		if err := c.Close(); err != nil {
			slog.Warn(fmt.Sprintf("quic/port-jump: close UDP sockets: %v", err))
		}
		_ = tr.Close()
	}()
	return conn, nil
}

type hopPacket struct {
	data [hopPacketBufSize]byte
	n    int
	err  error
}

var hopPackets = sync.Pool{New: func() any { return new(hopPacket) }}

type hopSocket struct {
	conn   *net.UDPConn
	remote netip.AddrPort
}

func openHopSocket(target netip.AddrPort) (*hopSocket, error) {
	addr := target.Addr().Unmap()
	network := "udp6"
	if addr.Is4() {
		network = "udp4"
	}
	udp, err := net.ListenUDP(network, nil)
	if err != nil {
		return nil, err
	}
	return &hopSocket{
		conn:   udp,
		remote: netip.AddrPortFrom(addr, target.Port()),
	}, nil
}

// hopDeadline 用锁内版本号保护超时通道，确保同一通道最多关闭一次且不会死锁。
type hopDeadline struct {
	mu      sync.Mutex
	ch      chan struct{}
	closed  bool
	stopped bool
	gen     uint64
	timer   *time.Timer
}

func newHopDeadline() *hopDeadline {
	return &hopDeadline{ch: make(chan struct{})}
}

func (d *hopDeadline) set(t time.Time) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.stopped {
		return
	}
	d.gen++
	if d.timer != nil {
		d.timer.Stop()
		d.timer = nil
	}
	if t.IsZero() {
		if d.closed {
			d.ch = make(chan struct{})
			d.closed = false
		}
		return
	}
	dur := time.Until(t)
	if dur <= 0 {
		if !d.closed {
			close(d.ch)
			d.closed = true
		}
		return
	}
	if d.closed {
		d.ch = make(chan struct{})
		d.closed = false
	}
	gen := d.gen
	d.timer = time.AfterFunc(dur, func() {
		d.mu.Lock()
		if !d.stopped && d.gen == gen && !d.closed {
			close(d.ch)
			d.closed = true
		}
		d.mu.Unlock()
	})
}

func (d *hopDeadline) wait() <-chan struct{} {
	d.mu.Lock()
	ch := d.ch
	d.mu.Unlock()
	return ch
}

func (d *hopDeadline) stop() {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.stopped = true
	d.gen++
	if d.timer != nil {
		d.timer.Stop()
		d.timer = nil
	}
}

func setSocketBuffer(set func(int) error, want int) (int, error) {
	if want <= 0 {
		return 0, nil
	}
	var lastErr error
	for size := want; size >= minHopSocketBuf; size /= 2 {
		if err := set(size); err == nil {
			return size, nil
		} else {
			lastErr = err
		}
	}
	return 0, lastErr
}

// hopConn 参照 Hysteria 2 udphop 实现透明的 UDP 端口跳跃 PacketConn。
// 每次跳跃同时更换本地源端口与目标端口，最多保留当前与上一跳两个未连接套接字。
type hopConn struct {
	peer   net.Addr
	jump   PortJump
	active atomic.Pointer[hopSocket]

	recvQueue chan *hopPacket
	done      chan struct{}
	deadline  *hopDeadline

	mu            sync.Mutex
	closed        bool
	current, prev *hopSocket
	readBufSize   int
	writeBufSize  int
	writeDeadline time.Time
}

func newHopConn(peer net.Addr, target netip.AddrPort, jump PortJump) (*hopConn, error) {
	sock, err := openHopSocket(target)
	if err != nil {
		return nil, err
	}
	c := &hopConn{
		peer:      peer,
		jump:      jump,
		recvQueue: make(chan *hopPacket, hopPacketQueueSize),
		done:      make(chan struct{}),
		deadline:  newHopDeadline(),
		current:   sock,
	}
	c.active.Store(sock)
	go c.recvLoop(sock)
	return c, nil
}

func (c *hopConn) isClosed() bool {
	select {
	case <-c.done:
		return true
	default:
		return false
	}
}

func (c *hopConn) hopLoop(ctx context.Context) {
	timer := time.NewTimer(c.jump.wait())
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-c.done:
			return
		case <-timer.C:
			if err := c.hop(); err != nil && !errors.Is(err, net.ErrClosed) {
				slog.Warn(fmt.Sprintf("quic/port-jump: port jump failed: %v", err))
			}
			timer.Reset(c.jump.wait())
		}
	}
}

func (c *hopConn) hop() error {
	cur := c.active.Load()
	nextPort := uint16(c.jump.next(int(cur.remote.Port())))
	return c.switchTarget(netip.AddrPortFrom(cur.remote.Addr(), nextPort))
}

func (c *hopConn) switchTarget(target netip.AddrPort) error {
	sock, err := openHopSocket(target)
	if err != nil {
		return err
	}

	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		_ = sock.conn.Close()
		return net.ErrClosed
	}
	var bufErr error
	if c.readBufSize > 0 {
		if _, err := setSocketBuffer(sock.conn.SetReadBuffer, c.readBufSize); err != nil {
			bufErr = errors.Join(bufErr, err)
		}
	}
	if c.writeBufSize > 0 {
		if _, err := setSocketBuffer(sock.conn.SetWriteBuffer, c.writeBufSize); err != nil {
			bufErr = errors.Join(bufErr, err)
		}
	}
	if !c.writeDeadline.IsZero() {
		bufErr = errors.Join(bufErr, sock.conn.SetWriteDeadline(c.writeDeadline))
	}
	// 上一跳继续接收在途回包，更早的套接字在锁外关闭。
	old := c.prev
	c.prev, c.current = c.current, sock
	c.active.Store(sock)
	c.mu.Unlock()

	if bufErr != nil {
		slog.Warn(fmt.Sprintf("quic/port-jump: set UDP buffers: %v", bufErr))
	}
	go c.recvLoop(sock)
	if old != nil {
		return old.conn.Close()
	}
	return nil
}

func (c *hopConn) recvLoop(s *hopSocket) {
	for {
		p := hopPackets.Get().(*hopPacket)
		n, from, err := s.conn.ReadFromUDPAddrPort(p.data[:])
		if err != nil {
			if c.isClosed() || s != c.active.Load() || errors.Is(err, net.ErrClosed) {
				hopPackets.Put(p)
				return
			}
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				hopPackets.Put(p)
				continue
			}
			p.n, p.err = 0, err
			select {
			case c.recvQueue <- p:
			case <-c.done:
				hopPackets.Put(p)
			}
			return
		}
		if netip.AddrPortFrom(from.Addr().Unmap(), from.Port()) != s.remote {
			hopPackets.Put(p)
			continue
		}
		p.n, p.err = n, nil
		// 参照 Hysteria 2：队列满时丢弃新包，不阻塞底层收包协程。
		select {
		case c.recvQueue <- p:
		default:
			hopPackets.Put(p)
		}
	}
}

func (c *hopConn) ReadFrom(b []byte) (int, net.Addr, error) {
	if c.isClosed() {
		return 0, nil, net.ErrClosed
	}
	dl := c.deadline.wait()
	select {
	case <-dl:
		return 0, nil, os.ErrDeadlineExceeded
	default:
	}
	select {
	case <-c.done:
		return 0, nil, net.ErrClosed
	case <-dl:
		return 0, nil, os.ErrDeadlineExceeded
	case p := <-c.recvQueue:
		n, err := copy(b, p.data[:p.n]), p.err
		hopPackets.Put(p)
		if err != nil {
			return 0, nil, err
		}
		return n, c.peer, nil
	}
}

func (c *hopConn) WriteTo(b []byte, _ net.Addr) (int, error) {
	if c.isClosed() {
		return 0, net.ErrClosed
	}
	s := c.active.Load()
	return s.conn.WriteToUDPAddrPort(b, s.remote)
}

func (c *hopConn) Close() error {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil
	}
	c.closed = true
	close(c.done)
	c.deadline.stop()
	cur, prev := c.current, c.prev
	c.mu.Unlock()

	err := cur.conn.Close()
	if prev != nil {
		err = errors.Join(err, prev.conn.Close())
	}
	for {
		select {
		case p := <-c.recvQueue:
			hopPackets.Put(p)
		default:
			return err
		}
	}
}

func (c *hopConn) LocalAddr() net.Addr {
	return c.active.Load().conn.LocalAddr()
}

func (c *hopConn) SetReadBuffer(n int) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return net.ErrClosed
	}
	got, err := setSocketBuffer(c.current.conn.SetReadBuffer, n)
	if err == nil {
		c.readBufSize = got
	}
	return err
}

func (c *hopConn) SetWriteBuffer(n int) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return net.ErrClosed
	}
	got, err := setSocketBuffer(c.current.conn.SetWriteBuffer, n)
	if err == nil {
		c.writeBufSize = got
	}
	return err
}

func (c *hopConn) SetDeadline(d time.Time) error {
	return errors.Join(c.SetReadDeadline(d), c.SetWriteDeadline(d))
}

func (c *hopConn) SetReadDeadline(d time.Time) error {
	if c.isClosed() {
		return net.ErrClosed
	}
	c.deadline.set(d)
	return nil
}

func (c *hopConn) SetWriteDeadline(d time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return net.ErrClosed
	}
	c.writeDeadline = d
	return c.current.conn.SetWriteDeadline(d)
}

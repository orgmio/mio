package protocol

import (
	"context"
	"crypto/tls"
	"errors"
	"log/slog"
	"math/rand/v2"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/apernet/quic-go"
)

const (
	jumpPacketQueueSize = 1024
	minJumpSocketBuf    = 256 << 10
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

func (j PortJump) dial(ctx context.Context, addr string, tlsConf *tls.Config, cfg *quic.Config) (*quic.Conn, error) {
	remote, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		return nil, err
	}
	if j.first == 0 {
		udp, err := net.ListenUDP("udp", nil)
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
	udp, err := net.DialUDP("udp", nil, remote)
	if err != nil {
		return nil, err
	}
	c := &jumpConn{
		peer:    &peer,
		current: udp,
		packets: make(chan *jumpPacket, jumpPacketQueueSize),
		done:    make(chan struct{}),
	}
	c.active.Store(udp)
	go c.receive(udp)
	tr := &quic.Transport{
		Conn:                  c,
		ConnectionIDGenerator: quic.ZeroLengthConnectionIDGenerator{},
	}
	conn, err := tr.Dial(ctx, remote, tlsConf, cfg)
	if err != nil {
		return nil, errors.Join(err, tr.Close(), c.Close())
	}
	go func() {
		c.run(conn.Context(), j)
		_ = tr.Close()
	}()
	return conn, nil
}

type jumpPacket struct {
	data [2048]byte
	n    int
	err  error
}

var jumpPackets = sync.Pool{New: func() any { return new(jumpPacket) }}

// 同时更换源端口，让服务端的 REDIRECT 为新目标建立独立的回包映射。
type jumpConn struct {
	peer   net.Addr
	active atomic.Pointer[net.UDPConn]

	mu                  sync.Mutex
	current, previous   *net.UDPConn
	packets             chan *jumpPacket
	done                chan struct{}
	readSize, writeSize int
}

func setSocketBuffer(set func(int) error, want int) (int, error) {
	if want <= 0 {
		return 0, nil
	}
	var lastErr error
	for size := want; size >= minJumpSocketBuf; size /= 2 {
		if err := set(size); err == nil {
			return size, nil
		} else {
			lastErr = err
		}
	}
	return 0, lastErr
}

func (c *jumpConn) run(ctx context.Context, j PortJump) {
	timer := time.NewTimer(j.wait())
	defer timer.Stop()
	defer func() {
		if err := c.Close(); err != nil {
			slog.Warn("close UDP sockets", "error", err)
		}
	}()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
			if err := c.jump(j); err != nil {
				slog.Warn("QUIC port jump failed", "error", err)
			}
			timer.Reset(j.wait())
		}
	}
}

func (c *jumpConn) jump(j PortJump) error {
	remote := *c.active.Load().RemoteAddr().(*net.UDPAddr)
	remote.Port = j.next(remote.Port)
	udp, err := net.DialUDP("udp", nil, &remote)
	if err != nil {
		return err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	select {
	case <-c.done:
		_ = udp.Close()
		return net.ErrClosed
	default:
	}
	var rerr, werr error
	if c.readSize > 0 {
		_, rerr = setSocketBuffer(udp.SetReadBuffer, c.readSize)
	}
	if c.writeSize > 0 {
		_, werr = setSocketBuffer(udp.SetWriteBuffer, c.writeSize)
	}
	if err := errors.Join(rerr, werr); err != nil {
		slog.Warn("set UDP buffers", "error", err)
	}
	// 上一跳仍可接收在途包，最多保留两个套接字。
	old := c.previous
	c.previous, c.current = c.current, udp
	c.active.Store(udp)
	go c.receive(udp)
	if old != nil {
		return old.Close()
	}
	return nil
}

func (c *jumpConn) receive(udp *net.UDPConn) {
	for {
		p := jumpPackets.Get().(*jumpPacket)
		p.n, p.err = udp.Read(p.data[:])
		if p.err != nil {
			if udp != c.active.Load() {
				jumpPackets.Put(p)
				return
			}
		}
		err := p.err
		select {
		case <-c.done:
			jumpPackets.Put(p)
			return
		case c.packets <- p:
		}
		if err != nil {
			if e, ok := err.(net.Error); !ok || !e.Temporary() || e.Timeout() {
				return
			}
		}
	}
}

func (c *jumpConn) ReadFrom(b []byte) (int, net.Addr, error) {
	select {
	case <-c.done:
		return 0, nil, net.ErrClosed
	case p := <-c.packets:
		n, err := copy(b, p.data[:p.n]), p.err
		jumpPackets.Put(p)
		return n, c.peer, err
	}
}

func (c *jumpConn) WriteTo(b []byte, _ net.Addr) (int, error) {
	return c.active.Load().Write(b)
}

func (c *jumpConn) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	select {
	case <-c.done:
		return net.ErrClosed
	default:
	}
	close(c.done)
	err := c.current.Close()
	if c.previous != nil {
		err = errors.Join(err, c.previous.Close())
	}
	return err
}

func (c *jumpConn) LocalAddr() net.Addr {
	return c.active.Load().LocalAddr()
}

func (c *jumpConn) SetReadBuffer(n int) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	got, err := setSocketBuffer(c.current.SetReadBuffer, n)
	if err == nil {
		c.readSize = got
	}
	return err
}

func (c *jumpConn) SetWriteBuffer(n int) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	got, err := setSocketBuffer(c.current.SetWriteBuffer, n)
	if err == nil {
		c.writeSize = got
	}
	return err
}

func (c *jumpConn) SetDeadline(d time.Time) error {
	return c.active.Load().SetDeadline(d)
}

func (c *jumpConn) SetReadDeadline(d time.Time) error {
	return c.active.Load().SetReadDeadline(d)
}

func (c *jumpConn) SetWriteDeadline(d time.Time) error {
	return c.active.Load().SetWriteDeadline(d)
}

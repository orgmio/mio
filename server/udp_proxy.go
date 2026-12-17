package server

import (
	"bytes"
	"context"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/orgmio/mio/protocol"
)

const (
	maxUDPTargets = 64
	udpTargetIdle = time.Minute
	udpIOTimeout  = 5 * time.Second
)

func relayUDPAssociation(parent context.Context, tunnel net.Conn) {
	ctx, cancel := context.WithCancel(parent)
	stop := context.AfterFunc(ctx, func() { tunnel.SetDeadline(time.Now()) })

	targets := make(map[string]*net.UDPConn)
	var targetsMu, writeMu sync.Mutex
	var readers sync.WaitGroup
	defer func() {
		cancel()
		targetsMu.Lock()
		for _, socket := range targets {
			socket.Close()
		}
		targetsMu.Unlock()
		readers.Wait()
		stop()
	}()

	dialer := newOutboundDialer()
	buf := make([]byte, protocol.MaxDatagramSize)
	for ctx.Err() == nil {
		datagram, err := protocol.ReadDatagram(tunnel, buf)
		if err != nil {
			return
		}
		target, payload, err := protocol.ParseDatagram(datagram)
		if err != nil {
			continue
		}

		targetsMu.Lock()
		socket := targets[target]
		full := len(targets) >= maxUDPTargets
		targetsMu.Unlock()
		if socket == nil {
			if full {
				continue
			}
			conn, err := dialer.DialContext(ctx, "udp", target)
			if err != nil {
				continue
			}
			socket = conn.(*net.UDPConn)
			socket.SetReadDeadline(time.Now().Add(udpTargetIdle))
			targetsMu.Lock()
			if existing := targets[target]; existing != nil {
				targetsMu.Unlock()
				socket.Close()
				socket = existing
			} else if len(targets) >= maxUDPTargets {
				targetsMu.Unlock()
				socket.Close()
				continue
			} else {
				targets[target] = socket
				targetsMu.Unlock()
				readers.Go(func() {
					defer func() {
						socket.Close()
						targetsMu.Lock()
						if targets[target] == socket {
							delete(targets, target)
						}
						targetsMu.Unlock()
					}()
					relayUDPReplies(ctx, cancel, tunnel, &writeMu, socket)
				})
			}
		}
		socket.SetWriteDeadline(time.Now().Add(udpIOTimeout))
		if _, err := socket.Write(payload); err == nil {
			socket.SetReadDeadline(time.Now().Add(udpTargetIdle))
		}
	}
}

func relayUDPReplies(ctx context.Context, cancel context.CancelFunc, tunnel net.Conn, writeMu *sync.Mutex, socket *net.UDPConn) {
	var source bytes.Buffer
	if err := protocol.WriteRequest(&source, socket.RemoteAddr().String()); err != nil {
		return
	}

	// 多预留 1 个字节，以便识别并丢弃被截断或超长的应答。
	reply := make([]byte, protocol.MaxDatagramSize+1)
	headerSize := copy(reply, source.Bytes())
	for {
		n, err := socket.Read(reply[headerSize:])
		if err != nil {
			return
		}
		socket.SetReadDeadline(time.Now().Add(udpTargetIdle))
		size := headerSize + n
		if size > protocol.MaxDatagramSize {
			continue
		}

		writeMu.Lock()
		if ctx.Err() != nil {
			writeMu.Unlock()
			return
		}
		tunnel.SetWriteDeadline(time.Now().Add(udpIOTimeout))
		err = protocol.WriteDatagram(tunnel, reply[:size])
		tunnel.SetWriteDeadline(time.Time{})
		writeMu.Unlock()
		if err != nil {
			cancel()
			return
		}
	}
}

type udpTargetEntry struct {
	socket     *net.UDPConn
	lastActive atomic.Int64
}

func relayUDPAssociationDatagram(parent context.Context, control net.Conn, mux *protocol.DatagramMux, assocID uint32, rx <-chan []byte) {
	ctx, cancel := context.WithCancel(parent)
	stop := context.AfterFunc(ctx, func() { control.SetDeadline(time.Now()) })

	targets := make(map[string]*udpTargetEntry)
	var targetsMu sync.RWMutex
	var readers sync.WaitGroup

	// 监听控制流关闭，以便及时清理关联的 UDP socket。
	readers.Go(func() {
		var buf [1]byte
		control.Read(buf[:])
		cancel()
	})

	// 定期清理空闲目标 socket，避免每包调用 SetReadDeadline/SetWriteDeadline。
	readers.Go(func() {
		ticker := time.NewTicker(15 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case now := <-ticker.C:
				cutoff := now.Add(-udpTargetIdle).UnixNano()
				targetsMu.RLock()
				var expired []*udpTargetEntry
				for _, entry := range targets {
					if entry.lastActive.Load() < cutoff {
						expired = append(expired, entry)
					}
				}
				targetsMu.RUnlock()
				for _, entry := range expired {
					entry.socket.Close()
				}
			}
		}
	})

	defer func() {
		cancel()
		targetsMu.Lock()
		for _, entry := range targets {
			entry.socket.Close()
		}
		targetsMu.Unlock()
		readers.Wait()
		stop()
	}()

	dialer := newOutboundDialer()
	for {
		var datagram []byte
		select {
		case <-ctx.Done():
			return
		case pkt, ok := <-rx:
			if !ok {
				return
			}
			datagram = pkt
		}

		target, payload, err := protocol.ParseDatagram(datagram)
		if err != nil {
			continue
		}

		targetsMu.RLock()
		entry := targets[target]
		full := len(targets) >= maxUDPTargets
		targetsMu.RUnlock()

		if entry == nil {
			if full {
				continue
			}
			conn, err := dialer.DialContext(ctx, "udp", target)
			if err != nil {
				continue
			}
			socket := conn.(*net.UDPConn)
			newEntry := &udpTargetEntry{socket: socket}
			newEntry.lastActive.Store(time.Now().UnixNano())

			targetsMu.Lock()
			if existing := targets[target]; existing != nil {
				targetsMu.Unlock()
				socket.Close()
				entry = existing
			} else if len(targets) >= maxUDPTargets {
				targetsMu.Unlock()
				socket.Close()
				continue
			} else {
				targets[target] = newEntry
				targetsMu.Unlock()
				entry = newEntry
				readers.Go(func() {
					defer func() {
						socket.Close()
						targetsMu.Lock()
						if targets[target] == newEntry {
							delete(targets, target)
						}
						targetsMu.Unlock()
					}()
					relayUDPRepliesDatagram(ctx, mux, assocID, newEntry)
				})
			}
		}

		entry.lastActive.Store(time.Now().UnixNano())
		entry.socket.Write(payload)
	}
}

func relayUDPRepliesDatagram(ctx context.Context, mux *protocol.DatagramMux, assocID uint32, entry *udpTargetEntry) {
	var source bytes.Buffer
	if err := protocol.WriteRequest(&source, entry.socket.RemoteAddr().String()); err != nil {
		return
	}

	reply := make([]byte, protocol.MaxDatagramSize+1)
	headerSize := copy(reply, source.Bytes())
	for {
		n, err := entry.socket.Read(reply[headerSize:])
		if err != nil {
			return
		}
		entry.lastActive.Store(time.Now().UnixNano())
		size := headerSize + n
		if size > protocol.MaxDatagramSize {
			continue
		}
		if ctx.Err() != nil {
			return
		}
		_ = mux.Send(assocID, reply[:size])
	}
}

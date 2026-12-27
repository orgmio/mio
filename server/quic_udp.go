package server

import (
	"context"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/apernet/quic-go"

	"github.com/orgmio/mio/v2/protocol"
)

const (
	quicUDPIdle        = 60 * time.Second
	quicMaxDatagram    = 1200
	quicMaxUDPSessions = 1024
	quicMaxDNSWorkers  = 32
)

type quicUDPSession struct {
	id         uint32
	socket     *net.UDPConn
	lastActive atomic.Int64
	once       sync.Once
}

func (u *quicUDPSession) close() {
	u.once.Do(func() { _ = u.socket.Close() })
}

func serveQUICDatagrams(_ context.Context, conn *quic.Conn, dialer protocol.ProxyDialer) {
	connCtx := conn.Context()
	defragger := protocol.NewDefragger()
	resolver := protocol.NewUDPResolver()
	var packetID atomic.Uint32
	var maxDgram atomic.Int32
	maxDgram.Store(quicMaxDatagram)

	var mu sync.Mutex
	var closing bool
	sessions := make(map[uint32]*quicUDPSession)
	dnsSem := make(chan struct{}, quicMaxDNSWorkers)
	var wg sync.WaitGroup

	defer func() {
		mu.Lock()
		closing = true
		for id, s := range sessions {
			delete(sessions, id)
			s.close()
		}
		mu.Unlock()
		wg.Wait()
	}()

	getOrCreate := func(sessionID uint32) *quicUDPSession {
		mu.Lock()
		if closing || connCtx.Err() != nil {
			mu.Unlock()
			return nil
		}
		sess := sessions[sessionID]
		if sess != nil {
			mu.Unlock()
			return sess
		}
		var evicted *quicUDPSession
		if len(sessions) >= quicMaxUDPSessions {
			for _, cand := range sessions {
				if evicted == nil || cand.lastActive.Load() < evicted.lastActive.Load() {
					evicted = cand
				}
			}
			if evicted != nil {
				delete(sessions, evicted.id)
			}
		}
		sock, err := dialer.ListenUDP(connCtx)
		if err != nil {
			mu.Unlock()
			if evicted != nil {
				evicted.close()
			}
			return nil
		}
		sess = &quicUDPSession{id: sessionID, socket: sock}
		sess.lastActive.Store(time.Now().UnixNano())
		sessions[sessionID] = sess
		wg.Go(func() {
			defer func() {
				mu.Lock()
				if sessions[sess.id] == sess {
					delete(sessions, sess.id)
				}
				mu.Unlock()
				sess.close()
			}()
			buf := protocol.AcquireUDPBuffer()
			defer protocol.ReleaseUDPBuffer(buf)
			var addrBuf [64]byte
			for {
				dl, expired := protocol.NextIdleDeadline(sess.lastActive.Load(), quicUDPIdle)
				if expired {
					return
				}
				_ = sess.socket.SetReadDeadline(dl)
				n, src, err := sess.socket.ReadFromUDPAddrPort(buf[:])
				if err != nil {
					if ne, ok := err.(net.Error); ok && ne.Timeout() {
						continue
					}
					return
				}
				sess.lastActive.Store(time.Now().UnixNano())
				addrSlice := protocol.UnmapAddrPort(src).AppendTo(addrBuf[:0])
				_ = protocol.SendDatagramAdaptive(conn.SendDatagram, sess.id, &packetID, addrSlice, buf[:n], &maxDgram)
			}
		})
		mu.Unlock()
		if evicted != nil {
			evicted.close()
		}
		return sess
	}

	dispatchIPs := func(sessionID uint32, ips []netip.Addr, port uint16, payload []byte) {
		sess := getOrCreate(sessionID)
		if sess == nil {
			return
		}
		sess.lastActive.Store(time.Now().UnixNano())
		_ = protocol.WriteUDPWithFallback(sess.socket, ips, port, payload)
	}

	dispatchAddr := func(sessionID uint32, addrStr string, payload []byte) {
		if ap, err := netip.ParseAddrPort(addrStr); err == nil {
			if ap.Port() == 0 {
				return
			}
			sess := getOrCreate(sessionID)
			if sess == nil {
				return
			}
			sess.lastActive.Store(time.Now().UnixNano())
			_, _ = sess.socket.WriteToUDPAddrPort(payload, protocol.UnmapAddrPort(ap))
			return
		}
		host, portStr, err := net.SplitHostPort(addrStr)
		if err != nil {
			return
		}
		portNum, err := strconv.ParseUint(portStr, 10, 16)
		if err != nil || portNum == 0 {
			return
		}
		port := uint16(portNum)
		if ips, ok := resolver.LookupCached(host); ok {
			dispatchIPs(sessionID, ips, port, payload)
			return
		}
		select {
		case dnsSem <- struct{}{}:
		default:
			return
		}
		pktCopy := make([]byte, len(payload))
		copy(pktCopy, payload)
		wg.Go(func() {
			defer func() { <-dnsSem }()
			ips, err := resolver.Resolve(connCtx, host)
			if err != nil || len(ips) == 0 {
				return
			}
			dispatchIPs(sessionID, ips, port, pktCopy)
		})
	}

	for {
		raw, err := conn.ReceiveDatagram(connCtx)
		if err != nil {
			return
		}
		dr, err := protocol.DecodeDatagramRaw(raw)
		if err != nil {
			continue
		}
		if dr.FragCount == 1 {
			dispatchAddr(dr.SessionID, string(dr.Addr), dr.Payload)
		} else {
			addr, full, complete := defragger.Feed(protocol.QUICDatagram{
				SessionID: dr.SessionID,
				PacketID:  dr.PacketID,
				FragID:    dr.FragID,
				FragCount: dr.FragCount,
				Addr:      string(dr.Addr),
				Payload:   dr.Payload,
			})
			if !complete {
				continue
			}
			dispatchAddr(dr.SessionID, addr, full)
		}
	}
}

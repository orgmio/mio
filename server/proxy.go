package server

import (
	"context"
	"encoding/binary"
	"io"
	"log/slog"
	"net"
	"sync"
	"time"

	"github.com/orgmio/mio/protocol"
)

// proxy 读取客户端的目标地址请求，连上目标后双向转发，结束时关闭 conn。
func (s *Server) proxy(ctx context.Context, conn net.Conn) {
	s.proxyWithMux(ctx, conn, nil)
}

func (s *Server) proxyWithMux(ctx context.Context, conn net.Conn, mux *protocol.DatagramMux) {
	defer conn.Close()
	from := conn.RemoteAddr().String()

	conn.SetReadDeadline(time.Now().Add(requestTimeout))
	request, err := protocol.ReadStreamRequest(conn)
	conn.SetReadDeadline(time.Time{})
	if err != nil {
		slog.Error("inbound/mio: process connection from "+from+": read request", "err", err)
		return
	}
	if p, ok := conn.(interface{ SetNextPadding(int, int) }); ok {
		p.SetNextPadding(16, 512)
	}
	if request.ProbeDownload {
		conn.SetDeadline(time.Now().Add(6 * time.Second))
		if protocol.WriteReply(conn, true) != nil {
			return
		}
		var start [1]byte
		if _, err := io.ReadFull(conn, start[:]); err == nil && start[0] == 1 {
			var block [16 << 10]byte
			for sent := 0; sent < protocol.ProbeSize; sent += len(block) {
				if _, err := conn.Write(block[:]); err != nil {
					return
				}
			}
		}
		return
	}
	if request.ProbeEarlyTCP {
		protocol.WriteReply(conn, true)
		return
	}
	if request.UDPAssociate {
		if err := protocol.WriteReply(conn, true); err == nil {
			if mux != nil {
				id, rx, unregister := mux.Allocate()
				defer unregister()
				var idBuf [4]byte
				binary.BigEndian.PutUint32(idBuf[:], id)
				if _, err := conn.Write(idBuf[:]); err == nil {
					relayUDPAssociationDatagram(ctx, conn, mux, id, rx)
				}
			} else {
				relayUDPAssociation(ctx, conn)
			}
		}
		return
	}
	target := request.Target

	slog.Info("inbound/mio: inbound connection from " + from)
	slog.Info("inbound/mio: inbound connection to " + target)
	var remote net.Conn
	if s.dialContext != nil {
		remote, err = s.dialContext(ctx, "tcp", target)
	} else {
		dialer := newOutboundDialer()
		remote, err = dialer.DialContext(ctx, "tcp", target)
	}
	if err != nil {
		slog.Error("outbound/direct: open connection to "+target, "err", err)
		protocol.WriteReply(conn, false)
		return
	}
	defer remote.Close()
	stop := context.AfterFunc(ctx, func() { remote.Close() })
	defer stop()

	if err := protocol.WriteReply(conn, true); err != nil {
		return
	}
	slog.Info("outbound/direct: outbound connection to " + target)
	pipe(conn, remote)
}

var copyBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, 64<<10)
		return &b
	},
}

// pipe 双向拷贝；一侧正常结束时只半关闭对端，出错则两端都关闭。
func pipe(a, b net.Conn) {
	var wg sync.WaitGroup
	copyHalf := func(dst, src net.Conn) {
		defer wg.Done()
		bp := copyBufPool.Get().(*[]byte)
		_, err := io.CopyBuffer(dst, src, *bp)
		copyBufPool.Put(bp)
		if err != nil {
			dst.Close()
			src.Close()
			return
		}
		if cw, ok := dst.(interface{ CloseWrite() error }); ok {
			cw.CloseWrite()
		}
	}
	wg.Add(2)
	go copyHalf(a, b)
	go copyHalf(b, a)
	wg.Wait()
}

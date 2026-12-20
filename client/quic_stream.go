package client

import (
	"context"
	"net"
	"time"

	"github.com/apernet/quic-go"

	"github.com/orgmio/mio/protocol"
)

func (s *quicSession) dialStream(ctx context.Context, request protocol.StreamRequest) (net.Conn, error) {
	stream, err := s.conn.OpenStreamSync(ctx)
	if err != nil {
		return nil, err
	}
	return s.requestOnStream(ctx, stream, request, false)
}

func (s *quicSession) requestOnStream(ctx context.Context, stream *quic.Stream, request protocol.StreamRequest, early bool) (net.Conn, error) {
	app := !request.ProbeEarlyTCP && !request.ProbeDownload
	if app {
		s.streamStarted()
	}
	closeRead := func() {
		stream.CancelRead(0)
		if app {
			s.streamEnded()
		}
	}
	conn := protocol.NewStreamConn(stream, closeRead, s.conn.LocalAddr(), s.conn.RemoteAddr())
	stop := context.AfterFunc(ctx, func() {
		stream.CancelRead(0)
		stream.CancelWrite(0)
	})
	defer stop()
	deadline := time.Now().Add(replyTimeout)
	if limit, ok := ctx.Deadline(); ok && limit.Before(deadline) {
		deadline = limit
	}
	conn.SetDeadline(deadline)
	err := request.Write(conn)
	if err == nil && !early {
		err = protocol.ReadReply(conn)
	}
	if !stop() || ctx.Err() != nil {
		closeRead()
		stream.CancelWrite(0)
		return nil, ctx.Err()
	}
	if err != nil {
		conn.Close()
		return nil, err
	}
	conn.SetDeadline(time.Time{})
	return conn, nil
}

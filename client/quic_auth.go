package client

import (
	"context"
	"crypto/ecdh"
	"crypto/hmac"
	"fmt"
	"io"

	"github.com/orgmio/mio/protocol/quicauth"
)

// authenticate 在首条流 上交换绑定 TLS 导出密钥的 HMAC，服务端证明持有私钥，客户端证明知道公钥。
func (s *quicSession) authenticate(parent context.Context, server *ecdh.PublicKey) error {
	state := s.conn.ConnectionState()
	exporter, err := state.TLS.ExportKeyingMaterial(quicauth.ExporterLabel, nil, 32)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(parent, quicauth.Timeout)
	defer cancel()
	stream, err := s.conn.OpenStreamSync(ctx)
	if err != nil {
		return err
	}
	defer stream.CancelRead(0)
	deadline, _ := ctx.Deadline()
	stream.SetDeadline(deadline)
	stop := context.AfterFunc(ctx, func() {
		stream.CancelRead(0)
		stream.CancelWrite(0)
	})
	defer stop()

	message, expected, err := quicauth.ClientAuth(server, exporter)
	if err != nil {
		return err
	}
	if _, err := stream.Write(message); err != nil {
		return err
	}
	reply := make([]byte, quicauth.ServerMessageSize)
	if _, err := io.ReadFull(stream, reply); err != nil {
		return err
	}
	if !hmac.Equal(reply, expected) {
		return fmt.Errorf("server proof mismatch")
	}
	// 服务端读完就会 STOP_SENDING，此时 Close 可能报已取消，认证本身已经成功。
	stream.Close()
	return nil
}

package protocol

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"errors"
	"net"
	"time"

	utls "github.com/refraction-networking/utls"
)

// Conn 由记录层使用。服务端连接仅在接管回调内有效。
type Conn struct {
	socket *net.TCPConn
	reader *bufio.Reader
	rx, tx trafficKey
}

func (c *Conn) Close() error { return c.socket.Close() }

type Client struct {
	pub ed25519.PublicKey
}

func NewClient(publicKey string) (*Client, error) {
	key, err := decodeKey(publicKey)
	if err != nil {
		return nil, err
	}
	return &Client{pub: key[:]}, nil
}

// Dial 的 addr 是 MIO 服务器地址，dest 是验证站点证书的主机名。
func (c *Client) Dial(ctx context.Context, addr, dest string) (*Conn, error) {
	if len(c.pub) != ed25519.PublicKeySize || dest == "" {
		return nil, errors.New("missing MIO server key or TLS destination")
	}
	raw, err := (&net.Dialer{Timeout: 10 * time.Second}).DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	tcp := raw.(*net.TCPConn)
	if err := tcp.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
		return nil, errors.Join(err, tcp.Close())
	}
	closed := make(chan error, 1)
	stop := context.AfterFunc(ctx, func() { closed <- tcp.Close() })
	conn, err := c.handshake(ctx, tcp, dest)
	if !stop() {
		return nil, errors.Join(ctx.Err(), err, <-closed)
	}
	if err == nil {
		err = ctx.Err()
	}
	if err == nil {
		err = tcp.SetDeadline(time.Time{})
	}
	if err != nil {
		return nil, errors.Join(err, tcp.Close())
	}
	return conn, nil
}

func (c *Client) handshake(ctx context.Context, tcp *net.TCPConn, dest string) (*Conn, error) {
	wire := &handshakeConn{Conn: tcp, r: bufio.NewReaderSize(tcp, 32<<10)}
	outer := utls.UClient(wire, &utls.Config{ServerName: dest, MinVersion: utls.VersionTLS13, SessionTicketsDisabled: true}, utls.HelloChrome_Auto)
	if err := outer.HandshakeContext(ctx); err != nil {
		return nil, err
	}
	if !wire.client.ready || !wire.server.ready || wire.left != 0 {
		return nil, errors.New("incomplete TLS handshake records")
	}
	salt := saltFor(wire.client.random(), wire.server.random())
	k, err := boot(c.pub, salt)
	if err != nil {
		return nil, err
	}
	local, err := ephemeral()
	if err != nil {
		return nil, err
	}
	req, err := message(local.PublicKey().Bytes(), ephEnd)
	if err != nil {
		return nil, err
	}
	if _, err := tcp.Write(sealSwitch(k, 0, req)); err != nil {
		return nil, err
	}
	resp, err := readResponse(wire.r, k)
	if err != nil {
		return nil, err
	}
	digest := transcript(salt, c.pub, req, resp)
	if err := verify(c.pub, digest, resp[ephEnd:sigEnd]); err != nil {
		return nil, err
	}
	keys, err := sessionKeys(local, resp[2:ephEnd], digest)
	if err != nil {
		return nil, err
	}
	return &Conn{socket: tcp, reader: wire.r, rx: keys.s2c, tx: keys.c2s}, nil
}

const maxPostHandshakeRecords = 16

func readResponse(r *bufio.Reader, k trafficKey) ([]byte, error) {
	// 站点的握手后记录可能先于切换响应到达，但限制跳过条数防止异常对端无限喂包。
	skipped := 0
	for {
		record, err := peekRecord(r)
		if err != nil {
			return nil, err
		}
		if record[0] != 0x17 || record[2] != 3 {
			return nil, errors.New("unexpected TLS record before MIO response")
		}
		msg, openErr := openSwitch(k, 1, record)
		if _, err := r.Discard(len(record)); err != nil {
			return nil, err
		}
		if openErr != nil {
			skipped++
			if skipped > maxPostHandshakeRecords {
				return nil, errors.New("too many TLS records before MIO response")
			}
			continue
		}
		if err := checkMessage(msg, sigEnd); err != nil {
			return nil, err
		}
		return msg, nil
	}
}

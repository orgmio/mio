package protocol

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"errors"
	"net"
	"strings"
	"sync/atomic"
	"time"
)

type Server struct {
	private ed25519.PrivateKey
	pub     ed25519.PublicKey
	dest    string
	handle  func(context.Context, *Conn) error
}

// NewServer 的回调负责进入记录层，首条会话记录通过验证前不得处理代理请求。
func NewServer(privateKey string, handle func(context.Context, *Conn) error) (*Server, error) {
	if handle == nil {
		return nil, errors.New("missing MIO connection handler")
	}
	seed, err := decodeKey(privateKey)
	if err != nil {
		return nil, err
	}
	defer clear(seed[:])
	private := ed25519.NewKeyFromSeed(seed[:])
	return &Server{private: private, pub: private.Public().(ed25519.PublicKey), handle: handle}, nil
}

// SetDest 绑定服务端伪装目标域名；设置后 TCP 握手会校验 ClientHello SNI，不匹配则直接透传回落。
func (s *Server) SetDest(dest string) {
	if h, _, err := net.SplitHostPort(dest); err == nil {
		dest = h
	}
	if net.ParseIP(dest) == nil {
		dest = strings.TrimSuffix(dest, ".")
	}
	s.dest = dest
}

// 每次接入创建独立的 Session，长期身份由 Server 共享。
func (s *Server) Session() *Session {
	return &Session{server: s, up: hello{wantSNI: s.dest != ""}}
}

type Session struct {
	server   *Server
	up, down hello
	remote   atomic.Pointer[[32]byte]
	attempts int
	response []byte
	keys     keys
}

func (s *Session) Observe(p []byte) bool {
	s.down.feed(p, 2)
	if s.down.ready {
		random := s.down.random()
		s.remote.Store(&random)
		return false
	}
	return !s.down.invalid
}

func (s *Session) Inspect(r *bufio.Reader) (int, bool, error) {
	if s.server == nil || len(s.server.private) != ed25519.PrivateKeySize || s.server.handle == nil {
		return 0, false, errors.New("uninitialized MIO server session")
	}
	first, err := r.Peek(1)
	if err != nil {
		return 0, false, err
	}
	switch first[0] {
	case 20, 22, 23:
	default:
		return 0, false, nil
	}
	rec, err := peekRecord(r)
	if err != nil {
		return 0, false, err
	}
	if !s.up.ready {
		s.up.feed(rec, 1)
		if s.up.invalid {
			return 0, false, nil
		}
		if s.up.ready && !s.matchDest() {
			return 0, false, nil
		}
		return len(rec), false, nil
	}
	if rec[0] != 0x17 {
		return len(rec), false, nil
	}
	remote := s.remote.Load()
	if remote == nil || rec[2] != 3 {
		return 0, false, nil
	}
	salt := saltFor(s.up.random(), *remote)
	k, err := boot(s.server.pub, salt)
	if err != nil {
		return 0, false, err
	}
	s.attempts++
	req, err := openSwitch(k, 0, rec)
	if err == nil {
		err = s.prepare(salt, k, req)
	}
	if errors.Is(err, ErrInvalidRequest) {
		if s.attempts >= 2 {
			return 0, false, nil
		}
		return len(rec), false, nil
	}
	if err != nil {
		return 0, false, err
	}
	return len(rec), true, nil
}

func (s *Session) matchDest() bool {
	dest := s.server.dest
	if dest == "" {
		return true
	}
	if net.ParseIP(dest) != nil {
		return s.up.sni == "" || strings.EqualFold(s.up.sni, dest)
	}
	return strings.EqualFold(s.up.sni, dest)
}

func (s *Session) prepare(salt [64]byte, k trafficKey, req []byte) error {
	if err := checkMessage(req, ephEnd); err != nil {
		return err
	}
	local, err := ephemeral()
	if err != nil {
		return err
	}
	resp, err := message(local.PublicKey().Bytes(), sigEnd)
	if err != nil {
		return err
	}
	digest := transcript(salt, s.server.pub, req, resp)
	keys, err := sessionKeys(local, req[2:ephEnd], digest)
	if err != nil {
		return err
	}
	copy(resp[ephEnd:sigEnd], ed25519.Sign(s.server.private, signed(digest)))
	s.response = sealSwitch(k, 1, resp)
	s.keys = keys
	return nil
}

func (s *Session) Handle(ctx context.Context, client *net.TCPConn, r *bufio.Reader) error {
	if len(s.response) == 0 {
		return errors.New("missing MIO handshake response")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := client.SetWriteDeadline(time.Now().Add(10 * time.Second)); err != nil {
		return err
	}
	if _, err := client.Write(s.response); err != nil {
		return err
	}
	if err := client.SetWriteDeadline(time.Time{}); err != nil {
		return err
	}
	conn := &Conn{socket: client, reader: r, rx: s.keys.c2s, tx: s.keys.s2c}
	s.keys = keys{}
	s.response = nil
	return s.server.handle(ctx, conn)
}

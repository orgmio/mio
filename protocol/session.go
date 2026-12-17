// Package protocol 实现 MIO 的握手认证、TCP 会话多路复用和代理请求编码。
//
// [Peer] 描述服务端地址和公钥。[DialSession] 建立经过认证的 TCP 会话，
// [Session.Dial] 在该会话上打开通往目标地址的流。
package protocol

import (
	"bufio"
	"crypto/cipher"
	"errors"
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/orgmio/mio/internal/tlsrecord"
)

// MaxSessionStreams 限制单个 TCP 会话中的并发流数量。
const MaxSessionStreams = 100

// ErrSessionClosed 表示会话已经关闭，不能再打开或接受流。
var ErrSessionClosed = errors.New("session closed")

// ErrStreamLimit 表示会话中的流数量已达到 MaxSessionStreams。
var ErrStreamLimit = errors.New("session stream limit reached")

// Session 是一条 mio 加密连接：每个帧封装为一条 TLS Application Data 记录，用 AES-256-GCM 加密，
// 5 字节记录头作为附加数据参与认证，nonce 为记录序号。一个 Session 上可以同时有多条流，
// 每条流是一个 net.Conn。
//
// Session 的方法都可以并发调用。
type Session struct {
	conn   net.Conn
	reader *bufio.Reader
	client bool

	// 发送方向：writeMu 保证记录按序号依次写出。
	writeMu           chan struct{}
	send              cipher.AEAD
	sendSeq           uint64
	sendNonce         [gcmNonceSize]byte
	writeBuf          []byte // 整条记录（或一批记录）在这里拼好并原地加密，跨帧复用
	connWriteDeadline atomic.Int64

	// 接收方向：握手阶段由握手协程使用，之后只由 readLoop 使用。
	recv       cipher.AEAD
	recvSeq    uint64
	recvNonce  [gcmNonceSize]byte
	readHeader [tlsrecord.HeaderSize]byte
	readBuf    []byte
	retiring   atomic.Bool

	mu             sync.Mutex
	streams        map[uint32]*stream
	unopened       int    // 客户端已 Open、还没发过数据（因而还没有编号）的流的数量
	nextID         uint32 // 客户端下一条流的编号
	streamLimitHit bool   // 客户端流编号已用尽（达到 MaxUint32）
	lastPeerID     uint32 // 服务端见过的最大流编号
	err            error  // 非 nil 表示会话已关闭
	idleTimeout    time.Duration
	idleUntil      time.Time
	idleTimer      *time.Timer // 整个会话只有这一个空闲定时器，每次变空闲时重置

	sendCredit   int
	recvCredit   int
	recvConsumed int
	creditReady  chan struct{}
	windowReady  chan struct{}

	accept chan *stream
	reject chan uint32
	done   chan struct{}
}

func newSession(conn net.Conn, reader *bufio.Reader, send, recv cipher.AEAD, isClient bool) *Session {
	if reader == nil {
		reader = bufio.NewReaderSize(conn, 64<<10)
	}
	return &Session{
		conn:        conn,
		writeMu:     make(chan struct{}, 1),
		reader:      reader,
		client:      isClient,
		send:        send,
		recv:        recv,
		streams:     make(map[uint32]*stream),
		nextID:      1,
		sendCredit:  SessionWindow,
		recvCredit:  SessionWindow,
		creditReady: make(chan struct{}),
		windowReady: make(chan struct{}, 1),
		accept:      make(chan *stream, MaxSessionStreams),
		reject:      make(chan uint32, MaxSessionStreams),
		done:        make(chan struct{}),
	}
}

// rekey 换成新的密钥并把两个方向的序号清零，只在握手阶段、start 之前调用。
func (s *Session) rekey(send, recv cipher.AEAD) {
	s.send, s.recv = send, recv
	s.sendSeq, s.recvSeq = 0, 0
	s.retiring.Store(false)
}

func (s *Session) start() {
	go s.writeControlFrames()
	go s.readLoop()
}

// Close 关闭会话和底层连接，其上所有的流随之失效。
func (s *Session) Close() error {
	s.closeWithError(ErrSessionClosed)
	return nil
}

// Done 返回的通道 在会话关闭后关闭。
func (s *Session) Done() <-chan struct{} { return s.done }

// Retiring 返回会话是否已接近单密钥记录上限，适合让新流切往新会话。
func (s *Session) Retiring() bool { return s.retiring.Load() }

func (s *Session) LocalAddr() net.Addr  { return s.conn.LocalAddr() }
func (s *Session) RemoteAddr() net.Addr { return s.conn.RemoteAddr() }

func (s *Session) closeError() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.err
}

func (s *Session) closeWithError(err error) {
	s.mu.Lock()
	closed := s.markClosedLocked(err)
	s.mu.Unlock()
	if closed {
		s.conn.Close()
	}
}

func (s *Session) markClosedLocked(err error) bool {
	if s.err != nil {
		return false
	}
	if !errors.Is(err, ErrSessionClosed) {
		err = fmt.Errorf("%w: %w", ErrSessionClosed, err)
	}
	s.err = err
	s.streams = nil
	if s.idleTimer != nil {
		s.idleTimer.Stop()
	}
	close(s.done)
	return true
}

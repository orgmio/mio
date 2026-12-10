package client

import (
	"context"
	"errors"
	"math/rand/v2"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/orgmio/mio/protocol"
)

const (
	// 一条 TCP 连接上没有任何代理连接后，过 minSessionIdle 到 maxSessionIdle 之间的随机时长就关闭它。
	minSessionIdle = 4 * time.Minute
	maxSessionIdle = 6 * time.Minute
)

// tcpPool 让所有代理连接尽量复用同一条到服务端的 TCP 连接，就像浏览器对同一个 HTTP/2 站点只开一条连接。
type tcpPool struct {
	peer  protocol.Peer
	ctx   context.Context
	early *atomic.Bool

	mu       sync.Mutex
	sessions []*tcpSession
	dialing  *dialAttempt // 有协程正在新建连接时非 nil
}

type tcpSession struct {
	*protocol.Session
	early earlySupport
}

// dialAttempt 是一次正在进行的新建连接，done 关闭后 err 即为结果。
type dialAttempt struct {
	done chan struct{}
	err  error
}

func newTCPPool(ctx context.Context, peer protocol.Peer, early *atomic.Bool) *tcpPool {
	return &tcpPool{peer: peer, ctx: ctx, early: early}
}

// addSession 将传输探测建立的会话加入连接池，供后续请求使用。
func (p *tcpPool) addSession(session *tcpSession) {
	p.mu.Lock()
	alive := p.ctx.Err() == nil
	if alive {
		session.SetIdleTimeout(minSessionIdle + rand.N(maxSessionIdle-minSessionIdle))
		p.sessions = append(p.sessions, session)
	}
	p.mu.Unlock()
	if !alive {
		session.Close()
		return
	}
	if p.early != nil && p.early.Load() {
		session.early.probe(p.ctx, session.DialRequest)
	}
}

func (p *tcpPool) close() {
	p.mu.Lock()
	sessions := p.sessions
	p.sessions = nil
	p.mu.Unlock()
	for _, session := range sessions {
		session.Close()
	}
}

// dial 在一条可用的连接上请求服务端连接 target；连接在途中断开时换一条新的再试一次。
func (p *tcpPool) dial(ctx context.Context, request protocol.StreamRequest, probe bool) (conn net.Conn, err error) {
	for attempt := 0; attempt < 2; {
		var session *tcpSession
		session, err = p.session(ctx)
		if err != nil {
			return nil, err
		}
		if probe {
			session.early.probe(p.ctx, session.DialRequest)
		}
		conn, err = session.DialRequest(ctx, request)
		if errors.Is(err, protocol.ErrStreamLimit) {
			continue
		}
		attempt++
		if err == nil || errors.Is(err, protocol.ErrConnectFailed) || ctx.Err() != nil {
			return conn, err
		}
		select {
		case <-session.Done():
		default:
			// 连接本身还好，是这一条流出了问题，重试也没用。
			return nil, err
		}
	}
	return nil, err
}

func (p *tcpPool) earlySession() *tcpSession {
	p.mu.Lock()
	defer p.mu.Unlock()
	for i := len(p.sessions) - 1; i >= 0; i-- {
		session := p.sessions[i]
		select {
		case <-session.Done():
		default:
			if !session.Retiring() && session.early.confirmed.Load() && session.NumStreams() < protocol.MaxSessionStreams {
				return session
			}
		}
	}
	return nil
}

// session 返回一条还能再开流的连接，没有就新建一条。同一时刻只有一个协程在新建，其余的等它建好后复用；
// 新建失败时等待者直接拿到同一个错误，不会排着队一个接一个地重试。
func (p *tcpPool) session(ctx context.Context) (*tcpSession, error) {
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		p.mu.Lock()
		if err := p.ctx.Err(); err != nil {
			p.mu.Unlock()
			return nil, err
		}
		alive := p.sessions[:0]
		for _, session := range p.sessions {
			select {
			case <-session.Done():
			default:
				alive = append(alive, session)
			}
		}
		clear(p.sessions[len(alive):])
		p.sessions = alive
		for i := len(p.sessions) - 1; i >= 0; i-- {
			session := p.sessions[i]
			if !session.Retiring() && session.NumStreams() < protocol.MaxSessionStreams {
				p.mu.Unlock()
				return session, nil
			}
		}
		attempt := p.dialing
		if attempt == nil {
			attempt = &dialAttempt{done: make(chan struct{})}
			p.dialing = attempt
			// 等待者共享握手结果，各自可以取消等待。
			go p.connect(attempt)
		}
		p.mu.Unlock()
		select {
		case <-attempt.done:
			if attempt.err != nil {
				return nil, attempt.err
			}
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
}

func (p *tcpPool) connect(attempt *dialAttempt) {
	session, err := protocol.DialSession(p.ctx, p.peer)
	if err == nil {
		p.addSession(&tcpSession{Session: session})
	}
	p.mu.Lock()
	p.dialing = nil
	attempt.err = err
	close(attempt.done)
	p.mu.Unlock()
}

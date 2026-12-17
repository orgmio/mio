package protocol

import (
	"errors"
	"net"
)

// Open 打开一条新的流，只有客户端可以调用。流在第一次 Write 时才取得编号，对端也是在那时才知道它。
func (s *Session) Open() (net.Conn, error) {
	if !s.client {
		return nil, errors.New("only the client can open streams")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.err != nil {
		return nil, s.err
	}
	if s.streamLimitHit {
		return nil, ErrStreamLimit
	}
	if len(s.streams)+s.unopened >= MaxSessionStreams {
		return nil, ErrStreamLimit
	}
	s.unopened++
	return newStream(s, 0), nil
}

// Accept 等待并返回客户端打开的下一条流，只有服务端会收到流。会话关闭后返回错误。
func (s *Session) Accept() (net.Conn, error) {
	select {
	case st := <-s.accept:
		return st, nil
	case <-s.done:
		return nil, s.closeError()
	}
}

// NumStreams 返回当前打开着的流的数量。
func (s *Session) NumStreams() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.streams) + s.unopened
}

// removeStream 在流关闭时把它从会话里去掉；id 为 0 表示它还没有编号。
func (s *Session) removeStream(id uint32) {
	s.mu.Lock()
	if id == 0 {
		s.unopened--
	} else {
		delete(s.streams, id)
	}
	s.armIdleTimer()
	s.mu.Unlock()
}

// lookup 返回编号为 id 的流。open 为 true 且这是服务端没见过的新编号时，把它当作客户端新打开的流。
// 已经关闭的流返回 nil，发给它的帧会被丢弃。
func (s *Session) lookup(id uint32, open bool) *stream {
	s.mu.Lock()
	if st := s.streams[id]; st != nil {
		s.mu.Unlock()
		return st
	}
	if !open || s.client || id <= s.lastPeerID || s.err != nil {
		s.mu.Unlock()
		return nil
	}
	s.lastPeerID = id
	if len(s.streams) < MaxSessionStreams {
		st := newStream(s, id)
		select {
		case s.accept <- st:
			s.streams[id] = st
			s.mu.Unlock()
			return st
		default:
		}
	}
	s.mu.Unlock()
	select {
	case s.reject <- id:
	default:
		s.closeWithError(errors.New("too many rejected streams"))
	}
	return nil
}

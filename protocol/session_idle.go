package protocol

import "time"

// SetIdleTimeout 让会话在没有任何流的状态持续 d 之后自动关闭；d 为 0 时不自动关闭（默认）。
func (s *Session) SetIdleTimeout(d time.Duration) {
	s.mu.Lock()
	s.idleTimeout = d
	if d <= 0 && s.idleTimer != nil {
		s.idleTimer.Stop()
	}
	s.armIdleTimer()
	s.mu.Unlock()
}

// armIdleTimer 在没有流时（重新）开始空闲计时，调用时需持有 s.mu。
// 有流打开时不必停掉定时器：到期时会再检查一次，那时有流就什么都不做；流全部关闭时会重新从头计时。
func (s *Session) armIdleTimer() {
	if s.idleTimeout <= 0 || len(s.streams)+s.unopened > 0 || s.err != nil {
		return
	}
	s.idleUntil = time.Now().Add(s.idleTimeout)
	if s.idleTimer == nil {
		s.idleTimer = time.AfterFunc(s.idleTimeout, s.idleExpired)
		return
	}
	s.idleTimer.Reset(s.idleTimeout)
}

func (s *Session) idleExpired() {
	s.mu.Lock()
	if s.idleTimeout <= 0 || len(s.streams)+s.unopened != 0 || time.Now().Before(s.idleUntil) {
		s.mu.Unlock()
		return
	}
	closed := s.markClosedLocked(ErrSessionClosed)
	s.mu.Unlock()
	if closed {
		s.conn.Close()
	}
}

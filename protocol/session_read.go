package protocol

import (
	"encoding/binary"
	"errors"
)

// readLoop 读取记录并分发给对应的流，读失败时关闭会话。
// 它从不等待写操作：流的接收缓冲受流量控制约束，所以分发不会阻塞，对端的发送也就不会被卡死。
func (s *Session) readLoop() {
	for {
		typ, id, payload, err := s.readFrame(false)
		if err != nil {
			s.closeWithError(err)
			return
		}
		switch typ {
		case FrameReady:
			s.closeWithError(errors.New("unexpected ready frame after handshake"))
			return
		case FrameData:
			if id == 0 {
				s.closeWithError(errors.New("invalid data frame stream id 0"))
				return
			}
			if !s.takeReceiveCredit(len(payload)) {
				s.closeWithError(errors.New("peer exceeded the session window"))
				return
			}
			if st := s.lookup(id, true); st == nil {
				s.releaseReceiveCredit(len(payload))
			} else if err := st.receive(payload); err != nil {
				s.closeWithError(err)
				return
			}
		case FrameClose:
			if id == 0 || len(payload) != 0 {
				s.closeWithError(errors.New("invalid close frame"))
				return
			}
			if st := s.lookup(id, false); st != nil {
				st.receiveClose()
			}
		case FrameReset:
			if id == 0 || len(payload) != 0 {
				s.closeWithError(errors.New("invalid reset frame"))
				return
			}
			if st := s.lookup(id, false); st != nil {
				st.receiveReset()
			}
		case FrameWindow:
			if len(payload) != 4 {
				s.closeWithError(errors.New("invalid window frame"))
				return
			}
			increment := binary.BigEndian.Uint32(payload)
			switch {
			case id == 0:
				if increment == 0 || increment > SessionWindow || !s.addSendCredit(int(increment)) {
					s.closeWithError(errors.New("invalid session window increment"))
					return
				}
			default:
				if st := s.lookup(id, false); st != nil &&
					(increment == 0 || increment > StreamWindow || !st.addCredit(int(increment))) {
					s.closeWithError(errors.New("invalid stream window increment"))
					return
				}
			}
		default:
			// 不认识的帧类型直接跳过，留给以后扩展。
		}
	}
}

package protocol

import "github.com/orgmio/mio/protocol/padding"

// framePadding 是每个帧的填充长度，limit 为本帧能容纳的最大填充长度：
// ready 帧填充 0–1024 字节；每条流的前 8 个 data 帧中，负载不足 900 字节的补到 900–1400 字节，其余填充 0–255 字节；之后不再填充。
func framePadding(frameType byte, payloadLen int, dataFrames uint64, limit int) int {
	minimum, maximum := 0, 0
	switch {
	case frameType == FrameReady:
		maximum = 1024
	case frameType == FrameData && dataFrames < 8 && payloadLen < 900:
		minimum = max(0, 900-FrameHeaderSize-payloadLen)
		maximum = max(minimum, 1400-FrameHeaderSize-payloadLen)
	case frameType == FrameData && dataFrames < 8:
		maximum = 255
	default:
		return 0
	}
	minimum, maximum = max(0, min(minimum, limit)), max(0, min(maximum, limit))
	length, err := padding.RandomInt(minimum, maximum)
	if err != nil {
		return 0
	}
	return length
}

// paddingLength 算出一个帧的填充长度。
func (s *Session) paddingLength(typ byte, payloadLength int, dataFrames uint64) int {
	return framePadding(typ, payloadLength, dataFrames, MaxFramePayload-payloadLength)
}

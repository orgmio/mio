package protocol

import (
	crand "crypto/rand"
	"encoding/binary"
	"errors"
	"math/rand/v2"
	"strconv"
	"strings"
)

const (
	defaultPaddingStop = 8
	maxPaddingPayload  = maxPlaintext - 3
)

type padSegment struct {
	checkMark bool
	min, max  int
}

// PaddingScheme 定义类 AnyTLS 的连接初期整形填充规则。
type PaddingScheme struct {
	stop  uint32
	rules map[uint32][]padSegment
}

// DefaultPadding 返回默认的类 AnyTLS 客户端上行填充方案（前 8 次写入整形，之后直通）。
func DefaultPadding() *PaddingScheme {
	s, err := ParsePadding(
		"stop=8",
		"0=30-30",
		"1=100-400",
		"2=400-500,c,500-1000,c,500-1000,c,500-1000,c,500-1000",
		"3=9-9,500-1000",
		"4=500-1000",
		"5=500-1000",
		"6=500-1000",
		"7=500-1000",
	)
	if err != nil {
		panic(err)
	}
	return s
}

// ParsePadding 解析类 AnyTLS 规则行，支持 stop=N、区间 min-max 和检查符 c。
func ParsePadding(lines ...string) (*PaddingScheme, error) {
	s := &PaddingScheme{
		stop:  defaultPaddingStop,
		rules: make(map[uint32][]padSegment, len(lines)),
	}
	for _, raw := range lines {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		key, val, ok := strings.Cut(line, "=")
		if !ok {
			return nil, errors.New("invalid padding rule")
		}
		key, val = strings.TrimSpace(key), strings.TrimSpace(val)
		if key == "stop" {
			n, err := strconv.ParseUint(val, 10, 32)
			if err != nil {
				return nil, errors.New("invalid padding stop value")
			}
			s.stop = uint32(n)
			continue
		}
		pkt, err := strconv.ParseUint(key, 10, 32)
		if err != nil {
			return nil, errors.New("invalid padding packet index")
		}
		var segs []padSegment
		for part := range strings.SplitSeq(val, ",") {
			token := strings.TrimSpace(part)
			if token == "" {
				continue
			}
			if token == "c" {
				segs = append(segs, padSegment{checkMark: true})
				continue
			}
			loStr, hiStr, hasDash := strings.Cut(token, "-")
			if !hasDash {
				hiStr = loStr
			}
			lo, err1 := strconv.Atoi(strings.TrimSpace(loStr))
			hi, err2 := strconv.Atoi(strings.TrimSpace(hiStr))
			if err1 != nil || err2 != nil || lo < 0 || hi < lo || hi > maxPaddingPayload {
				return nil, errors.New("invalid padding range")
			}
			segs = append(segs, padSegment{min: lo, max: hi})
		}
		s.rules[uint32(pkt)] = segs
	}
	return s, nil
}

// Stop 返回硬停机阈值，写包序号达到该值后永久切换为 RAW_DATA 直通。
func (s *PaddingScheme) Stop() uint32 {
	if s == nil {
		return 0
	}
	return s.stop
}

type padRNG struct {
	rng *rand.Rand
}

func newPadRNG() padRNG {
	var seed [32]byte
	_, _ = crand.Read(seed[:])
	return padRNG{rng: rand.New(rand.NewChaCha8(seed))}
}

func (r *padRNG) intRange(lo, hi int) int {
	if hi <= lo {
		return lo
	}
	return lo + r.rng.IntN(hi-lo+1)
}

func (r *padRNG) fill(p []byte) {
	for len(p) >= 8 {
		binary.LittleEndian.PutUint64(p[:8], r.rng.Uint64())
		p = p[8:]
	}
	if len(p) > 0 {
		var tail [8]byte
		binary.LittleEndian.PutUint64(tail[:], r.rng.Uint64())
		copy(p, tail[:])
	}
}

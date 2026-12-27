package client

import (
	"context"
	"errors"
	"io"
	"net"
	"time"

	"github.com/orgmio/mio/v2/protocol"
)

func (r *Router) shouldDelayRace() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	// 处于 QUIC_BROKEN 时一律走带滞回校验的后台探针恢复，不绕过滞回直接竞速晋升。
	if r.closed || !r.knownQUIC || r.quic != nil || r.state == StateQUICBroken {
		return false
	}
	return true
}

func (r *Router) raceDelay() time.Duration {
	r.mu.Lock()
	rtt := r.lastHandshakeRTT
	maxDelay := r.cfg.MaxRaceDelay
	r.mu.Unlock()
	if rtt <= 0 {
		return min(maxDelay, 150*time.Millisecond)
	}
	delay := time.Duration(float64(rtt) * 1.5)
	if delay > maxDelay {
		return maxDelay
	}
	if delay < time.Millisecond {
		return time.Millisecond
	}
	return delay
}

// 仅当前轮仍在握手时允许 TCP 胜出触发退避。已发布的会话可能已经承载其他流。
func (r *Router) loseRace(f *quicFlight) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed || r.netEpoch != f.epoch || r.state == StateQUICBroken || r.quic != nil ||
		(r.dialFlight != nil && r.dialFlight != f) {
		return
	}
	r.markQUICBrokenLocked()
}

// 两条路径都以子流可用为准。取消只作用于本次请求，不影响其他等待同一握手的请求。
func racePath[T io.Closer](ctx context.Context, r *Router, open func(context.Context, PathSession) (T, error)) (T, error) {
	var zero T
	f, err := r.startOrJoinQUICDial(true)
	if err != nil {
		if r.ctx.Err() != nil {
			return zero, err
		}
		return open(ctx, r.tcp)
	}
	race, cancel := context.WithCancel(ctx)
	defer cancel()
	type result struct {
		stream T
		err    error
		tcp    bool
	}
	results := make(chan result)
	run := func(p PathSession, tcp bool) {
		var res result
		res.tcp = tcp
		if !tcp {
			select {
			case <-race.Done():
				return
			case <-f.done:
				if f.err != nil {
					res.err = f.err
				} else if q := r.acquireQUIC(f.sess); q != nil {
					p = q
				} else {
					res.err = net.ErrClosed
				}
			}
		}
		if res.err == nil {
			res.stream, res.err = open(race, p)
		}
		select {
		case results <- res:
		case <-race.Done():
			if res.err == nil {
				res.stream.Close()
			}
		}
	}
	go run(nil, false)
	timer := time.NewTimer(r.raceDelay())
	defer timer.Stop()
	delay := timer.C
	var first error
	for {
		select {
		case <-ctx.Done():
			return zero, ctx.Err()
		case <-delay:
			delay = nil
			go run(r.tcp, true)
		case res := <-results:
			if res.err == nil {
				// 热 TCP 池赢得单次竞速不代表 QUIC 不可用，允许后台 QUIC 握手自然完成并服务后续新流。
				return res.stream, nil
			}
			if ctx.Err() != nil {
				return zero, ctx.Err()
			}
			if errors.Is(res.err, protocol.ErrRemoteDial) {
				return zero, res.err
			}
			if !res.tcp {
				r.loseRace(f)
			}
			if first != nil {
				return zero, errors.Join(first, res.err)
			}
			first = res.err
			if delay != nil {
				delay = nil
				go run(r.tcp, true)
			}
		}
	}
}

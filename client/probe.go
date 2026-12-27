package client

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"time"
)

type quicFlight struct {
	done  chan struct{}
	epoch uint64
	probe bool
	sess  PathSession
	rtt   time.Duration
	err   error
}

// startOrJoinQUICDial 对并发 QUIC 建连/重连去重，确保同一时刻最多只发起一次底层 QUIC 握手。
func (r *Router) startOrJoinQUICDial(autoPromote bool) (*quicFlight, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.cfg.Transport == "auto" && r.state == StateQUICBroken {
		return nil, net.ErrClosed
	}
	return r.startDialLocked(autoPromote)
}

func (r *Router) startDialLocked(autoPromote bool) (*quicFlight, error) {
	if r.closed {
		return nil, net.ErrClosed
	}
	if r.quic != nil && !r.quic.Closed() {
		done := make(chan struct{})
		close(done)
		f := &quicFlight{done: done, epoch: r.netEpoch, sess: r.quic, rtt: r.lastHandshakeRTT}
		return f, nil
	}
	if r.dialFlight != nil {
		if !autoPromote {
			r.dialFlight.probe = true
		}
		return r.dialFlight, nil
	}
	f := &quicFlight{done: make(chan struct{}), epoch: r.netEpoch, probe: !autoPromote}
	r.dialFlight = f

	go func() {
		dialCtx, cancel := context.WithTimeout(r.ctx, r.cfg.ProbeTimeout)
		defer cancel()

		start := r.cfg.Now()
		q, err := r.cfg.DialQUIC(dialCtx)
		rtt := r.cfg.Now().Sub(start)

		var staleToClose PathSession
		r.mu.Lock()
		if r.dialFlight == f {
			r.dialFlight = nil
		}
		if err != nil {
			f.err = err
		} else if r.closed || f.epoch != r.netEpoch {
			staleToClose = q
			f.err = net.ErrClosed
		} else if autoPromote && r.cfg.Transport == "auto" && r.state == StateQUICBroken {
			// QUIC_BROKEN 状态下绝不绕过滞回校验直接晋升；
			// 若后台探针也在等待同轮握手，将结果交给探针校验，否则关闭丢弃。
			if f.probe {
				f.sess = q
				f.rtt = rtt
			} else {
				staleToClose = q
				f.err = net.ErrClosed
			}
		} else {
			f.sess = q
			f.rtt = rtt
			if autoPromote {
				if r.quic != nil && r.quic != q && !r.quic.Closed() {
					staleToClose = q
					f.sess = r.quic
				} else {
					staleToClose = r.activateQUICLocked(q, rtt)
					slog.Info(fmt.Sprintf("router: QUIC path active (rtt %v)", rtt))
				}
			}
		}
		r.mu.Unlock()
		close(f.done)

		if staleToClose != nil {
			_ = staleToClose.Close()
		}
	}()

	return f, nil
}

func (r *Router) ensureQUICDirect(ctx context.Context) (PathSession, error) {
	f, err := r.startOrJoinQUICDial(true)
	if err != nil {
		return nil, err
	}
	select {
	case <-f.done:
		if f.err != nil {
			return nil, f.err
		}
		return f.sess, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (r *Router) maybeStartBackgroundProbe() {
	r.mu.Lock()
	if r.closed || r.probing || r.cfg.Transport != "auto" {
		r.mu.Unlock()
		return
	}
	if r.state == StateInit {
		r.state = StateTCPActive
	}
	if r.state == StateQUICBroken && r.cfg.Now().Before(r.brokenUntil) {
		r.mu.Unlock()
		return
	}
	if r.quic != nil && !r.quic.Closed() {
		r.mu.Unlock()
		return
	}
	r.probing = true
	wasBroken := r.state == StateQUICBroken
	baseRTT := r.baselineRTT
	f, err := r.startDialLocked(false)
	r.mu.Unlock()
	if err != nil {
		return
	}

	go func() {
		<-f.done

		if f.err != nil || f.sess == nil {
			r.mu.Lock()
			if f.epoch == r.netEpoch {
				r.probing = false
			}
			var cooldown time.Duration
			if !r.closed && f.epoch == r.netEpoch && (r.quic == nil || r.quic.Closed()) {
				cooldown = r.markQUICBrokenLocked()
			}
			r.mu.Unlock()
			if cooldown > 0 {
				slog.Warn(fmt.Sprintf("router: QUIC background probe failed (cooldown %v): %v", cooldown, f.err))
			}
			return
		}

		// 恢复滞回校验：仅样本量充足时才按丢包率拒收，避免握手期少量包偶发丢包导致反复延长退避。
		if wasBroken {
			reject := false
			hasSRTT := false
			if qp, ok := f.sess.(QualityProvider); ok {
				st := qp.LinkStats()
				if total := st.Acked + st.Lost; total >= r.cfg.MinQualitySamples {
					if float64(st.Lost)/float64(total) > r.cfg.RecoverLoss {
						reject = true
					}
				}
				if st.SRTT > 0 {
					hasSRTT = true
					if baseRTT > 0 && st.SRTT > r.recoverRTTThreshold(baseRTT) {
						reject = true
					}
				}
			}
			// 仅在会话未提供真实 1-RTT SRTT 时回退用建连耗时 f.rtt 比较，
			// 避免真实 DialQUIC（握手 + /auth 至少 2 RTT）永远大于 1.5*MinRTT 导致无法恢复。
			if !reject && !hasSRTT && baseRTT > 0 && f.rtt > r.recoverRTTThreshold(baseRTT) {
				reject = true
			}
			if reject {
				_ = f.sess.Close()
				r.mu.Lock()
				if f.epoch == r.netEpoch {
					r.probing = false
				}
				var cooldown time.Duration
				if !r.closed && f.epoch == r.netEpoch {
					cooldown = r.markQUICBrokenLocked()
				}
				r.mu.Unlock()
				if cooldown > 0 {
					slog.Warn(fmt.Sprintf("router: QUIC recovery probe rejected by hysteresis (rtt %v, cooldown %v)", f.rtt, cooldown))
				}
				return
			}
		}

		r.mu.Lock()
		if f.epoch == r.netEpoch {
			r.probing = false
		}

		if r.closed || f.epoch != r.netEpoch {
			r.mu.Unlock()
			_ = f.sess.Close()
			return
		}
		if r.quic != nil && r.quic != f.sess && !r.quic.Closed() {
			r.mu.Unlock()
			_ = f.sess.Close()
			return
		}
		// 先建后切、只切新流：不关闭 r.tcp，让在途 TCP 流继续自然完成。
		old := r.activateQUICLocked(f.sess, f.rtt)
		r.mu.Unlock()
		slog.Info(fmt.Sprintf("router: QUIC upgraded from background probe (rtt %v)", f.rtt))

		if old != nil {
			_ = old.Close()
		}
	}()
}

func (r *Router) promoteQUIC(q PathSession, rtt time.Duration) {
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		_ = q.Close()
		return
	}
	old := r.activateQUICLocked(q, rtt)
	r.mu.Unlock()
	if old != nil {
		_ = old.Close()
	}
}

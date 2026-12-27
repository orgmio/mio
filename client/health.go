package client

import (
	"fmt"
	"log/slog"
	"time"
)

// LinkStats 表示底层通道的真实丢包与 RTT 统计快照。
type LinkStats struct {
	Acked  uint64
	Lost   uint64
	SRTT   time.Duration
	MinRTT time.Duration
}

// QualityProvider 由支持实时链路质量采样的 PathSession 实现（如 QUICSession + cubo）。
type QualityProvider interface {
	LinkStats() LinkStats
}

func (r *Router) degradeRTTThreshold(base time.Duration) time.Duration {
	if base <= 0 {
		return 0
	}
	return max(time.Duration(float64(base)*r.cfg.DegradeRTTMult), base+50*time.Millisecond)
}

func (r *Router) recoverRTTThreshold(base time.Duration) time.Duration {
	if base <= 0 {
		return 0
	}
	return max(time.Duration(float64(base)*r.cfg.RecoverRTTMult), base+15*time.Millisecond)
}

// ReportQUICQuality 上报滑动窗口内的 QUIC 链路质量（用于软干扰检测与滞回防抖）。
func (r *Router) ReportQUICQuality(lossRate float64, rtt time.Duration) {
	r.reportQuality(nil, lossRate, rtt)
}

func (r *Router) reportQuality(q PathSession, lossRate float64, rtt time.Duration) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.cfg.Transport != "auto" || r.state != StateQUICActive || (q != nil && q != r.quic) {
		return
	}
	if rtt > 0 && (r.baselineRTT == 0 || rtt < r.baselineRTT) {
		r.baselineRTT = rtt
	}
	degraded := lossRate >= r.cfg.DegradeLoss
	if !degraded && r.baselineRTT > 0 && rtt >= r.degradeRTTThreshold(r.baselineRTT) {
		degraded = true
	}
	if degraded {
		r.badWindows++
		if r.badWindows >= r.cfg.DegradeWindows {
			if q := r.use; q != nil && q.PathSession == r.quic && q.refs > 0 {
				if r.draining == nil {
					r.draining = make(map[*quicUse]struct{})
				}
				r.draining[q] = struct{}{}
				r.quic = nil
			}
			cooldown := r.markQUICBrokenLocked()
			slog.Warn(fmt.Sprintf("router: QUIC soft-downgraded to TCP (loss %.1f%%, rtt %v, baseline %v, cooldown %v)", lossRate*100, rtt, r.baselineRTT, cooldown))
		}
		return
	}
	// 滞回区间内（RecoverLoss < lossRate < DegradeLoss 或 RTT 介于恢复与降级阈值间）保持计数不重置，防止边界抖动。
	rttHealthy := r.baselineRTT == 0 || rtt == 0 || rtt <= r.recoverRTTThreshold(r.baselineRTT)
	if lossRate <= r.cfg.RecoverLoss && rttHealthy {
		r.badWindows = 0
	}
}

func (r *Router) runHealthMonitor() {
	ticker := time.NewTicker(r.cfg.HealthInterval)
	defer ticker.Stop()

	var tracked PathSession
	var prev LinkStats
	for {
		select {
		case <-r.ctx.Done():
			return
		case <-ticker.C:
			r.mu.Lock()
			q := r.quic
			active := r.state == StateQUICActive && q != nil
			r.mu.Unlock()
			if !active {
				tracked = nil
				continue
			}
			if q.Closed() {
				r.clearClosedQUIC(q)
				tracked = nil
				continue
			}
			qp, ok := q.(QualityProvider)
			if !ok {
				continue
			}
			st := qp.LinkStats()
			r.sampleLink(q, st, prev, q != tracked)
			tracked, prev = q, st
		}
	}
}

func (r *Router) sampleLink(q PathSession, st, prev LinkStats, first bool) {
	r.mu.Lock()
	if r.closed || r.state != StateQUICActive || q != r.quic {
		r.mu.Unlock()
		return
	}
	if st.MinRTT > 0 && (r.baselineRTT == 0 || st.MinRTT < r.baselineRTT) {
		r.baselineRTT = st.MinRTT
	}
	base := r.baselineRTT
	r.mu.Unlock()

	if first || st.Acked < prev.Acked || st.Lost < prev.Lost {
		return
	}
	acked, lost := st.Acked-prev.Acked, st.Lost-prev.Lost
	// 只有新确认才提供新的 RTT 样本，不能用同一次尖峰重复触发降级。
	if acked == 0 {
		st.SRTT = 0
	}
	if total := acked + lost; total >= r.cfg.MinQualitySamples && total > 0 {
		r.reportQuality(q, float64(lost)/float64(total), st.SRTT)
	} else if base > 0 && st.SRTT >= r.degradeRTTThreshold(base) {
		r.reportQuality(q, 0, st.SRTT)
	}
}

func (r *Router) recordStreamSample(q PathSession, failed bool, rtt time.Duration) {
	r.mu.Lock()
	if r.state != StateQUICActive || q != r.quic {
		r.mu.Unlock()
		return
	}
	r.winTotal++
	if failed {
		r.winFailed++
	} else if rtt > 0 {
		r.winRTTSum += rtt
		r.winRTTCount++
	}
	if r.winTotal < r.cfg.WindowSize {
		r.mu.Unlock()
		return
	}
	lossRate := float64(r.winFailed) / float64(r.winTotal)
	var avgRTT time.Duration
	if r.winRTTCount > 0 {
		avgRTT = r.winRTTSum / time.Duration(r.winRTTCount)
	}
	r.winTotal = 0
	r.winFailed = 0
	r.winRTTSum = 0
	r.winRTTCount = 0
	r.mu.Unlock()

	r.reportQuality(q, lossRate, avgRTT)
}

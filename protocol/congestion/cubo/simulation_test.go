package cubo

import (
	"testing"
	"time"

	"github.com/apernet/quic-go/congestion"
	"github.com/apernet/quic-go/monotime"
)

func TestSenderRecoversAfterCapacityDip(t *testing.T) {
	for _, tc := range []struct {
		name       string
		queueLimit time.Duration
		lossUntil  time.Duration
	}{
		{"persistent", 0, 7 * time.Second},
		{"finite_queue", 20 * time.Millisecond, 7 * time.Second},
		{"burst", 0, 800 * time.Millisecond},
	} {
		t.Run(tc.name, func(t *testing.T) {
			simulateCapacityDip(t, tc.queueLimit, tc.lossUntil, 50*time.Millisecond, 12*time.Millisecond, 8, 50, 310, 0)
		})
	}
}

func TestLossyWANRecovery(t *testing.T) {
	simulateCapacityDip(t, 0, 7*time.Second, 120*time.Millisecond, 45*time.Millisecond, 4, 20, 310, 0)
}

func TestWANRecoveryAfterDelayShift(t *testing.T) {
	// A persistent 10% increase in path delay overlaps 0.5% independent loss.
	for _, capacity := range []uint64{300, 50} {
		simulateCapacityDip(t, 0, 7*time.Second, 100*time.Millisecond, 10*time.Millisecond, 1, 200, capacity, 580*time.Millisecond)
	}
}

func simulateCapacityDip(t *testing.T, queueLimit, lossUntil, rtt, ackDelay time.Duration, delayEvery, lossEvery congestion.PacketNumber, capMbps uint64, delayStart time.Duration) {
	const mss = 1250
	var (
		capBps = capMbps * 125_000
		lowBps = capBps * 56 / 310
		midBps = capBps * 130 / 310
	)
	s := NewSender(mss)
	now := monotime.Now()
	var nextPN congestion.PacketNumber
	type inflightPkt struct {
		pn      congestion.PacketNumber
		deliver monotime.Time
		lost    bool
	}
	var pipe []inflightPkt
	var inFlight congestion.ByteCount
	var freeAt monotime.Time

	var finalBytes uint64
	var peakQueue time.Duration
	var overflow, sent int
	measureStart := now.Add(5 * time.Second)
	simEnd := now.Add(7 * time.Second)

	for now.Before(simEnd) {
		now = now.Add(time.Millisecond)
		elapsed := now.Sub(measureStart.Add(-5 * time.Second))

		// Scale the original 310 → 130 → 56 Mbps dip to the test capacity.
		linkCap := uint64(capBps)
		if elapsed >= 400*time.Millisecond && elapsed < 600*time.Millisecond {
			linkCap = midBps
		} else if elapsed >= 600*time.Millisecond && elapsed < 900*time.Millisecond {
			linkCap = lowBps
		}

		// Deliver ACKs/losses that arrived by `now`.
		var acked []congestion.AckedPacketInfo
		var lost []congestion.LostPacketInfo
		remaining := pipe[:0]
		prior := inFlight
		for _, p := range pipe {
			if !p.deliver.After(now) {
				inFlight -= mss
				if p.lost {
					lost = append(lost, congestion.LostPacketInfo{PacketNumber: p.pn, BytesLost: mss})
				} else {
					acked = append(acked, congestion.AckedPacketInfo{PacketNumber: p.pn, BytesAcked: mss, ReceivedTime: now})
					if !now.Before(measureStart) {
						finalBytes += mss
					}
				}
			} else {
				remaining = append(remaining, p)
			}
		}
		pipe = remaining
		if len(acked) > 0 || len(lost) > 0 {
			s.OnCongestionEventEx(prior, now, acked, lost)
		}

		// Send as many packets as CanSend + HasPacingBudget allow.
		for s.CanSend(inFlight) && s.HasPacingBudget(now) {
			pn := nextPN
			nextPN++
			inFlight += mss
			// quic-go passes bytesInFlight AFTER adding packet size.
			s.OnPacketSent(now, inFlight, pn, mss, true)

			// Deterministic link loss, independent of queue overflow.
			drop := elapsed >= 580*time.Millisecond && elapsed < lossUntil && pn%lossEvery == 0
			txDur := time.Duration(uint64(mss) * uint64(time.Second) / linkCap)
			if freeAt.Before(now) {
				freeAt = now
			}
			full := queueLimit > 0 && freeAt.Sub(now)+txDur > queueLimit
			if full {
				drop = true
			} else {
				freeAt = freeAt.Add(txDur)
			}
			if !now.Before(measureStart) {
				sent++
				if full {
					overflow++
				}
				peakQueue = max(peakQueue, freeAt.Sub(now))
			}
			jitter := time.Duration(0)
			if pn%delayEvery == 0 && elapsed >= delayStart {
				jitter = ackDelay
			}
			pipe = append(pipe, inflightPkt{pn: pn, deliver: freeAt.Add(rtt + jitter), lost: drop})
		}
	}

	gotMbps := float64(finalBytes) / 2.0 / 125_000.0
	t.Logf("throughput %.1f Mbps, peak queue %v, overflow %d/%d", gotMbps, peakQueue, overflow, sent)
	if peakQueue > rtt {
		t.Errorf("steady-state bottleneck queue exceeded one RTT: %v", peakQueue)
	}
	if overflow*100 > sent*5 {
		t.Errorf("excess queue drops: %d/%d", overflow, sent)
	}
	if gotMbps < float64(capMbps)*270/310 {
		t.Fatalf("throughput stayed depressed at %.1f Mbps instead of saturating %d Mbps", gotMbps, capMbps)
	}
}

func TestStableCapacity(t *testing.T) {
	for _, capacity := range []uint64{50, 450} {
		p := defaultParams()
		var c coreState
		const mss = 1250
		const rtt = 20_000
		capBps := capacity * 125_000
		pacing := c.init(&p, usecPerSec, 0, rtt, 32, mss, 0)
		in := ackIn{
			nowUs: usecPerSec, srttUs: rtt, rsRTTUs: rtt, rsIntervalUs: rtt,
			mss: mss, cwnd: 32, cwndClamp: 1_000_000, ssthresh: infiniteSsthresh,
		}
		var total uint64
		for round := range 200 {
			in.nowUs += rtt
			in.priorDelivered = in.delivered
			delivery := min(pacing, capBps, uint64(in.cwnd)*mss*usecPerSec/rtt)
			pkts := uint32(delivery * rtt / usecPerSec / mss)
			in.ackedSacked, in.rsDelivered = pkts, pkts
			in.rsDeliveredBytes = uint64(pkts) * mss
			in.delivered += pkts
			in.packetsInFlight = pkts
			in.isCwndLimited = true
			in.currentPacingRate = pacing
			var out ackOut
			c.onAck(&p, &in, &out)
			in.cwnd, pacing = out.cwnd, out.pacingRate
			if round >= 150 {
				total += delivery
			}
		}
		got := float64(total) / 50 / 125_000
		t.Logf("capacity %d Mbps: delivered %.1f Mbps, phase %d", capacity, got, c.phase)
		if got < float64(capacity)*0.9 {
			t.Fatalf("capacity %d Mbps: delivered only %.1f Mbps", capacity, got)
		}
	}
}

package main

import (
	"context"
	"log/slog"
	"sync/atomic"
	"time"
)

// fanoutMetrics collects runtime metrics for cross-instance event fanout via
// Redis Pub/Sub: atomic counters + a periodic log line (counters are swapped
// to zero each period).
type fanoutMetrics struct {
	PubOK   atomic.Int64 // BroadcastEvent publishes succeeded
	PubFail atomic.Int64 // BroadcastEvent publishes failed

	RecvTotal     atomic.Int64 // messages received from other instances
	UnmarshalFail atomic.Int64 // envelope unmarshal failures

	DropQueueFull atomic.Int64 // dropped: inject queue full
	DropExpired   atomic.Int64 // dropped: exceeded TTL while queued
	DropTimeout   atomic.Int64 // dropped: timed out waiting for downstream
	Delivered     atomic.Int64 // successfully injected into relayer

	// Stream transport. XAdd* mirror PubOK/PubFail for the stream leg;
	// Resume* count reconnect-and-resume cycles of the stream reader.
	XAddOK          atomic.Int64 // stream publishes succeeded
	XAddFail        atomic.Int64 // stream publishes failed
	ResumeCount     atomic.Int64 // reader reconnects that resumed from lastID
	ResumeRecovered atomic.Int64 // entries read in the first batch after a resume
	ResumeTruncated atomic.Int64 // resumes where lastID had been trimmed away (gap!)

	// Fanout latency: remote publish -> local injection complete. Depends on
	// the envelope ts_us field; messages from older instances lack it and are
	// not counted.
	LatCount atomic.Int64 // deliveries with a latency sample
	LatSumUS atomic.Int64 // total latency (microseconds)
	LatMaxUS atomic.Int64 // max single-message latency in the period (microseconds)
}

// observeLatency records one fanout latency sample in microseconds.
// Negative values from clock skew are clamped to zero.
func (m *fanoutMetrics) observeLatency(us int64) {
	if us < 0 {
		us = 0
	}
	m.LatCount.Add(1)
	m.LatSumUS.Add(us)
	for {
		cur := m.LatMaxUS.Load()
		if us <= cur || m.LatMaxUS.CompareAndSwap(cur, us) {
			return
		}
	}
}

const fanoutLogEvery = 30 * time.Second

// runLogger periodically logs one snapshot line. Counters are swapped to zero,
// so logged values are deltas over the past period.
func (m *fanoutMetrics) runLogger(ctx context.Context) {
	ticker := time.NewTicker(fanoutLogEvery)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			m.logSnapshot()
		}
	}
}

// logSnapshot swaps the counters to zero and logs them: nothing when every
// counter is zero (idle), WARN when publishes failed, messages were
// malformed, events were dropped or the stream window was trimmed past the
// cursor, INFO otherwise. It returns the level and whether a line was written.
func (m *fanoutMetrics) logSnapshot() (slog.Level, bool) {
	cnt := m.LatCount.Swap(0)
	sumUS := m.LatSumUS.Swap(0)
	maxUS := m.LatMaxUS.Swap(0)
	var avgUS int64
	if cnt > 0 {
		avgUS = sumUS / cnt
	}
	v := []struct {
		key  string
		n    int64
		warn bool
	}{
		{"pub_ok", m.PubOK.Swap(0), false},
		{"pub_fail", m.PubFail.Swap(0), true},
		{"recv", m.RecvTotal.Swap(0), false},
		{"unmarshal_fail", m.UnmarshalFail.Swap(0), true},
		{"delivered", m.Delivered.Swap(0), false},
		{"drop_queue_full", m.DropQueueFull.Swap(0), true},
		{"drop_expired", m.DropExpired.Swap(0), true},
		{"drop_timeout", m.DropTimeout.Swap(0), true},
		{"xadd_ok", m.XAddOK.Swap(0), false},
		{"xadd_fail", m.XAddFail.Swap(0), true},
		{"resume", m.ResumeCount.Swap(0), false},
		{"resume_recovered", m.ResumeRecovered.Swap(0), false},
		{"resume_truncated", m.ResumeTruncated.Swap(0), true},
	}
	idle := cnt == 0
	level := slog.LevelInfo
	attrs := make([]any, 0, 2*len(v)+4)
	for _, c := range v {
		if c.n != 0 {
			idle = false
			if c.warn {
				level = slog.LevelWarn
			}
		}
		attrs = append(attrs, c.key, c.n)
	}
	if idle {
		return 0, false
	}
	attrs = append(attrs, "lat_us_avg", avgUS, "lat_us_max", maxUS)
	slog.Log(context.Background(), level, "[fanout-metrics]", attrs...)
	return level, true
}

// Cross-instance fanout over a Redis Stream: the stream entry ID is the
// global position that Pub/Sub never had, enabling resume-after-reconnect.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strconv"
	"strings"
	"time"

	"github.com/redis/go-redis/v9"
)

type fanoutMode int

const (
	fanoutPubSub  fanoutMode = iota // publish+subscribe via Pub/Sub (legacy, default)
	fanoutDual                      // publish to BOTH, still read via Pub/Sub
	fanoutMigrate                   // publish to BOTH, read from the stream only
	fanoutStream                    // publish to the stream only, read from the stream
)

// Rollout is pubsub -> dual -> migrate -> stream: adjacent modes are safe to
// mix during a rolling deploy (publishers go dual before any reader leaves
// Pub/Sub, and no publisher drops the Pub/Sub leg before all readers are on
// the stream).

// parseFanoutMode maps NOSTR_RELAY_FANOUT_MODE to a mode. Empty means pubsub;
// anything else unknown is a startup error (a silent fallback would strand the
// instance on the wrong transport).
func parseFanoutMode(v string) (fanoutMode, error) {
	switch v {
	case "", "pubsub":
		return fanoutPubSub, nil
	case "dual":
		return fanoutDual, nil
	case "migrate":
		return fanoutMigrate, nil
	case "stream":
		return fanoutStream, nil
	default:
		return 0, fmt.Errorf("invalid NOSTR_RELAY_FANOUT_MODE %q (want pubsub|dual|migrate|stream)", v)
	}
}

// publishStream appends one already-marshaled envelope to the broadcast
// stream. MAXLEN~ is the replay window (the stream on the shared Redis must
// never grow without bound).
func (r *Relay) publishStream(payload []byte) {
	to := r.redisOpTimeout
	if to <= 0 {
		to = 5 * time.Second
	}
	ctx, cancel := context.WithTimeout(context.Background(), to)
	defer cancel()
	err := r.redisClient.XAdd(ctx, &redis.XAddArgs{
		Stream: r.streamName,
		MaxLen: r.streamMaxLen,
		Approx: true,
		Values: map[string]any{"env": payload},
	}).Err()
	if err != nil {
		r.fanout.XAddFail.Add(1)
		logPublishFailure(&xaddFailStreak, "stream publish failed", "", err)
		return
	}
	r.fanout.XAddOK.Add(1)
	xaddFailStreak.succeed()
}

// Publish failures (Redis down) are counted in fanoutMetrics; the log lines
// are one per 30 s with the number suppressed, WARN at first and ERROR once
// the failures have lasted 5 minutes without a success in between.
var (
	pubFailStreak  = failStreak{limiter: logLimiter{every: 30 * time.Second}, escalateAfter: 5 * time.Minute}
	xaddFailStreak = failStreak{limiter: logLimiter{every: 30 * time.Second}, escalateAfter: 5 * time.Minute}
)

func logPublishFailure(f *failStreak, msg, eventID string, err error) {
	ok, level, suppressed, runFor := f.fail(time.Now())
	if !ok {
		return
	}
	attrs := []any{"error", errText(err), "suppressed", suppressed, "failing_for_s", int64(runFor / time.Second)}
	if eventID != "" {
		attrs = append(attrs, "event_id", eventID)
	}
	slog.Log(context.Background(), level, msg, attrs...)
}

// Malformed messages from the fan-out channel: one line per 30 s with the
// number suppressed (also counted as unmarshal_fail in fanoutMetrics).
var fanoutBadMessageLimiter = logLimiter{every: 30 * time.Second}

// ingestEnvelope is the shared receive path of both transports: unmarshal,
// drop our own publishes, count, enqueue with the TTL clock. Exactly the
// former Pub/Sub goroutine body, so legacy behavior is byte-identical.
func (r *Relay) ingestEnvelope(payload []byte) {
	var env redisEventEnvelope
	if err := json.Unmarshal(payload, &env); err != nil {
		r.fanout.UnmarshalFail.Add(1)
		if ok, suppressed := fanoutBadMessageLimiter.allow(time.Now()); ok {
			slog.Warn("redis message unmarshal failed", "error", err.Error(), "bytes", len(payload), "suppressed", suppressed)
		}
		return
	}
	if env.Instance == r.instanceID {
		return // ignore our own publishes
	}
	r.fanout.RecvTotal.Add(1)
	if r.injectQueue != nil {
		ie := injectedEvent{evt: env.Event, enqueuedAt: time.Now(), publishedUS: env.TsUS}
		select {
		case r.injectQueue <- ie:
			// enqueued
		default:
			// queue full: drop newest to avoid backpressure to redis;
			// counted (drop_queue_full) and reported by the fanout metrics line
			r.fanout.DropQueueFull.Add(1)
		}
	}
}

const (
	streamBackoffMin = 200 * time.Millisecond
	streamBackoffMax = 5 * time.Second
	streamReadBlock  = 2 * time.Second
	streamReadCount  = 256
)

// runStreamReader is the per-instance broadcast consumer: plain XREAD (no
// consumer group — broadcast semantics), cursor in memory only. It returns
// when ctx ends and NEVER disables itself on Redis errors (the silent
// shutdown of the Pub/Sub path does not happen here).
func (r *Relay) runStreamReader(ctx context.Context) {
	if r.lastStreamID == "" {
		// Resolve "start at the tail" to a CONCRETE entry id up front: a
		// literal "$" cursor re-snapshots the tail on every reconnect,
		// silently dropping anything published while the reader was away
		// (and the classic XREAD-$ gap between calls). New instances still
		// replay nothing — the resolved id IS the current tail.
		r.lastStreamID = r.resolveTailID(ctx)
		if ctx.Err() != nil {
			return
		}
	}
	backoff := streamBackoffMin
	resuming := false
	for ctx.Err() == nil {
		res, err := r.redisClient.XRead(ctx, &redis.XReadArgs{
			Streams: []string{r.streamName, r.lastStreamID},
			Count:   streamReadCount,
			Block:   streamReadBlock,
		}).Result()
		switch {
		case err == nil:
			recovered := 0
			for _, s := range res {
				for _, m := range s.Messages {
					if ctx.Err() != nil {
						return
					}
					if v, ok := m.Values["env"].(string); ok {
						func() {
							defer recoverAndLog("redis stream receive")
							r.ingestEnvelope([]byte(v))
						}()
					} else {
						r.fanout.UnmarshalFail.Add(1)
						if ok, suppressed := fanoutBadMessageLimiter.allow(time.Now()); ok {
							slog.Warn("stream entry missing env field", "id", m.ID, "suppressed", suppressed)
						}
					}
					r.lastStreamID = m.ID
					recovered++
				}
			}
			if resuming {
				r.fanout.ResumeRecovered.Add(int64(recovered))
				resuming = false
			}
			backoff = streamBackoffMin
		case errors.Is(err, redis.Nil):
			// Empty block window, not an error. Deliberately does NOT clear
			// `resuming`: ResumeRecovered counts the first NON-EMPTY batch
			// after an outage, so an idle gap in between must not zero it.
			backoff = streamBackoffMin
		case ctx.Err() != nil:
			return
		default:
			slog.Warn("stream read failed; will resume", "error", errText(err), "backoff", backoff.String())
			select {
			case <-ctx.Done():
				return
			case <-time.After(backoff):
			}
			backoff = min(backoff*2, streamBackoffMax)
			r.prepareResume(ctx)
			resuming = true
		}
	}
}

// prepareResume checks whether the cursor survived the outage: if the oldest
// entry is now newer than lastStreamID, the window was trimmed past us and
// the gap is unrecoverable (counted, read restarts from the oldest entry).
func (r *Relay) prepareResume(ctx context.Context) {
	oldest, err := r.redisClient.XRangeN(ctx, r.streamName, "-", "+", 1).Result()
	if err != nil || len(oldest) == 0 {
		return // can't tell (or empty stream); XREAD from lastID is still safe
	}
	if streamIDLess(r.lastStreamID, oldest[0].ID) {
		r.fanout.ResumeTruncated.Add(1)
		slog.Warn("stream resume gap: window trimmed past cursor", "cursor", r.lastStreamID, "oldest", oldest[0].ID)
		r.lastStreamID = "0"
		return
	}
	r.fanout.ResumeCount.Add(1)
}

// streamIDLess compares two stream entry IDs ("ms-seq") numerically.
func streamIDLess(a, b string) bool {
	ams, aseq := splitStreamID(a)
	bms, bseq := splitStreamID(b)
	if ams != bms {
		return ams < bms
	}
	return aseq < bseq
}

func splitStreamID(id string) (ms, seq uint64) {
	dash := strings.IndexByte(id, '-')
	if dash < 0 {
		ms, _ = strconv.ParseUint(id, 10, 64)
		return ms, 0
	}
	ms, _ = strconv.ParseUint(id[:dash], 10, 64)
	seq, _ = strconv.ParseUint(id[dash+1:], 10, 64)
	return ms, seq
}

// resolveTailID returns the id of the stream's current last entry ("0" for
// an empty stream, so everything that ever arrives is delivered). It retries
// until Redis answers or ctx ends — the reader never gives up on startup
// either.
func (r *Relay) resolveTailID(ctx context.Context) string {
	backoff := streamBackoffMin
	for ctx.Err() == nil {
		tail, err := r.redisClient.XRevRangeN(ctx, r.streamName, "+", "-", 1).Result()
		if err == nil {
			if len(tail) == 0 {
				return "0"
			}
			return tail[0].ID
		}
		slog.Warn("resolve stream tail failed (retrying)", "error", errText(err), "backoff", backoff.String())
		select {
		case <-ctx.Done():
		case <-time.After(backoff):
		}
		backoff = min(backoff*2, streamBackoffMax)
	}
	return "0"
}

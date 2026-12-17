package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/url"
	"os"
	"regexp"
	"runtime/debug"
	"sort"
	"strings"
	"sync"
	"time"
)

// Logging of the relay.
//
// One JSON handler on stderr, wrapped by traceIDHandler (trace ids and the
// parsed client version as fields). The level comes from LOG_LEVEL (debug,
// info, warn, error; default info), read at the start of main. Per-request
// lines are DEBUG; per-request policy decisions are also counted and written
// once a minute as one INFO line (policy_stats). Client errors are DEBUG or
// INFO, server faults ERROR, logged once where they are handled. Never
// logged: full pubkeys (logmask), client IPs, keys, signatures, DSNs with
// credentials, event content.

// logLevel is the level of the default handler; LOG_LEVEL sets it.
var logLevel = new(slog.LevelVar) // zero value: INFO

func init() {
	base := slog.NewJSONHandler(os.Stderr, &slog.HandlerOptions{Level: logLevel})
	slog.SetDefault(slog.New(traceIDHandler{handler: base}))
}

// parseLogLevel reads a LOG_LEVEL value; empty means info.
func parseLogLevel(v string) (slog.Level, error) {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "", "info":
		return slog.LevelInfo, nil
	case "debug":
		return slog.LevelDebug, nil
	case "warn", "warning":
		return slog.LevelWarn, nil
	case "error":
		return slog.LevelError, nil
	}
	return slog.LevelInfo, fmt.Errorf("LOG_LEVEL must be debug, info, warn or error")
}

// applyLogLevel sets the level from a LOG_LEVEL value; an invalid value keeps
// info and is reported.
func applyLogLevel(v string) {
	level, err := parseLogLevel(v)
	logLevel.Set(level)
	if err != nil {
		slog.Warn("invalid LOG_LEVEL, using info", "value", v)
	}
}

// exit is os.Exit; tests replace it.
var exit = os.Exit

// fatal logs a start-up failure at ERROR and exits with status 1.
func fatal(msg string, args ...any) {
	slog.Error(msg, args...)
	exit(1)
}

// errText is the log form of an error: the address of a *net.OpError (e.g.
// "dial tcp 10.0.0.5:6379") and the URL of a *url.Error (which can carry
// credentials) are removed; the rest of the message is kept.
func errText(err error) string {
	if err == nil {
		return ""
	}
	s := err.Error()
	var ue *url.Error
	if errors.As(err, &ue) {
		inner := ""
		if ue.Err != nil {
			inner = ": " + errText(ue.Err)
		}
		s = strings.ReplaceAll(s, ue.Error(), ue.Op+" <url>"+inner)
	}
	var ne *net.OpError
	if errors.As(err, &ne) {
		inner := ""
		if ne.Err != nil {
			inner = ": " + ne.Err.Error()
		}
		s = strings.ReplaceAll(s, ne.Error(), ne.Op+inner)
	}
	return scrubText(s)
}

// Patterns removed from error text by scrubText: the user:password@ part of
// URLs, keyword/value DSN pairs that name a host, user, database or secret,
// and IP addresses (with an optional port).
var (
	urlUserinfoRe = regexp.MustCompile(`([a-zA-Z][a-zA-Z0-9+.-]*://)[^/@\s]*@`)
	dsnPairRe     = regexp.MustCompile(`(?i)\b(user|password|passfile|sslpassword|host|hostaddr|dbname)=('[^']*'|"[^"]*"|[^\s'"]+)`)
	ipv6Re        = regexp.MustCompile(`\[[0-9a-fA-F:.%]+\](:\d+)?`)
	ipv4Re        = regexp.MustCompile(`\b\d{1,3}(\.\d{1,3}){3}(:\d+)?\b`)
)

// scrubText removes credentials, connection parameters and addresses from
// the text of a driver error (database, Redis, HTTP).
func scrubText(s string) string {
	s = urlUserinfoRe.ReplaceAllString(s, "$1")
	s = dsnPairRe.ReplaceAllString(s, "$1=<redacted>")
	s = ipv6Re.ReplaceAllString(s, "<addr>")
	s = ipv4Re.ReplaceAllString(s, "<addr>")
	return s
}

// ctxErrLevel is the level of an error caused by a context: the client went
// away (Canceled) is DEBUG, a timeout WARN; anything else def.
func ctxErrLevel(err error, def slog.Level) slog.Level {
	switch {
	case errors.Is(err, context.Canceled):
		return slog.LevelDebug
	case errors.Is(err, context.DeadlineExceeded):
		return slog.LevelWarn
	}
	return def
}

// logLimiter lets one line through per interval and counts the rest.
type logLimiter struct {
	every time.Duration

	mu         sync.Mutex
	last       time.Time
	suppressed int64
}

// allow reports whether a line may be written now; suppressed is the number
// of lines dropped since the last one written.
func (l *logLimiter) allow(now time.Time) (ok bool, suppressed int64) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if !l.last.IsZero() && now.Sub(l.last) < l.every {
		l.suppressed++
		return false, 0
	}
	l.last = now
	suppressed, l.suppressed = l.suppressed, 0
	return true, suppressed
}

// keyedLogLimiter is a logLimiter per key (e.g. per rule and masked pubkey).
// At most maxKeys keys are tracked; when full, the map starts over.
type keyedLogLimiter struct {
	every   time.Duration
	maxKeys int

	mu   sync.Mutex
	keys map[string]*keyedEntry
}

type keyedEntry struct {
	last       time.Time
	suppressed int64
}

func (l *keyedLogLimiter) allow(key string, now time.Time) (ok bool, suppressed int64) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.keys == nil || len(l.keys) >= l.maxKeys {
		l.keys = make(map[string]*keyedEntry)
	}
	e := l.keys[key]
	if e == nil {
		l.keys[key] = &keyedEntry{last: now}
		return true, 0
	}
	if now.Sub(e.last) < l.every {
		e.suppressed++
		return false, 0
	}
	e.last = now
	suppressed, e.suppressed = e.suppressed, 0
	return true, suppressed
}

// failStreak tracks a run of failures of one dependency (Redis publish):
// the first line of a run is WARN, lines are rate-limited, and once the run
// has lasted escalateAfter the lines are ERROR.
type failStreak struct {
	limiter       logLimiter
	escalateAfter time.Duration

	mu    sync.Mutex
	since time.Time // start of the current run (zero: no run)
}

// fail records a failure; ok tells whether to write a line now, at level.
func (f *failStreak) fail(now time.Time) (ok bool, level slog.Level, suppressed int64, runFor time.Duration) {
	f.mu.Lock()
	if f.since.IsZero() {
		f.since = now
	}
	runFor = now.Sub(f.since)
	f.mu.Unlock()
	ok, suppressed = f.limiter.allow(now)
	level = slog.LevelWarn
	if runFor >= f.escalateAfter {
		level = slog.LevelError
	}
	return ok, level, suppressed, runFor
}

// succeed ends the current run.
func (f *failStreak) succeed() {
	f.mu.Lock()
	f.since = time.Time{}
	f.mu.Unlock()
}

// eventCounts aggregates per-request decisions (policy hits, refusals) so
// that they are written as one line per interval instead of one per request.
// Keys must come from a bounded set (rule and action names, never pubkeys or
// ids).
type eventCounts struct {
	msg string
	// warnAt: the line is WARN when a key matching warnKey reached this
	// count in the interval (0: always INFO).
	warnAt  int64
	warnKey func(key string) bool

	mu     sync.Mutex
	counts map[string]int64
}

func (c *eventCounts) add(key string) {
	c.mu.Lock()
	if c.counts == nil {
		c.counts = make(map[string]int64)
	}
	c.counts[key]++
	c.mu.Unlock()
}

// flush writes and resets the counts; nothing is written when there are none.
func (c *eventCounts) flush(interval time.Duration) {
	c.mu.Lock()
	counts := c.counts
	c.counts = nil
	c.mu.Unlock()
	if len(counts) == 0 {
		return
	}
	level := slog.LevelInfo
	keys := make([]string, 0, len(counts))
	for k, n := range counts {
		keys = append(keys, k)
		if c.warnAt > 0 && n >= c.warnAt && (c.warnKey == nil || c.warnKey(k)) {
			level = slog.LevelWarn
		}
	}
	sort.Strings(keys)
	attrs := make([]any, 0, 2*len(keys)+2)
	attrs = append(attrs, "interval_s", int64(interval/time.Second))
	for _, k := range keys {
		attrs = append(attrs, k, counts[k])
	}
	slog.Log(context.Background(), level, c.msg, attrs...)
}

// policyStatsWarnAt: a refusal rule that refused this many requests in one
// interval makes the policy_stats line WARN.
const policyStatsWarnAt = 600

// policyStats counts the per-request decisions of the query policy, the
// scope rule, the exposure rewrite, the blocklist and the channel send
// permission (keys "<area>.<action>.<rule>").
var policyStats = &eventCounts{
	msg:    "policy_stats",
	warnAt: policyStatsWarnAt,
	warnKey: func(k string) bool {
		for _, part := range strings.Split(k, ".") {
			if part == "reject" || part == "block" {
				return true
			}
		}
		return false
	},
}

const logStatsEvery = time.Minute

var logStatsOnce sync.Once

// startLogStats writes the aggregated counters once a minute.
func startLogStats() {
	logStatsOnce.Do(func() {
		go func() {
			t := time.NewTicker(logStatsEvery)
			defer t.Stop()
			for range t.C {
				policyStats.flush(logStatsEvery)
			}
		}()
	})
}

// recoverAndLog is deferred in background goroutines: a panic is logged at
// ERROR with the stack and does not end the process (the current unit of
// work is abandoned).
func recoverAndLog(where string) {
	if v := recover(); v != nil {
		slog.Error("panic recovered", "where", where, "panic", fmt.Sprint(v), "stack", string(debug.Stack()))
	}
}

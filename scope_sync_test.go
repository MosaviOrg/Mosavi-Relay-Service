package main

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nbd-wtf/go-nostr"
)

// gatedScopeSource blocks every Load until release is closed (nil = never
// blocks) and counts loads atomically (loads run in background goroutines).
type gatedScopeSource struct {
	release chan struct{}
	sets    map[string]map[string]struct{}
	err     error
	loads   atomic.Int32
}

func (g *gatedScopeSource) Load(_ context.Context, pubkey string) (map[string]struct{}, error) {
	g.loads.Add(1)
	if g.release != nil {
		<-g.release
	}
	if g.err != nil {
		return nil, g.err
	}
	set := map[string]struct{}{pubkey: {}}
	for v := range g.sets[pubkey] {
		set[v] = struct{}{}
	}
	return set, nil
}

// captureLogs redirects slog to a buffer for the duration of the test.
func captureLogs(t *testing.T) *syncBuffer {
	t.Helper()
	buf := &syncBuffer{}
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(buf, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() { slog.SetDefault(prev) })
	resetLogLimiters()
	return buf
}

type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

func newSyncWaitRelay(src scopeSource, wait time.Duration) (*Relay, *scopeCache) {
	c := newScopeCache(src, 5*time.Minute, 10*time.Second) // background loads, as in production
	c.syncWait = wait
	r := newTestRelay(policyModeEnforce, 0, 500)
	r.policy.scope = &scopeRule{mode: policyModeEnforce, cache: c}
	return r, c
}

var (
	syncBadReq  = nostr.Filters{{Kinds: []int{4}, Authors: []string{testStrange}, Tags: nostr.TagMap{"p": {testFriend}}}}
	syncGoodReq = nostr.Filters{{Kinds: []int{1059}, Tags: nostr.TagMap{"p": {testPubkey, testGen}}}}
)

func waitLoaded(t *testing.T, c *scopeCache, pubkey string) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		c.mu.Lock()
		_, ok := c.entries[pubkey]
		c.mu.Unlock()
		if ok {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("set for %s never loaded", pubkey)
}

// Off (the default): identical to the current relay. The first request of an
// unknown pubkey is not judged, does not wait for the load and logs nothing new.
func TestScopeSyncWaitOffKeepsAsyncBehaviour(t *testing.T) {
	logs := captureLogs(t)
	src := &gatedScopeSource{release: make(chan struct{}), sets: map[string]map[string]struct{}{}}
	r, c := newSyncWaitRelay(src, 0)

	start := time.Now()
	if ok, _ := r.AcceptReqWithReason(policyCtx("ws", testPubkey), "s", syncBadReq, ""); !ok {
		t.Fatalf("off: first request must pass while the set loads")
	}
	if d := time.Since(start); d > 200*time.Millisecond {
		t.Fatalf("off: request waited %v for the load", d)
	}
	if strings.Contains(logs.String(), "scope_wait") {
		t.Fatalf("off: unexpected scope_wait log: %s", logs.String())
	}
	close(src.release)
	waitLoaded(t, c, testPubkey)
	if ok, _ := r.AcceptReqWithReason(policyCtx("ws", testPubkey), "s", syncBadReq, ""); ok {
		t.Fatalf("off: second request must be judged once the set is loaded")
	}
}

// On: the very first request of a new pubkey is judged.
func TestScopeSyncWaitJudgesFirstRequest(t *testing.T) {
	logs := captureLogs(t)
	src := &gatedScopeSource{sets: map[string]map[string]struct{}{testPubkey: {testGen: {}}}}
	r, _ := newSyncWaitRelay(src, time.Second)

	ok, reason := r.AcceptReqWithReason(policyCtx("http", testPubkey), "s", syncBadReq, "")
	if ok || reason != policyReasonScope {
		t.Fatalf("on: first request must be rejected (ok=%v reason=%q)", ok, reason)
	}
	out := logs.String()
	for _, want := range []string{"scope_wait=waited", "path=http", "scope_load_ms="} {
		if !strings.Contains(out, want) {
			t.Fatalf("on: log lacks %q: %s", want, out)
		}
	}
	// a legitimate first request of another new pubkey is accepted
	if ok, _ := r.AcceptReqWithReason(policyCtx("ws", testFriend), "s",
		nostr.Filters{{Kinds: []int{1059}, Tags: nostr.TagMap{"p": {testFriend}}}}, ""); !ok {
		t.Fatalf("on: legitimate first request rejected")
	}
	if ok, _ := r.AcceptReqWithReason(policyCtx("ws", testPubkey), "s", syncGoodReq, ""); !ok {
		t.Fatalf("on: in-scope request rejected")
	}
	if n := src.loads.Load(); n != 2 {
		t.Fatalf("loads = %d, want 2 (one per pubkey)", n)
	}
}

// On, load slower than the limit: fail open, log timeout, and the load keeps
// running so the next request is judged.
func TestScopeSyncWaitTimeoutFailsOpen(t *testing.T) {
	logs := captureLogs(t)
	src := &gatedScopeSource{release: make(chan struct{}), sets: map[string]map[string]struct{}{}}
	r, c := newSyncWaitRelay(src, 50*time.Millisecond)

	start := time.Now()
	if ok, _ := r.AcceptReqWithReason(policyCtx("ws", testPubkey), "s", syncBadReq, ""); !ok {
		t.Fatalf("timeout must fail open")
	}
	if d := time.Since(start); d < 50*time.Millisecond || d > time.Second {
		t.Fatalf("waited %v, want about 50ms", d)
	}
	out := logs.String()
	if !strings.Contains(out, "scope_wait=timeout") || !strings.Contains(out, "level=WARN") ||
		!strings.Contains(out, "scope_wait_limit_ms=50") || strings.Contains(out, "scope_load_ms=") {
		t.Fatalf("unexpected timeout log: %s", out)
	}
	close(src.release)
	waitLoaded(t, c, testPubkey)
	if ok, _ := r.AcceptReqWithReason(policyCtx("ws", testPubkey), "s", syncBadReq, ""); ok {
		t.Fatalf("request after the load finished must be judged")
	}
	if n := src.loads.Load(); n != 1 {
		t.Fatalf("loads = %d, want 1 (the timed-out load is reused)", n)
	}
}

// On, load fails: the membership is unknown, so enforce refuses (fail
// closed), and the error is logged.
func TestScopeSyncWaitErrorRefuses(t *testing.T) {
	logs := captureLogs(t)
	src := &gatedScopeSource{err: errors.New("db down")}
	r, _ := newSyncWaitRelay(src, time.Second)

	if ok, reason := r.AcceptReqWithReason(policyCtx("ws", testPubkey), "s", syncBadReq, ""); ok || reason != policyReasonScope {
		t.Fatalf("load failure: ok=%v reason=%q, want refused", ok, reason)
	}
	out := logs.String()
	if !strings.Contains(out, "scope_wait=error") || !strings.Contains(out, "db down") {
		t.Fatalf("unexpected error log: %s", out)
	}
}

// Concurrent first requests of one pubkey share a single load.
func TestScopeSyncWaitSharesInflightLoad(t *testing.T) {
	captureLogs(t)
	src := &gatedScopeSource{release: make(chan struct{}), sets: map[string]map[string]struct{}{}}
	r, _ := newSyncWaitRelay(src, 2*time.Second)

	const n = 8
	var wg sync.WaitGroup
	var rejected atomic.Int32
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if ok, _ := r.AcceptReqWithReason(policyCtx("ws", testPubkey), "s", syncBadReq, ""); !ok {
				rejected.Add(1)
			}
		}()
	}
	time.Sleep(50 * time.Millisecond)
	close(src.release)
	wg.Wait()
	if got := rejected.Load(); got != n {
		t.Fatalf("rejected %d of %d concurrent first requests", got, n)
	}
	if got := src.loads.Load(); got != 1 {
		t.Fatalf("loads = %d, want 1", got)
	}
}

// A stale entry is served and refreshed in the background; it never waits.
func TestScopeSyncWaitStaleEntryDoesNotWait(t *testing.T) {
	src := &gatedScopeSource{sets: map[string]map[string]struct{}{}}
	c := newScopeCache(src, time.Minute, 10*time.Second)
	c.syncWait = 2 * time.Second
	now := time.Unix(1_000_000, 0)
	c.now = func() time.Time { return now }
	if _, err := c.load(context.Background(), testPubkey); err != nil {
		t.Fatal(err)
	}
	src.release = make(chan struct{})
	defer close(src.release)
	now = now.Add(2 * time.Minute)
	start := time.Now()
	if _, err := c.get(context.Background(), testPubkey); err != nil {
		t.Fatalf("stale get: %v", err)
	}
	if d := time.Since(start); d > 200*time.Millisecond {
		t.Fatalf("stale get waited %v", d)
	}
}

func TestScopeSyncWaitFromEnv(t *testing.T) {
	tests := []struct {
		mode, ms string
		want     time.Duration
	}{
		{"", "", 0},
		{"off", "1000", 0},
		{"bogus", "", 0},
		{"on", "", 1500 * time.Millisecond},
		{"ON", "800", 800 * time.Millisecond},
		{"on", "0", 0},
		{"on", "99999", 5000 * time.Millisecond},
		{"on", "-5", 1500 * time.Millisecond},
	}
	for _, tc := range tests {
		t.Setenv("NOSTR_RELAY_SCOPE_SYNC_WAIT", tc.mode)
		t.Setenv("NOSTR_RELAY_SCOPE_SYNC_WAIT_MS", tc.ms)
		if got := scopeSyncWaitFromEnv(); got != tc.want {
			t.Errorf("mode=%q ms=%q: got %v, want %v", tc.mode, tc.ms, got, tc.want)
		}
	}
}

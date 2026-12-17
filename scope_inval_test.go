package main

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nbd-wtf/go-nostr"
)

// mutableScopeSource serves sets that tests change between loads, with an
// optional per-load delay, and counts loads and their peak concurrency.
type mutableScopeSource struct {
	mu      sync.Mutex
	sets    map[string]map[string]struct{}
	delay   time.Duration
	loads   atomic.Int64
	running atomic.Int64
	peak    atomic.Int64
	// readStarts records when each load began (lag guard test)
	readStarts []time.Time
	// visibleAt hides changes made by setVisibleAt until that time (replica lag)
	pending   map[string]map[string]struct{}
	visibleAt time.Time
}

func newMutableSource() *mutableScopeSource {
	return &mutableScopeSource{sets: map[string]map[string]struct{}{}}
}

func (m *mutableScopeSource) set(pubkey string, values ...string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s := map[string]struct{}{}
	for _, v := range values {
		s[v] = struct{}{}
	}
	m.sets[pubkey] = s
}

func (m *mutableScopeSource) Load(_ context.Context, pubkey string) (map[string]struct{}, error) {
	m.loads.Add(1)
	n := m.running.Add(1)
	for {
		p := m.peak.Load()
		if n <= p || m.peak.CompareAndSwap(p, n) {
			break
		}
	}
	defer m.running.Add(-1)
	now := time.Now()
	m.mu.Lock()
	m.readStarts = append(m.readStarts, now)
	src := m.sets[pubkey]
	if m.pending != nil && now.Before(m.visibleAt) {
		if old, ok := m.pending[pubkey]; ok {
			src = old
		}
	}
	out := map[string]struct{}{pubkey: {}}
	for v := range src {
		out[v] = struct{}{}
	}
	m.mu.Unlock()
	if m.delay > 0 {
		time.Sleep(m.delay)
	}
	return out, nil
}

func newInvalCache(src scopeSource, maxLoads int, lag time.Duration) *scopeCache {
	c := newScopeCache(src, 5*time.Minute, time.Second)
	c.syncWait = 2 * time.Second
	c.enableInvalidation(maxLoads, lag)
	return c
}

func mustContain(t *testing.T, c *scopeCache, pk, v string, want bool) {
	t.Helper()
	got, err := c.contains(context.Background(), pk, v)
	if err != nil {
		t.Fatalf("contains(%s,%s): %v", pk, v, err)
	}
	if got != want {
		t.Fatalf("contains(%s,%s) = %v, want %v", pk, v, got, want)
	}
}

// Off: invalidate is a no-op and nothing changes on the existing paths.
func TestScopeInvalOffIsNoop(t *testing.T) {
	src := newMutableSource()
	src.set(testPubkey, testChannel)
	c := newScopeCache(src, 5*time.Minute, time.Hour)
	c.sync = true
	mustContain(t, c, testPubkey, testChannel, true)
	src.set(testPubkey) // left the channel
	if n := c.invalidate([]string{testPubkey}, []string{testChannel}); n != 0 {
		t.Fatalf("invalidate with switch off marked %d", n)
	}
	if n := c.invalidateAll(); n != 0 {
		t.Fatalf("invalidateAll with switch off marked %d", n)
	}
	mustContain(t, c, testPubkey, testChannel, true) // cached until TTL, as before
	if got := src.loads.Load(); got != 1 {
		t.Fatalf("loads = %d, want 1", got)
	}
	if c.entries[testPubkey].stale {
		t.Fatal("entry marked stale with switch off")
	}
	r := &Relay{}
	if r.ScopeInvalidationEnabled() {
		t.Fatal("ScopeInvalidationEnabled without policy")
	}
}

// The SQL of S(P) must stay byte-identical to the version in production
// (40578b3) when the shadow is off; Load only ever runs queries().
func TestScopeQueriesUnchanged(t *testing.T) {
	s := &dbScopeSource{groupSchema: "moss_api", groupServiceSchema: "mosavi_group", channelSchema: "mosavi_channel"}
	want := []string{
		`SELECT gen_pubkey FROM moss_api.group_memberships WHERE member_pubkey = $1`,
		`SELECT group_id FROM moss_api.group_memberships WHERE member_pubkey = $1`,
		changeLogShardsQueryAt40578b3("mosavi_group"),
		`SELECT i.gen_pubkey FROM mosavi_group.group_gen_keys k
			JOIN mosavi_group.group_metadata_event_index i ON i.group_id = k.group_id AND i.ver = k.ver
			WHERE k.member_pubkey = $1 AND i.gen_pubkey IS NOT NULL`,
		`SELECT group_id FROM mosavi_group.group_members WHERE member_pubkey = $1`,
		`SELECT group_id FROM mosavi_group.group_gen_keys WHERE member_pubkey = $1`,
		`SELECT channel_id FROM mosavi_channel.channel_members WHERE pubkey = $1 AND left_at IS NULL`,
	}
	got := s.queries()
	if len(got) != len(want) {
		t.Fatalf("queries: %d, want %d", len(got), len(want))
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("query %d changed:\n got %q\nwant %q", i, got[i], want[i])
		}
	}
}

// changeLogShardsQueryAt40578b3 is a frozen copy of changeLogShardsQuery.
func changeLogShardsQueryAt40578b3(schema string) string {
	parts := make([]string, 0, 16)
	for _, h := range "0123456789abcdef" {
		parts = append(parts, fmt.Sprintf(`SELECT c.gen_pubkey FROM mine m
			JOIN %s.group_change_log_%c c ON c.group_id = m.group_id AND c.trace_id = m.trace_id AND c.change_type = 'genkey'
			WHERE substr(m.group_id, 1, 1) = '%c' AND c.gen_pubkey IS NOT NULL`, schema, h, h))
	}
	return fmt.Sprintf(`WITH mine AS MATERIALIZED (SELECT group_id, trace_id FROM %s.group_gen_keys WHERE member_pubkey = $1) `, schema) +
		strings.Join(parts, " UNION ")
}

func TestScopeInvalStaleThenReloadOnAccess(t *testing.T) {
	src := newMutableSource()
	src.set(testPubkey, testChannel)
	src.set(testFriend, testChannel)
	c := newInvalCache(src, 8, 0)
	mustContain(t, c, testPubkey, testChannel, true)
	mustContain(t, c, testFriend, testChannel, true)
	base := src.loads.Load()

	src.set(testPubkey) // left the channel
	if n := c.invalidate([]string{testPubkey}, nil); n != 1 {
		t.Fatalf("marked %d, want 1", n)
	}
	if got := src.loads.Load() - base; got != 0 {
		t.Fatalf("invalidate read the database %d times", got)
	}
	mustContain(t, c, testPubkey, testChannel, false)
	if got := src.loads.Load() - base; got != 1 {
		t.Fatalf("reloads = %d, want 1", got)
	}
	mustContain(t, c, testPubkey, testChannel, false) // within refreshAfter: no further read
	if got := src.loads.Load() - base; got != 1 {
		t.Fatalf("reloads = %d, want 1", got)
	}
	// not invalidated: still served from cache
	src.set(testFriend)
	mustContain(t, c, testFriend, testChannel, true)
}

func TestScopeInvalByValue(t *testing.T) {
	src := newMutableSource()
	src.set(testPubkey, testGroup)
	src.set(testFriend, testGroup)
	src.set(testStrange, "other-group")
	c := newInvalCache(src, 8, 0)
	for _, pk := range []string{testPubkey, testFriend, testStrange} {
		if _, err := c.get(context.Background(), pk); err != nil {
			t.Fatal(err)
		}
	}
	if n := c.invalidate(nil, []string{testGroup}); n != 2 {
		t.Fatalf("marked %d, want 2", n)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.entries[testPubkey].stale || !c.entries[testFriend].stale || c.entries[testStrange].stale {
		t.Fatalf("wrong entries marked: %v %v %v", c.entries[testPubkey].stale, c.entries[testFriend].stale, c.entries[testStrange].stale)
	}
}

func TestScopeInvalDuringLoadStaysStale(t *testing.T) {
	gate := make(chan struct{})
	src := &gatedScopeSource{release: gate, sets: map[string]map[string]struct{}{testPubkey: {testChannel: {}}}}
	c := newInvalCache(src, 8, 0)
	c.syncWait = 0
	if _, err := c.get(context.Background(), testPubkey); err != errScopePending {
		t.Fatalf("get = %v, want pending", err)
	}
	c.invalidate([]string{testPubkey}, nil) // arrives while the load runs
	close(gate)
	waitLoaded(t, c, testPubkey)
	c.mu.Lock()
	stale := c.entries[testPubkey].stale
	c.mu.Unlock()
	if !stale {
		t.Fatal("result of a load invalidated mid-flight was stored as fresh")
	}
}

func TestScopeInvalSingleFlight(t *testing.T) {
	src := newMutableSource()
	src.set(testPubkey, testChannel)
	src.delay = 20 * time.Millisecond
	c := newInvalCache(src, 8, 0)
	if _, err := c.get(context.Background(), testPubkey); err != nil {
		t.Fatal(err)
	}
	base := src.loads.Load()
	c.invalidate([]string{testPubkey}, nil)
	var wg sync.WaitGroup
	for i := 0; i < 1000; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := c.contains(context.Background(), testPubkey, testChannel); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	if got := src.loads.Load() - base; got != 1 {
		t.Fatalf("1000 concurrent requests read %d times, want 1", got)
	}
}

func TestScopeInvalLagGuard(t *testing.T) {
	src := newMutableSource()
	src.set(testPubkey, testChannel)
	c := newInvalCache(src, 8, 40*time.Millisecond)
	mustContain(t, c, testPubkey, testChannel, true)

	// the primary drops the channel now; the replica shows it 26 ms later
	src.mu.Lock()
	src.pending = map[string]map[string]struct{}{testPubkey: {testChannel: {}}}
	src.visibleAt = time.Now().Add(26 * time.Millisecond)
	src.readStarts = nil
	src.mu.Unlock()
	src.set(testPubkey)
	inv := time.Now()
	c.invalidate([]string{testPubkey}, nil)
	mustContain(t, c, testPubkey, testChannel, false)
	src.mu.Lock()
	defer src.mu.Unlock()
	if len(src.readStarts) != 1 {
		t.Fatalf("reads = %d, want 1", len(src.readStarts))
	}
	if d := src.readStarts[0].Sub(inv); d < 40*time.Millisecond {
		t.Fatalf("reload began %v after the invalidation, want >= 40ms", d)
	}
}

func TestScopeInvalConcurrencyLimitAndBatch5000(t *testing.T) {
	const n = 5000
	const maxLoads = 8
	src := newMutableSource()
	pks := make([]string, n)
	for i := range pks {
		pks[i] = fmt.Sprintf("%064x", i+1)
		src.set(pks[i], testGroup)
	}
	src.delay = 2 * time.Millisecond
	c := newInvalCache(src, maxLoads, 0)
	ctx := context.Background()
	for _, pk := range pks {
		c.startLoadInval(ctx, pk, false)
	}
	deadline := time.Now().Add(30 * time.Second)
	for {
		c.mu.Lock()
		done := len(c.entries) == n && len(c.loading) == 0
		c.mu.Unlock()
		if done {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("warm-up did not finish")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if p := c.inval.peak.Load(); p > maxLoads {
		t.Fatalf("warm-up peak concurrency %d > %d", p, maxLoads)
	}
	c.inval.peak.Store(0)
	src.peak.Store(0)
	for _, pk := range pks {
		src.set(pk) // the group was dissolved
	}
	base := src.loads.Load()

	t0 := time.Now()
	marked := c.invalidate(nil, []string{testGroup})
	byValue := time.Since(t0)
	t0 = time.Now()
	c.invalidate(pks, nil)
	byPubkey := time.Since(t0)
	if marked != n {
		t.Fatalf("marked %d, want %d", marked, n)
	}
	if got := src.loads.Load() - base; got != 0 {
		t.Fatalf("invalidation read the database %d times", got)
	}

	// 3 concurrent requests per member
	var wg sync.WaitGroup
	var wrong atomic.Int64
	t0 = time.Now()
	for _, pk := range pks {
		for j := 0; j < 3; j++ {
			wg.Add(1)
			go func(pk string) {
				defer wg.Done()
				ok, err := c.contains(ctx, pk, testGroup)
				if err != nil || ok {
					wrong.Add(1)
				}
			}(pk)
		}
	}
	wg.Wait()
	elapsed := time.Since(t0)
	reads := src.loads.Load() - base
	t.Logf("batch %d: mark by value %v, by pubkey %v; %d requests -> %d reads, peak %d, %v, wrong %d",
		n, byValue, byPubkey, 3*n, reads, src.peak.Load(), elapsed, wrong.Load())
	if reads != n {
		t.Fatalf("reads = %d, want %d (one per pubkey)", reads, n)
	}
	if p := src.peak.Load(); p > maxLoads {
		t.Fatalf("peak concurrency %d > %d", p, maxLoads)
	}
	if wrong.Load() != 0 {
		t.Fatalf("%d wrong decisions", wrong.Load())
	}
}

// Stale reload that cannot finish in time serves the previous set.
func TestScopeInvalReloadTimeoutServesOld(t *testing.T) {
	gate := make(chan struct{})
	src := &gatedScopeSource{sets: map[string]map[string]struct{}{testPubkey: {testChannel: {}}}}
	c := newInvalCache(src, 8, 0)
	if _, err := c.get(context.Background(), testPubkey); err != nil {
		t.Fatal(err)
	}
	src.release = gate
	defer close(gate)
	c.invalidate([]string{testPubkey}, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	e, err := c.get(ctx, testPubkey)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := e.set[testChannel]; !ok {
		t.Fatal("old set not served on reload timeout")
	}
}

// ---- Pub/Sub (local redis-server from fanout_redis_test.go TestMain; requireRedis skips without it) ----

func newInvalBus(t *testing.T, origin string, c *scopeCache) (*scopeInvalBus, context.CancelFunc) {
	t.Helper()
	requireRedis(t)
	topic := "test:scope-inval:" + t.Name()
	b := &scopeInvalBus{client: rdb, topic: topic, origin: origin, cache: c, opTO: time.Second}
	ctx, cancel := context.WithCancel(context.Background())
	ready := make(chan struct{})
	go b.run(ctx, ready)
	select {
	case <-ready:
	case <-time.After(5 * time.Second):
		t.Fatal("subscription not ready")
	}
	return b, cancel
}

func waitStale(t *testing.T, c *scopeCache, pk string) time.Duration {
	t.Helper()
	t0 := time.Now()
	for time.Since(t0) < 5*time.Second {
		c.mu.Lock()
		s := c.entries[pk].stale
		c.mu.Unlock()
		if s {
			return time.Since(t0)
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatalf("%s not marked stale", pk)
	return 0
}

func TestScopeInvalBusAcrossInstances(t *testing.T) {
	requireRedis(t)
	srcA, srcB := newMutableSource(), newMutableSource()
	srcA.set(testPubkey, testChannel)
	srcB.set(testPubkey, testChannel)
	a, b := newInvalCache(srcA, 8, 0), newInvalCache(srcB, 8, 0)
	busA, stopA := newInvalBus(t, "A", a)
	defer stopA()
	_, stopB := newInvalBus(t, "B", b)
	defer stopB()
	mustContain(t, a, testPubkey, testChannel, true)
	mustContain(t, b, testPubkey, testChannel, true)

	srcA.set(testPubkey)
	srcB.set(testPubkey)
	a.invalidate([]string{testPubkey}, nil)
	if sent := busA.publish(context.Background(), []string{testPubkey}, nil); sent != 1 {
		t.Fatalf("sent %d messages", sent)
	}
	d := waitStale(t, b, testPubkey)
	t.Logf("instance B marked stale %v after publish", d)
	mustContain(t, b, testPubkey, testChannel, false)
	mustContain(t, a, testPubkey, testChannel, false)
	if got := srcA.loads.Load(); got != 2 {
		t.Fatalf("instance A applied its own message again: loads %d", got)
	}
}

func TestScopeInvalBusChunksAndLimits(t *testing.T) {
	requireRedis(t)
	src := newMutableSource()
	const n = 600
	pks := make([]string, n)
	for i := range pks {
		pks[i] = fmt.Sprintf("%064x", i+1)
		src.set(pks[i], testGroup)
	}
	c := newInvalCache(src, 8, 0)
	for _, pk := range pks {
		if _, err := c.get(context.Background(), pk); err != nil {
			t.Fatal(err)
		}
	}
	recv, stop := newInvalBus(t, "recv", c)
	defer stop()
	sender := &scopeInvalBus{client: rdb, topic: recv.topic, origin: "sender", opTO: time.Second}
	if sent := sender.publish(context.Background(), pks, nil); sent != 3 {
		t.Fatalf("600 pubkeys sent as %d messages, want 3", sent)
	}
	waitStale(t, c, pks[n-1])
	waitStale(t, c, pks[0])

	// oversized and malformed messages are rejected
	c2src := newMutableSource()
	c2src.set(testPubkey, testGroup)
	c2 := newInvalCache(c2src, 8, 0)
	if _, err := c2.get(context.Background(), testPubkey); err != nil {
		t.Fatal(err)
	}
	b2 := &scopeInvalBus{origin: "x", cache: c2}
	big := make([]string, scopeInvalMaxValues+1)
	for i := range big {
		big[i] = testPubkey
	}
	payload, _ := json.Marshal(scopeInvalMessage{Origin: "y", P: big})
	b2.apply(payload)
	b2.apply([]byte("{"))
	if c2.entries[testPubkey].stale {
		t.Fatal("oversized message was applied")
	}
	payload, _ = json.Marshal(scopeInvalMessage{Origin: "y", V: []string{testGroup}})
	b2.apply(payload)
	if !c2.entries[testPubkey].stale {
		t.Fatal("value message not applied")
	}
}

func TestScopeInvalResubscribeMarksAllStale(t *testing.T) {
	requireRedis(t)
	src := newMutableSource()
	src.set(testPubkey, testChannel)
	src.set(testFriend, testGroup)
	c := newInvalCache(src, 8, 0)
	for _, pk := range []string{testPubkey, testFriend} {
		if _, err := c.get(context.Background(), pk); err != nil {
			t.Fatal(err)
		}
	}
	_, stop := newInvalBus(t, "R", c)
	defer stop()
	if err := restartRedisServer(); err != nil {
		t.Fatal(err)
	}
	waitStale(t, c, testPubkey)
	waitStale(t, c, testFriend)
}

// ---- relay wiring ----

func TestRelayInvalidateScopeLocalAndOff(t *testing.T) {
	src := newMutableSource()
	src.set(testPubkey, testGroup)
	r := newTestRelay(policyModeEnforce, 0, 500)
	c := newScopeCache(src, 5*time.Minute, time.Second)
	r.policy.scope = &scopeRule{mode: policyModeEnforce, cache: c}
	if _, err := c.get(context.Background(), testPubkey); err != nil && err != errScopePending {
		t.Fatal(err)
	}
	waitLoaded(t, c, testPubkey)

	// off: nothing happens
	r.InvalidateScope(context.Background(), nil, []string{testGroup})
	if c.entries[testPubkey].stale {
		t.Fatal("InvalidateScope acted with the switch off")
	}
	// on, no Redis: local only
	r.startScopeInvalidation(scopeInvalConfig{enabled: true, topic: scopeInvalTopicDefault, maxLoads: 8, lagGuard: 0})
	if !r.ScopeInvalidationEnabled() {
		t.Fatal("not enabled")
	}
	r.InvalidateScope(context.Background(), nil, []string{testGroup})
	if !c.entries[testPubkey].stale {
		t.Fatal("InvalidateScope did not mark the local cache")
	}
}

// ---- left-records shadow ----

type leftFakeSource struct {
	fakeScopeSource
	left map[string]map[string]string
}

func (f *leftFakeSource) LoadWithLeft(ctx context.Context, pubkey string) (map[string]struct{}, map[string]string, error) {
	set, err := f.Load(ctx, pubkey)
	return set, f.left[pubkey], err
}

func TestScopeLeftShadowLogsAndKeepsDecision(t *testing.T) {
	src := &leftFakeSource{
		fakeScopeSource: fakeScopeSource{sets: map[string]map[string]struct{}{testPubkey: {testGroup: {}, testGen: {}, testChannel: {}}}},
		left:            map[string]map[string]string{testPubkey: {testGroup: scopeValueGroupID}},
	}
	reqLeft := nostr.Filters{{Kinds: []int{1}, Tags: nostr.TagMap{"p": {testGroup}}}}
	reqCurrent := nostr.Filters{{Kinds: []int{1}, Tags: nostr.TagMap{"p": {testChannel}}}}
	reqBad := nostr.Filters{{Kinds: []int{1}, Tags: nostr.TagMap{"p": {testGroup, testStrange}}}}

	for _, shadow := range []bool{false, true} {
		logs := captureLogs(t)
		r := newScopeTestRelay(policyModeEnforce, src)
		r.policy.scope.cache.leftShadow = shadow
		ctx := policyCtx("ws", testPubkey)
		if ok, _ := r.AcceptReqWithReason(ctx, "s", reqLeft, ""); !ok {
			t.Fatalf("shadow=%v: left-only request rejected", shadow)
		}
		if ok, _ := r.AcceptReqWithReason(ctx, "s", reqCurrent, ""); !ok {
			t.Fatalf("shadow=%v: current request rejected", shadow)
		}
		if ok, _ := r.AcceptReqWithReason(ctx, "s", reqBad, ""); ok {
			t.Fatalf("shadow=%v: bad request accepted", shadow)
		}
		out := logs.String()
		n := strings.Count(out, "scope_left_shadow would_drop")
		if !shadow {
			if n != 0 {
				t.Fatalf("shadow off logged %d would_drop lines", n)
			}
			continue
		}
		if n != 1 {
			t.Fatalf("would_drop lines = %d, want 1:\n%s", n, out)
		}
		for _, want := range []string{"value_type=group_id", "pubkey=" + testPubkey[:4] + "..." + testPubkey[len(testPubkey)-4:], "rule=scope-p", "path=ws", "kind=[1]"} {
			if !strings.Contains(out, want) {
				t.Fatalf("would_drop line lacks %q:\n%s", want, out)
			}
		}
	}
}

// A stale entry whose reload timed out is not used to reject: a value that is
// not in the old set has unknown membership (refused in enforce, the source
// is retried on the next lookup), while a value in the old set is served.
func TestScopeInvalStaleTimeoutUnknown(t *testing.T) {
	gate := make(chan struct{})
	src := &gatedScopeSource{sets: map[string]map[string]struct{}{testPubkey: {}}}
	r, c := newSyncWaitRelay(src, 2*time.Second)
	c.enableInvalidation(8, 0)
	if _, err := c.get(context.Background(), testPubkey); err != nil {
		t.Fatal(err)
	}
	src.release = gate
	defer close(gate)
	c.invalidate([]string{testPubkey}, nil) // e.g. just joined testChannel
	req := nostr.Filters{{Kinds: []int{1}, Tags: nostr.TagMap{"p": {testChannel}}}}
	ctx, cancel := context.WithTimeout(policyCtx("ws", testPubkey), 50*time.Millisecond)
	defer cancel()
	if ok, reason := r.AcceptReqWithReason(ctx, "s", req, ""); ok || reason != policyReasonScope {
		t.Fatalf("unknown membership while the reload was pending: ok=%v reason=%q, want refused", ok, reason)
	}
	own := nostr.Filters{{Kinds: []int{1}, Tags: nostr.TagMap{"p": {testPubkey}}}}
	if ok, reason := r.AcceptReqWithReason(ctx, "s", own, ""); !ok {
		t.Fatalf("a value in the old set was refused: %q", reason)
	}
}

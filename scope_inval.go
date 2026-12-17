package main

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/MosaviOrg/Mosavi-Relay-Service/internal/logmask"
	redis "github.com/redis/go-redis/v9"
)

// Scope invalidation (NOSTR_RELAY_SCOPE_INVAL=on, default off).
//
// The writers of membership data (the group service, the channel service,
// and this relay for kinds 3046/3047)
// publish {"o":origin,"p":[pubkey...],"v":[value...]} to a Redis Pub/Sub topic
// after their transaction commits. Every relay instance subscribes and marks
// the matching cache entries stale:
//   - p: the entries of these pubkeys;
//   - v: every entry whose set contains one of these values (group id,
//     channel id or gen pubkey), found by a linear scan of the local cache.
//
// Marking never reads the database. The next get/contains of a stale entry
// reloads it inline: one load per pubkey in flight (single flight), at most
// maxLoads loads per instance across all load paths, and no read starts
// before invAt+lagGuard so a replica that lags the primary does not hand back
// the pre-change rows. A load that is running when an invalidation arrives
// stores its result as stale. After a Pub/Sub reconnect every entry is marked
// stale (messages may have been lost). The TTL stays as the backstop.
//
// With the switch off nothing here runs: no subscription, no marking, and the
// cache code paths in scope.go are unchanged.

const (
	scopeInvalTopicDefault    = "nostr-relay:scope-inval:v1"
	scopeInvalMaxLoadsDefault = 8
	scopeInvalLagGuardDefault = 40 * time.Millisecond
	// scopeInvalMaxValues caps p and v per message; publishers split larger
	// batches. An oversized message is rejected (logged) so one bad publisher
	// cannot make every instance scan the cache with thousands of values.
	scopeInvalMaxValues = 256
	// scopeInvalReceiveTimeout bounds one blocking receive; on timeout the
	// subscriber pings so a silently dead connection is noticed.
	scopeInvalReceiveTimeout = 30 * time.Second
	scopeInvalStatsEvery     = time.Minute
)

// scopeInvalConfig is read from the environment.
type scopeInvalConfig struct {
	enabled    bool
	topic      string
	maxLoads   int
	lagGuard   time.Duration
	leftShadow bool
}

func envSwitch(name string) bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv(name))) {
	case "on":
		return true
	case "", "off":
		return false
	default:
		slog.Warn("scope_inval switch must be on or off; using off", "name", name, "value", os.Getenv(name))
		return false
	}
}

func scopeInvalConfigFromEnv() scopeInvalConfig {
	c := scopeInvalConfig{
		enabled:    envSwitch("NOSTR_RELAY_SCOPE_INVAL"),
		topic:      strings.TrimSpace(os.Getenv("NOSTR_RELAY_SCOPE_INVAL_TOPIC")),
		maxLoads:   int(envInt64("NOSTR_RELAY_SCOPE_INVAL_MAX_LOADS", scopeInvalMaxLoadsDefault)),
		lagGuard:   time.Duration(envInt64("NOSTR_RELAY_SCOPE_INVAL_LAG_GUARD_MS", int64(scopeInvalLagGuardDefault/time.Millisecond))) * time.Millisecond,
		leftShadow: envSwitch("NOSTR_RELAY_SCOPE_LEFT_SHADOW"),
	}
	if c.topic == "" {
		c.topic = scopeInvalTopicDefault
	}
	if c.maxLoads <= 0 {
		c.maxLoads = scopeInvalMaxLoadsDefault
	}
	return c
}

// scopeInvalState is the per-cache invalidation machinery.
type scopeInvalState struct {
	lagGuard time.Duration
	sem      chan struct{} // load concurrency limit

	// counters for the periodic stats line
	msgs        atomic.Int64
	marked      atomic.Int64
	reloads     atomic.Int64
	reloadNanos atomic.Int64
	reloadMax   atomic.Int64
	timeouts    atomic.Int64
	inflight    atomic.Int64
	peak        atomic.Int64 // highest concurrent loads seen (tests, stats)
}

func newScopeInvalState(maxLoads int, lagGuard time.Duration) *scopeInvalState {
	if maxLoads <= 0 {
		maxLoads = scopeInvalMaxLoadsDefault
	}
	return &scopeInvalState{lagGuard: lagGuard, sem: make(chan struct{}, maxLoads)}
}

func (s *scopeInvalState) observeReload(d time.Duration) {
	s.reloads.Add(1)
	s.reloadNanos.Add(int64(d))
	for {
		m := s.reloadMax.Load()
		if int64(d) <= m || s.reloadMax.CompareAndSwap(m, int64(d)) {
			return
		}
	}
}

// enableInvalidation switches the cache to the invalidation-aware paths.
// Call before the cache is used.
func (c *scopeCache) enableInvalidation(maxLoads int, lagGuard time.Duration) {
	c.inval = newScopeInvalState(maxLoads, lagGuard)
}

// loadTracked reads S(pubkey) and stores it. It is the load used whenever
// invalidation or the left-records shadow is on. l is the in-flight record
// (nil for the inline loads of the sync test mode).
func (c *scopeCache) loadTracked(ctx context.Context, pubkey string, l *scopeLoad) (scopeEntry, error) {
	if inv := c.inval; inv != nil {
		select {
		case inv.sem <- struct{}{}:
		case <-ctx.Done():
			return scopeEntry{}, ctx.Err()
		}
		n := inv.inflight.Add(1)
		for {
			p := inv.peak.Load()
			if n <= p || inv.peak.CompareAndSwap(p, n) {
				break
			}
		}
		defer func() {
			inv.inflight.Add(-1)
			<-inv.sem
		}()
	}
	readAt := c.now()
	var (
		set  map[string]struct{}
		left map[string]string
		err  error
	)
	if ls, ok := c.src.(leftShadowSource); ok && c.leftShadow {
		set, left, err = ls.LoadWithLeft(ctx, pubkey)
	} else {
		set, err = c.src.Load(ctx, pubkey)
	}
	incomplete, err := splitIncomplete(err)
	if err != nil {
		return scopeEntry{}, err
	}
	e := scopeEntry{set: set, leftOnly: left, loaded: c.now(), readAt: readAt, incomplete: incomplete}
	c.mu.Lock()
	if l != nil && l.invalidated {
		// changed while we were reading: keep it, but reload on next use
		e.stale, e.invAt = true, l.invAt
	}
	c.entries[pubkey] = e
	if c.now().Sub(c.lastPrune) >= c.ttl || len(c.entries) > scopeCacheMaxKeys {
		cut := c.now().Add(-c.ttl)
		for k, v := range c.entries {
			if v.loaded.Before(cut) {
				delete(c.entries, k)
			}
		}
		c.lastPrune = c.now()
	}
	c.mu.Unlock()
	return e, nil
}

// newLoadLocked registers an in-flight load for pubkey and returns it with
// the function that runs it (to be started after c.mu is released). c.mu
// must be held and no load for pubkey may be in flight.
func (c *scopeCache) newLoadLocked(ctx context.Context, pubkey string) (*scopeLoad, func()) {
	start := c.now()
	if e, ok := c.entries[pubkey]; ok && e.stale && c.inval.lagGuard > 0 {
		if nb := e.invAt.Add(c.inval.lagGuard); nb.After(start) {
			start = nb
		}
	}
	l := &scopeLoad{done: make(chan struct{}), start: start}
	c.loading[pubkey] = l
	bg := context.WithoutCancel(ctx)
	run := func() {
		if d := time.Until(l.start); d > 0 {
			time.Sleep(d) // replica lag guard
		}
		t0 := time.Now()
		e, err := c.loadTracked(bg, pubkey, l)
		l.entry, l.err, l.dur = e, err, time.Since(t0)
		c.mu.Lock()
		delete(c.loading, pubkey)
		c.mu.Unlock()
		close(l.done)
		if err != nil && c.onError != nil {
			c.onError(err)
		}
	}
	return l, run
}

// startLoadInval is startLoad for the invalidation mode: same contract
// (errScopePending, or a bounded wait when wait && syncWait > 0).
func (c *scopeCache) startLoadInval(ctx context.Context, pubkey string, wait bool) (scopeEntry, error) {
	c.mu.Lock()
	l, inflight := c.loading[pubkey]
	var run func()
	if !inflight {
		l, run = c.newLoadLocked(ctx, pubkey)
	}
	c.mu.Unlock()
	if run != nil {
		go run()
	}
	if !wait || c.syncWait <= 0 {
		return scopeEntry{}, errScopePending
	}
	return c.waitLoad(ctx, pubkey, l)
}

func (c *scopeCache) getInval(ctx context.Context, pubkey string) (scopeEntry, error) {
	c.mu.Lock()
	e, ok := c.entries[pubkey]
	c.mu.Unlock()
	if ok && e.stale {
		return c.reloadStale(ctx, pubkey, e), nil
	}
	if ok && c.fresh(e) {
		return e, nil
	}
	if ok {
		c.startLoadInval(ctx, pubkey, false)
		return e, nil
	}
	return c.startLoadInval(ctx, pubkey, true)
}

func (c *scopeCache) containsInval(ctx context.Context, pubkey, value string) (bool, error) {
	e, err := c.getInval(ctx, pubkey)
	if err != nil {
		return false, err
	}
	if _, ok := e.set[value]; ok {
		return true, nil
	}
	if e.stale {
		// the stale reload did not finish: do not judge on the old set
		// (the value may be the change we were told about)
		return false, errScopeRefreshTimeout
	}
	if c.now().Sub(e.loaded) < c.refreshAfter {
		return missResult(e)
	}
	// same miss reload as contains(), but single-flight and limited: the
	// read must begin after this request arrived (an older in-flight load
	// may predate the join this request depends on).
	e, err = c.refresh(ctx, pubkey, c.now())
	if err != nil {
		return false, err
	}
	if _, ok := e.set[value]; ok {
		return true, nil
	}
	return missResult(e)
}

// reloadStale reloads an invalidated entry. On timeout or load failure the
// old entry is served (the request is judged on the previous set, as it would
// have been without invalidation).
func (c *scopeCache) reloadStale(ctx context.Context, pubkey string, old scopeEntry) scopeEntry {
	e, err := c.refresh(ctx, pubkey, time.Time{})
	if err != nil {
		if c.inval != nil {
			c.inval.timeouts.Add(1) // reported as reload_failures by scope_inval_stats
		}
		slog.DebugContext(ctx, "query_policy", "action", "scope_inval_reload_failed", "pubkey", logmask.Pubkey(pubkey), "error", errText(err))
		return old
	}
	return e
}

// errScopeRefreshTimeout reports that a single-flight reload did not finish
// within scopeMissReloadTimeout.
var errScopeRefreshTimeout = errors.New("scope membership reload timed out")

// refresh returns an entry for pubkey that is not stale and whose read began
// at or after since, joining an in-flight load when it qualifies and starting
// one otherwise. The check and the start happen under c.mu, so concurrent
// callers share one load and a caller arriving after the reload finished uses
// its result instead of reading again.
func (c *scopeCache) refresh(ctx context.Context, pubkey string, since time.Time) (scopeEntry, error) {
	deadline := time.NewTimer(scopeMissReloadTimeout)
	defer deadline.Stop()
	t0 := time.Now()
	for {
		c.mu.Lock()
		if e, ok := c.entries[pubkey]; ok && !e.stale && !e.readAt.Before(since) {
			c.mu.Unlock()
			return e, nil
		}
		l, inflight := c.loading[pubkey]
		joinable := inflight && !l.invalidated && !l.start.Before(since)
		var run func()
		if !inflight {
			l, run = c.newLoadLocked(ctx, pubkey)
			joinable = true
		}
		c.mu.Unlock()
		if run != nil {
			go run()
		}
		select {
		case <-l.done:
		case <-deadline.C:
			return scopeEntry{}, errScopeRefreshTimeout
		case <-ctx.Done():
			return scopeEntry{}, ctx.Err()
		}
		if !joinable {
			continue // that load predates what we need; look again
		}
		if l.err != nil {
			return scopeEntry{}, l.err
		}
		if c.inval != nil {
			c.inval.observeReload(time.Since(t0))
		}
		slog.DebugContext(ctx, "query_policy", "action", "scope_reload", "pubkey", logmask.Pubkey(pubkey),
			"scope_load_ms", l.dur.Milliseconds(), "scope_wait_ms", time.Since(t0).Milliseconds())
		return l.entry, nil
	}
}

func (c *scopeCache) markLocked(pubkey string, now time.Time) bool {
	if l, ok := c.loading[pubkey]; ok {
		l.invalidated, l.invAt = true, now
	}
	e, ok := c.entries[pubkey]
	if !ok {
		return false
	}
	e.stale, e.invAt = true, now
	c.entries[pubkey] = e
	return true
}

// invalidate marks the entries of pubkeys, and every entry whose set holds
// one of values, as stale. It never reads the database. Loads in flight are
// marked too (for values: all of them, since their sets are not known yet).
// It returns the number of cached entries marked.
func (c *scopeCache) invalidate(pubkeys, values []string) int {
	if c.inval == nil {
		return 0
	}
	now := c.now()
	n := 0
	c.mu.Lock()
	for _, pk := range pubkeys {
		if c.markLocked(pk, now) {
			n++
		}
	}
	if len(values) > 0 {
		for pk, e := range c.entries {
			for _, v := range values {
				if _, hit := e.set[v]; hit {
					c.markLocked(pk, now)
					n++
					break
				}
			}
		}
		for _, l := range c.loading {
			l.invalidated, l.invAt = true, now
		}
	}
	c.mu.Unlock()
	c.inval.marked.Add(int64(n))
	return n
}

// invalidateAll marks every entry and in-flight load stale.
func (c *scopeCache) invalidateAll() int {
	if c.inval == nil {
		return 0
	}
	now := c.now()
	c.mu.Lock()
	n := 0
	for pk := range c.entries {
		c.markLocked(pk, now)
		n++
	}
	for _, l := range c.loading {
		l.invalidated, l.invAt = true, now
	}
	c.mu.Unlock()
	c.inval.marked.Add(int64(n))
	return n
}

// ---- Pub/Sub ----

// scopeInvalMessage is the wire format on the invalidation topic.
type scopeInvalMessage struct {
	Origin string   `json:"o,omitempty"`
	P      []string `json:"p,omitempty"`
	V      []string `json:"v,omitempty"`
}

// scopeInvalBus subscribes to and publishes on the invalidation topic.
type scopeInvalBus struct {
	client *redis.Client
	topic  string
	origin string
	cache  *scopeCache
	opTO   time.Duration

	warnMu   sync.Mutex
	lastWarn time.Time
}

func (b *scopeInvalBus) warn(msg string, attrs ...any) {
	b.warnMu.Lock()
	defer b.warnMu.Unlock()
	if time.Since(b.lastWarn) < redisWarnEvery {
		return
	}
	b.lastWarn = time.Now()
	slog.Warn(msg, attrs...)
}

// apply handles one received payload.
func (b *scopeInvalBus) apply(payload []byte) {
	var m scopeInvalMessage
	if err := json.Unmarshal(payload, &m); err != nil {
		b.warn("scope_inval message ignored: bad payload", "error", err.Error(), "bytes", len(payload))
		return
	}
	if m.Origin != "" && m.Origin == b.origin {
		return // applied locally when published
	}
	if len(m.P) > scopeInvalMaxValues || len(m.V) > scopeInvalMaxValues {
		b.warn("scope_inval message rejected: too many values", "origin", m.Origin, "p", len(m.P), "v", len(m.V), "max", scopeInvalMaxValues)
		return
	}
	t0 := time.Now()
	n := b.cache.invalidate(m.P, m.V)
	b.cache.inval.msgs.Add(1)
	slog.Debug("scope_inval", "action", "received", "origin", m.Origin, "p", len(m.P), "v", len(m.V),
		"marked", n, "apply_us", time.Since(t0).Microseconds())
}

// run subscribes and applies messages until ctx ends. go-redis reconnects and
// resubscribes on its own; every confirmation after the first one means the
// subscription was re-established and messages may have been missed, so all
// entries are marked stale.
func (b *scopeInvalBus) run(ctx context.Context, ready chan<- struct{}) {
	ps := b.client.Subscribe(ctx, b.topic)
	defer ps.Close()
	subscribed := 0
	backoff := 100 * time.Millisecond
	for ctx.Err() == nil {
		msg, err := ps.ReceiveTimeout(ctx, scopeInvalReceiveTimeout)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			var ne interface{ Timeout() bool }
			if errors.As(err, &ne) && ne.Timeout() {
				_ = ps.Ping(ctx) // a dead connection fails here and is replaced
				continue
			}
			b.warn("scope_inval subscription error; retrying", "error", errText(err))
			select {
			case <-time.After(backoff):
			case <-ctx.Done():
				return
			}
			if backoff < 5*time.Second {
				backoff *= 2
			}
			continue
		}
		backoff = 100 * time.Millisecond
		switch m := msg.(type) {
		case *redis.Subscription:
			if m.Kind != "subscribe" {
				continue
			}
			subscribed++
			if subscribed == 1 {
				slog.Info("scope_inval subscribed", "topic", b.topic)
				if ready != nil {
					close(ready)
					ready = nil
				}
				continue
			}
			n := b.cache.invalidateAll()
			slog.Warn("scope_inval resubscribed; all entries marked stale", "topic", b.topic, "marked", n)
		case *redis.Message:
			b.apply([]byte(m.Payload))
		}
	}
}

// publish sends pubkeys/values in messages of at most scopeInvalMaxValues
// each. Failures are logged and never propagated: the TTL is the backstop.
func (b *scopeInvalBus) publish(ctx context.Context, pubkeys, values []string) int {
	sent := 0
	for len(pubkeys) > 0 || len(values) > 0 {
		m := scopeInvalMessage{Origin: b.origin}
		np, nv := min(len(pubkeys), scopeInvalMaxValues), min(len(values), scopeInvalMaxValues)
		m.P, pubkeys = pubkeys[:np], pubkeys[np:]
		m.V, values = values[:nv], values[nv:]
		payload, _ := json.Marshal(m)
		cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), b.opTO)
		err := b.client.Publish(cctx, b.topic, payload).Err()
		cancel()
		if err != nil {
			b.warn("scope_inval publish failed; TTL remains the backstop", "error", errText(err))
			continue
		}
		sent++
	}
	return sent
}

// runStats logs the invalidation counters once a minute when anything
// happened.
func (s *scopeInvalState) runStats(ctx context.Context) {
	t := time.NewTicker(scopeInvalStatsEvery)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		msgs, marked, reloads := s.msgs.Swap(0), s.marked.Swap(0), s.reloads.Swap(0)
		nanos, maxN, timeouts := s.reloadNanos.Swap(0), s.reloadMax.Swap(0), s.timeouts.Swap(0)
		if msgs == 0 && marked == 0 && reloads == 0 && timeouts == 0 {
			continue
		}
		avg := int64(0)
		if reloads > 0 {
			avg = nanos / reloads / int64(time.Millisecond)
		}
		slog.Info("scope_inval_stats", "messages", msgs, "marked", marked, "reloads", reloads,
			"reload_ms_avg", avg, "reload_ms_max", maxN/int64(time.Millisecond), "reload_failures", timeouts)
	}
}

// ---- Relay wiring ----

// startScopeInvalidation applies the configuration to the scope cache and
// starts the subscriber. It runs after loadQueryPolicyFromEnv.
func (r *Relay) startScopeInvalidation(cfg scopeInvalConfig) {
	var cache *scopeCache
	if r.policy != nil && r.policy.scope != nil {
		cache = r.policy.scope.cache
	}
	if cache != nil {
		cache.leftShadow = cfg.leftShadow
	}
	slog.Info("scope_inval configured",
		"scope_inval", onOff(cfg.enabled), "topic", cfg.topic, "max_loads", cfg.maxLoads,
		"lag_guard_ms", cfg.lagGuard.Milliseconds(), "redis", r.redisClient != nil,
		"scope_left_shadow", onOff(cfg.leftShadow))
	if !cfg.enabled || cache == nil {
		return
	}
	cache.enableInvalidation(cfg.maxLoads, cfg.lagGuard)
	go cache.inval.runStats(context.Background())
	if r.redisClient == nil {
		slog.Warn("scope_inval on but Redis is not configured; only this instance's own group events invalidate, TTL is the backstop")
		return
	}
	origin := r.instanceID
	if origin == "" {
		origin = randomHex(16)
	}
	opTO := r.redisOpTimeout
	if opTO <= 0 {
		opTO = 5 * time.Second
	}
	r.scopeInval = &scopeInvalBus{client: r.redisClient, topic: cfg.topic, origin: origin, cache: cache, opTO: opTO}
	go r.scopeInval.run(context.Background(), nil)
}

func onOff(b bool) string {
	if b {
		return "on"
	}
	return "off"
}

// ScopeInvalidationEnabled implements relayer.ScopeInvalidator.
func (r *Relay) ScopeInvalidationEnabled() bool {
	return r.policy != nil && r.policy.scope != nil && r.policy.scope.cache != nil && r.policy.scope.cache.inval != nil
}

// InvalidateScope implements relayer.ScopeInvalidator: called after a group
// management transaction (3046/3047) commits. It marks the local cache and
// publishes the same invalidation to the other instances.
func (r *Relay) InvalidateScope(ctx context.Context, pubkeys, values []string) {
	if !r.ScopeInvalidationEnabled() {
		return
	}
	n := r.policy.scope.cache.invalidate(pubkeys, values)
	if r.scopeInval == nil {
		slog.InfoContext(ctx, "scope_inval", "action", "local", "p", len(pubkeys), "v", len(values), "marked", n)
		return
	}
	// publish off the ingest path so a slow Redis never delays the OK
	go func() {
		sent := r.scopeInval.publish(ctx, pubkeys, values)
		slog.InfoContext(ctx, "scope_inval", "action", "published", "p", len(pubkeys), "v", len(values), "marked", n, "messages", sent)
	}()
}

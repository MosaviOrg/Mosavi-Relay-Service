package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/MosaviOrg/Mosavi-Relay-Service/internal/logmask"
	"github.com/MosaviOrg/Mosavi-Relay-Service/relayer/v2"
	"github.com/jmoiron/sqlx"
	"github.com/nbd-wtf/go-nostr"
)

// Scope rule: a query must be about the requester. The requester P may read
// what P published, what was sent to P, and what belongs to the groups and
// channels P is a member of. The allowed set S(P) is
//
//	{P} ∪ {gen pubkeys P holds} ∪ {group ids of P} ∪ {channel ids of P}
//
// loaded from the group and channel membership tables and cached per pubkey.
// Rules (per filter, kind-0-only and ids filters are exempt):
//   - authors == [P]: pass, other tags unconstrained (what P sent)
//   - other authors: #p must be present and every value must be in S(P)
//   - #p values must all be in S(P); #d values must all be P (friend/contact
//     events about P); kind 39305 is retired
//   - a filter limited by none of the above (no authors, no #p, no #d) is
//     anchored only by #e (event references), #i (conversation ids: sha256 of
//     two public keys, which anyone can compute) or other tags the rule cannot
//     tie to P, or by nothing at all. In enforce it is narrowed to P: #p:[P] is
//     added (scopeNeedsNarrowing, Relay.scopeNarrow), so it returns only events
//     addressed to P, for the history query and the live subscription alike.
//     The tags it names are kept and narrow further.
//
// When the membership of a #p value cannot be determined - a membership table
// is missing (the group or channel service has not created it yet) or the
// lookup failed - the filter is a scope-unavailable hit: enforce refuses it,
// shadow logs it. Filters that do not need membership (own events, ids,
// kind-0, filters narrowed to P) are not affected. A missing table is tried again at most every
// scopeSourceRetry and a set read without it expires after the same interval,
// so the rule recovers without a restart once the table exists. While the set
// of a new pubkey is still loading (asynchronous load, or the synchronous
// wait timed out) the request is not judged (NOSTR_RELAY_SCOPE_SYNC_WAIT).

const (
	scopeRuleAuthors    = "scope-authors"
	scopeRuleP          = "scope-p"
	scopeRuleD          = "scope-d"
	scopeRuleDeprecated = "scope-deprecated"
	// scopeRuleNarrow: a filter not limited to the requester by authors, #p
	// or #d; served with #p:[P] added in enforce (see scopeNeedsNarrowing).
	scopeRuleNarrow = "scope-narrow"
	// scopeRuleUnavailable: a #p value whose membership could not be
	// determined (a membership table is missing or the lookup failed).
	scopeRuleUnavailable = "scope-unavailable"

	policyReasonScope = "blocked: filter not accepted"

	scopeCacheMaxKeys = 100000
	// scopeMissReloadTimeout bounds the inline reload done when a #p value is
	// missing from a cached set (see scopeCache).
	scopeMissReloadTimeout = 2 * time.Second
	kindGroupAlias         = 39305
	kindChatState          = 39302
)

// scopeSource loads the allowed set for a pubkey.
// When some of its tables are not available, Load returns the set it could
// read together with a *scopeIncompleteError; the cache keeps that set marked
// incomplete (see splitIncomplete).
type scopeSource interface {
	Load(ctx context.Context, pubkey string) (map[string]struct{}, error)
}

// dbScopeSource reads the membership tables through the relay's database.
type dbScopeSource struct {
	db                 func() *sqlx.DB
	groupSchema        string // relay-maintained legacy table (moss_api.group_memberships)
	groupServiceSchema string // server-managed groups (mosavi_group.*)
	channelSchema      string
	timeout            time.Duration

	// queries whose table did not exist at the last attempt. They are
	// skipped for a while and tried again (the group and channel services
	// may create their tables after the relay started); a set loaded while
	// any of them is skipped is incomplete.
	missing missingTables
}

// isMissingRelation reports the driver-specific "table does not exist" error.
func isMissingRelation(err error) bool {
	msg := err.Error()
	return strings.Contains(msg, "does not exist") || strings.Contains(msg, "no such table")
}

// scopeSourceRetry is how long a query whose table was missing is skipped
// before it is tried again.
const scopeSourceRetry = 30 * time.Second

// missingTables remembers the queries whose table did not exist, with the
// time of that attempt. A remembered query is skipped until retry has passed
// and then tried again, so a table created after the relay started is picked
// up without a restart, while a table that stays missing costs at most one
// failed query per retry interval. The zero value is ready to use.
type missingTables struct {
	mu    sync.Mutex
	at    map[string]time.Time
	retry time.Duration    // 0: scopeSourceRetry
	now   func() time.Time // nil: time.Now
}

func (m *missingTables) clock() time.Time {
	if m.now != nil {
		return m.now()
	}
	return time.Now()
}

func (m *missingTables) interval() time.Duration {
	if m.retry > 0 {
		return m.retry
	}
	return scopeSourceRetry
}

// skip reports whether q is to be skipped now: its table was missing at an
// attempt less than the retry interval ago.
func (m *missingTables) skip(q string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	at, ok := m.at[q]
	return ok && m.clock().Sub(at) < m.interval()
}

// markMissing records a failed attempt of q and reports whether q was known
// to be present before (the caller logs only that transition).
func (m *missingTables) markMissing(q string) (first bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.at == nil {
		m.at = map[string]time.Time{}
	}
	_, known := m.at[q]
	m.at[q] = m.clock()
	return !known
}

// markPresent forgets q after a successful query and reports whether it had
// been missing.
func (m *missingTables) markPresent(q string) (was bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.at[q]; !ok {
		return false
	}
	delete(m.at, q)
	return true
}

// errScopeIncomplete reports that a requested value is not in S(P) while
// S(P) was loaded without some of its sources (a table was missing): the
// value may be in the missing part, so membership is unknown.
var errScopeIncomplete = errors.New("scope membership incomplete: a membership source is not available")

// scopeIncompleteError is returned by a source together with a usable set
// when some of its queries were skipped because their table was missing.
type scopeIncompleteError struct{ skipped int }

func (e *scopeIncompleteError) Error() string {
	return fmt.Sprintf("scope membership incomplete: %d source(s) not available", e.skipped)
}

// splitIncomplete turns a source's incomplete result into a usable set
// marked incomplete; any other error is returned as is.
func splitIncomplete(err error) (incomplete bool, rest error) {
	var ie *scopeIncompleteError
	if errors.As(err, &ie) {
		return true, nil
	}
	return false, err
}

// changeLogShardsQuery joins the member's key versions with the sharded
// change log (group_change_log_0 .. group_change_log_f) to obtain gen pubkeys.
func changeLogShardsQuery(schema string) string {
	// The member's key versions are materialized once (group_gen_keys has no
	// member_pubkey index, so this is a single scan) and each shard is then
	// joined through its (trace_id, group_id, change_type) index.
	parts := make([]string, 0, 16)
	for _, h := range "0123456789abcdef" {
		parts = append(parts, fmt.Sprintf(`SELECT c.gen_pubkey FROM mine m
			JOIN %s.group_change_log_%c c ON c.group_id = m.group_id AND c.trace_id = m.trace_id AND c.change_type = 'genkey'
			WHERE substr(m.group_id, 1, 1) = '%c' AND c.gen_pubkey IS NOT NULL`, schema, h, h))
	}
	return fmt.Sprintf(`WITH mine AS MATERIALIZED (SELECT group_id, trace_id FROM %s.group_gen_keys WHERE member_pubkey = $1) `, schema) +
		strings.Join(parts, " UNION ")
}

// scopeQueries lists the membership queries, each returning one string
// column with values that belong to the requester's allowed set. A query
// error fails the whole lookup rather than producing a partial set; only a
// missing table is skipped, and the set is then marked incomplete.
func (s *dbScopeSource) queries() []string {
	gs, ls, cs := s.groupServiceSchema, s.groupSchema, s.channelSchema
	return []string{
		// legacy relay table: gen pubkeys and group ids
		fmt.Sprintf(`SELECT gen_pubkey FROM %s.group_memberships WHERE member_pubkey = $1`, ls),
		fmt.Sprintf(`SELECT group_id FROM %s.group_memberships WHERE member_pubkey = $1`, ls),
		// server-managed groups: gen pubkeys of the key versions the member
		// holds. group_change_log is sharded into 16 tables by the first hex
		// character of group_id.
		changeLogShardsQuery(gs),
		fmt.Sprintf(`SELECT i.gen_pubkey FROM %s.group_gen_keys k
			JOIN %s.group_metadata_event_index i ON i.group_id = k.group_id AND i.ver = k.ver
			WHERE k.member_pubkey = $1 AND i.gen_pubkey IS NOT NULL`, gs, gs),
		fmt.Sprintf(`SELECT group_id FROM %s.group_members WHERE member_pubkey = $1`, gs),
		fmt.Sprintf(`SELECT group_id FROM %s.group_gen_keys WHERE member_pubkey = $1`, gs),
		// channels the member is currently in
		fmt.Sprintf(`SELECT channel_id FROM %s.channel_members WHERE pubkey = $1 AND left_at IS NULL`, cs),
	}
}

func (s *dbScopeSource) Load(ctx context.Context, pubkey string) (map[string]struct{}, error) {
	db := s.db()
	if db == nil {
		return nil, errors.New("no database")
	}
	cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), s.timeout)
	defer cancel()

	set := map[string]struct{}{pubkey: {}}
	skipped := 0
	for _, q := range s.queries() {
		skip, err := s.runScopeQuery(cctx, db, q, pubkey, func(v string) { set[v] = struct{}{} })
		if err != nil {
			return nil, err
		}
		if skip {
			skipped++
		}
	}
	if skipped > 0 {
		return set, &scopeIncompleteError{skipped: skipped}
	}
	return set, nil
}

type scopeEntry struct {
	set    map[string]struct{}
	loaded time.Time
	// incomplete marks a set loaded while a membership source was not
	// available: a value missing from it is unknown, not out of scope. Such
	// an entry expires after scopeSourceRetry instead of the cache TTL.
	incomplete bool

	// The fields below are only set when scope invalidation
	// (NOSTR_RELAY_SCOPE_INVAL=on) or the left-records shadow
	// (NOSTR_RELAY_SCOPE_LEFT_SHADOW=on) is enabled; see scope_inval.go and
	// scope_left_shadow.go.
	//
	// readAt is when the read that produced set began.
	readAt time.Time
	// stale marks an entry whose membership changed after it was read; the
	// next get/contains reloads it.
	stale bool
	// invAt is the time of the latest invalidation (lag guard anchor).
	invAt time.Time
	// leftOnly holds the values of set that come only from records the
	// requester has left (value -> value type).
	leftOnly map[string]string
}

// scopeCache memoizes S(P). A value missing from a cached set triggers one
// inline reload when the entry is older than refreshAfter (a per-pubkey
// cooldown against clients probing with bogus values), so a freshly joined
// group or channel is accepted on the request that first mentions it. The
// reload is synchronous because the join usually happened milliseconds
// before the subscription; a background refresh would reject this request
// and most clients never retry after CLOSED.
type scopeCache struct {
	src          scopeSource
	ttl          time.Duration
	refreshAfter time.Duration
	now          func() time.Time
	// sync forces loads to run inline (tests); production loads in the
	// background so a cache miss never delays the request.
	sync bool
	// syncWait > 0 makes a request whose pubkey has no cached set wait for
	// the (background) load, up to syncWait, so the first query of a new key
	// is judged too (NOSTR_RELAY_SCOPE_SYNC_WAIT=on). On timeout or load
	// failure the request is not judged (open), as with syncWait == 0, and
	// the outcome is logged. 0 keeps the asynchronous behaviour: the first
	// request of an unknown pubkey is never judged.
	syncWait time.Duration

	mu        sync.Mutex
	entries   map[string]scopeEntry
	loading   map[string]*scopeLoad
	lastPrune time.Time
	onError   func(error)

	// inval is non-nil when NOSTR_RELAY_SCOPE_INVAL=on (scope_inval.go).
	// When nil every load path behaves exactly as before.
	inval *scopeInvalState
	// leftShadow loads the left-records split for the left-records shadow log
	// (NOSTR_RELAY_SCOPE_LEFT_SHADOW=on, scope_left_shadow.go).
	leftShadow bool
}

// scopeLoad is one in-flight load; done is closed when it finishes.
type scopeLoad struct {
	done  chan struct{}
	entry scopeEntry
	err   error
	dur   time.Duration

	// invalidation only (guarded by scopeCache.mu): start is when the read
	// may begin (creation time, or later under the lag guard); invalidated
	// is set when an invalidation arrives while the load runs, so its result
	// is stored as stale.
	start       time.Time
	invalidated bool
	invAt       time.Time
}

// errScopePending reports that the allowed set is still being loaded; the
// caller treats the request as in scope for now.
var errScopePending = errors.New("scope membership not loaded yet")

// errScopeWaitTimeout reports that a synchronous wait for the allowed set ran
// out; like errScopePending the request is not judged (fail open).
var errScopeWaitTimeout = errors.New("scope membership load wait timed out")

// scope_wait outcomes logged by the synchronous wait (field names shared with
// the planned exposure shadow log: scope_wait / scope_load_ms).
const (
	scopeWaitWaited  = "waited"
	scopeWaitTimeout = "timeout"
	scopeWaitError   = "error"
)

func newScopeCache(src scopeSource, ttl, refreshAfter time.Duration) *scopeCache {
	return &scopeCache{src: src, ttl: ttl, refreshAfter: refreshAfter, now: time.Now, entries: make(map[string]scopeEntry), loading: make(map[string]*scopeLoad)}
}

func (c *scopeCache) load(ctx context.Context, pubkey string) (scopeEntry, error) {
	if c.inval != nil || c.leftShadow {
		return c.loadTracked(ctx, pubkey, nil) // scope_inval.go
	}
	set, err := c.src.Load(ctx, pubkey)
	incomplete, err := splitIncomplete(err)
	if err != nil {
		return scopeEntry{}, err
	}
	e := scopeEntry{set: set, loaded: c.now(), incomplete: incomplete}
	c.mu.Lock()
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

// startLoad loads the set inline (sync) or in the background (at most one
// load per pubkey in flight). In the background case it returns
// errScopePending, unless wait is set and syncWait > 0: then it waits for
// the load up to syncWait and returns its result, errScopeWaitTimeout, or the
// load error. The load itself is never cancelled by the wait, so a timed-out
// request still warms the cache for the next one.
func (c *scopeCache) startLoad(ctx context.Context, pubkey string, wait bool) (scopeEntry, error) {
	if c.sync {
		return c.load(ctx, pubkey)
	}
	if c.inval != nil {
		return c.startLoadInval(ctx, pubkey, wait) // scope_inval.go
	}
	c.mu.Lock()
	l, inflight := c.loading[pubkey]
	if !inflight {
		l = &scopeLoad{done: make(chan struct{})}
		c.loading[pubkey] = l
	}
	c.mu.Unlock()
	if !inflight {
		bg := context.WithoutCancel(ctx)
		go func() {
			start := time.Now()
			e, err := c.load(bg, pubkey)
			l.entry, l.err, l.dur = e, err, time.Since(start)
			c.mu.Lock()
			delete(c.loading, pubkey)
			c.mu.Unlock()
			close(l.done)
			if err != nil && c.onError != nil {
				c.onError(err)
			}
		}()
	}
	if !wait || c.syncWait <= 0 {
		return scopeEntry{}, errScopePending
	}
	return c.waitLoad(ctx, pubkey, l)
}

// waitLoad blocks until l finishes, syncWait elapses, or ctx ends, and logs
// the outcome (scope_wait=waited|timeout|error).
func (c *scopeCache) waitLoad(ctx context.Context, pubkey string, l *scopeLoad) (scopeEntry, error) {
	start := time.Now()
	timer := time.NewTimer(c.syncWait)
	defer timer.Stop()
	select {
	case <-l.done:
		waited := time.Since(start)
		if l.err != nil {
			logScopeWait(ctx, pubkey, scopeWaitError, waited, c.syncWait, l.dur, l.err)
			return scopeEntry{}, l.err
		}
		logScopeWait(ctx, pubkey, scopeWaitWaited, waited, c.syncWait, l.dur, nil)
		return l.entry, nil
	case <-timer.C:
		logScopeWait(ctx, pubkey, scopeWaitTimeout, time.Since(start), c.syncWait, -1, nil)
		return scopeEntry{}, errScopeWaitTimeout
	case <-ctx.Done():
		logScopeWait(ctx, pubkey, scopeWaitError, time.Since(start), c.syncWait, -1, ctx.Err())
		return scopeEntry{}, ctx.Err()
	}
}

// scopeWaitWarnLimiter bounds the WARN lines of waits that timed out or
// failed (a slow or failing database makes every first request of a pubkey
// wait): one per 30 s with the number suppressed.
var scopeWaitWarnLimiter = logLimiter{every: 30 * time.Second}

// logScopeWait logs a synchronous wait: every outcome is counted in
// policy_stats; a completed wait and a client that went away are DEBUG, a
// timeout or a load error a rate-limited WARN. loadDur < 0 means the load had
// not finished; scope_load_ms is then omitted.
func logScopeWait(ctx context.Context, pubkey, outcome string, waited, limit, loadDur time.Duration, err error) {
	policyStats.add("scope_wait." + outcome)
	attrs := []any{
		"action", "scope_wait", "scope_wait", outcome, "path", relayer.GetQueryPath(ctx), "pubkey", logmask.Pubkey(pubkey),
		"scope_wait_ms", waited.Milliseconds(), "scope_wait_limit_ms", limit.Milliseconds(),
	}
	if loadDur >= 0 {
		attrs = append(attrs, "scope_load_ms", loadDur.Milliseconds())
	}
	if err != nil {
		attrs = append(attrs, "error", errText(err))
	}
	if outcome == scopeWaitWaited || errors.Is(err, context.Canceled) {
		slog.DebugContext(ctx, "query_policy", attrs...)
		return
	}
	ok, suppressed := scopeWaitWarnLimiter.allow(time.Now())
	if !ok {
		slog.DebugContext(ctx, "query_policy", attrs...)
		return
	}
	slog.WarnContext(ctx, "query_policy", append(attrs, "suppressed", suppressed)...)
}

// fresh reports whether e is within its lifetime: the cache TTL, or
// scopeSourceRetry for an incomplete set, so a set read while a source was
// missing is read again soon after the source appears.
func (c *scopeCache) fresh(e scopeEntry) bool {
	ttl := c.ttl
	if e.incomplete && scopeSourceRetry < ttl {
		ttl = scopeSourceRetry
	}
	return c.now().Sub(e.loaded) < ttl
}

// missResult is the answer for a value not found in e: out of scope for a
// complete set, unknown (errScopeIncomplete) for an incomplete one.
func missResult(e scopeEntry) (bool, error) {
	if e.incomplete {
		return false, errScopeIncomplete
	}
	return false, nil
}

func (c *scopeCache) get(ctx context.Context, pubkey string) (scopeEntry, error) {
	if c.inval != nil {
		return c.getInval(ctx, pubkey) // scope_inval.go
	}
	c.mu.Lock()
	e, ok := c.entries[pubkey]
	c.mu.Unlock()
	if ok && c.fresh(e) {
		return e, nil
	}
	if ok {
		// stale but usable: serve it and refresh in the background
		c.startLoad(ctx, pubkey, false)
		return e, nil
	}
	return c.startLoad(ctx, pubkey, true)
}

// contains reports whether value is in S(pubkey), refreshing once on a miss.
// A miss on an incomplete set returns errScopeIncomplete.
func (c *scopeCache) contains(ctx context.Context, pubkey, value string) (bool, error) {
	if c.inval != nil {
		return c.containsInval(ctx, pubkey, value) // scope_inval.go
	}
	e, err := c.get(ctx, pubkey)
	if err != nil {
		return false, err
	}
	if _, ok := e.set[value]; ok {
		return true, nil
	}
	if c.now().Sub(e.loaded) < c.refreshAfter {
		return missResult(e)
	}
	// a miss on an entry older than refreshAfter: reload inline, then
	// re-check. Bounded so a slow lookup cannot stall the request for long;
	// on timeout the error propagates (the scope rule then treats the
	// membership as unknown).
	rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), scopeMissReloadTimeout)
	defer cancel()
	e, err = c.load(rctx, pubkey)
	if err != nil {
		return false, err
	}
	if _, ok := e.set[value]; ok {
		return true, nil
	}
	return missResult(e)
}

type scopeRule struct {
	mode  string
	cache *scopeCache
	// servicePubkeys are server-side publishers (Mosavi-Api-Service request key, group
	// bot). Their events are addressed to users via #p / #i, so a query with
	// such an author must still be narrowed by #p or #i.
	servicePubkeys map[string]struct{}
	// observeKinds are kinds whose violations are logged but never rejected
	// (legacy clients still send filters the rule cannot verify). A filter is
	// observe-only when every kind it asks for is in this set; a mixed filter
	// is judged normally so an exempt kind cannot be used to smuggle others.
	observeKinds map[int]struct{}

	warnMu   sync.Mutex
	lastWarn time.Time
}

type scopeHit struct {
	rule      string
	value     string
	filterIdx int
	observe   bool // log only, never reject
}

// observed reports whether every kind of f is observe-only.
func (s *scopeRule) observed(f nostr.Filter) bool {
	if len(f.Kinds) == 0 || len(s.observeKinds) == 0 {
		return false
	}
	for _, k := range f.Kinds {
		if _, ok := s.observeKinds[k]; !ok {
			return false
		}
	}
	return true
}

// check returns the first scope violation, or nil, marking it observe-only
// when the offending filter asks only for observe-only kinds. An error means
// the membership data could not be loaded; the caller must not reject on it.
func (s *scopeRule) check(ctx context.Context, pubkey string, filters nostr.Filters) (*scopeHit, error) {
	return s.checkDetail(ctx, pubkey, filters, nil)
}

// scopeCheckInfo receives the per-filter detail the exposure rewrite needs
// (exposure.go): which filters are observe-only violations, and whether the
// judgement was cut short because S(P) was not available.
type scopeCheckInfo struct {
	ran         bool  // the scope rule ran for this request (set by evaluate)
	observed    []int // indices of observe-only violating filters, ascending
	unavailable bool  // S(P) not available (loading, wait timed out, load error)
}

// violationState is the per-check scratch shared with violation().
type violationState struct {
	drops   []leftShadowDrop // left-records shadow only (scope_left_shadow.go)
	pending bool             // S(P) not available; remaining filters not judged
	// unknown: membership of a #p value could not be determined (a source
	// table is missing or the lookup failed); reported as a scope-unavailable
	// hit
	unknown bool
}

// checkDetail is check that also fills info (when non-nil). The verdict is
// identical to check's.
func (s *scopeRule) checkDetail(ctx context.Context, pubkey string, filters nostr.Filters, info *scopeCheckInfo) (*scopeHit, error) {
	var observed *scopeHit
	var st violationState
	for start := 0; start < len(filters); {
		hit, err := s.violation(ctx, pubkey, filters[start:], start, &st)
		if err != nil {
			return nil, err
		}
		if hit == nil {
			break
		}
		hit.filterIdx += start
		if !s.observed(filters[hit.filterIdx]) {
			if info != nil {
				s.collectObservedAfter(ctx, pubkey, filters, hit.filterIdx+1, info)
				// unknown membership: the exposure rewrite follows its
				// on-scope-error setting for this request
				info.unavailable = info.unavailable || st.unknown
			}
			return hit, nil // a real violation outranks any observe-only one
		}
		hit.observe = true
		if observed == nil {
			observed = hit
		}
		if info != nil {
			info.observed = append(info.observed, hit.filterIdx)
		}
		start = hit.filterIdx + 1 // keep judging the remaining filters
	}
	if info != nil {
		info.unavailable = st.pending || st.unknown
	}
	s.logLeftShadow(ctx, pubkey, filters, st.drops)
	return observed, nil
}

// collectObservedAfter keeps judging filters[start:] after a real violation,
// only to record the remaining observe-only violations in info: when the
// scope rule or the policy runs in shadow the request is still served, and
// the exposure rewrite (rule observe) needs every observe-only filter, not
// just those before the real violation. The verdict is already decided and
// is not changed. Left-records shadow drops found here are discarded so the
// left-records log stays as it was. When S(P) is not available or a lookup
// fails, collecting stops and info is left as it was before (the indices
// already collected keep being rewritten; info.unavailable is not set, so
// the rules for the other filters are not switched off by this extra pass).
func (s *scopeRule) collectObservedAfter(ctx context.Context, pubkey string, filters nostr.Filters, start int, info *scopeCheckInfo) {
	var st violationState
	for start < len(filters) {
		hit, err := s.violation(ctx, pubkey, filters[start:], start, &st)
		if err != nil || hit == nil {
			return
		}
		hit.filterIdx += start
		if s.observed(filters[hit.filterIdx]) {
			info.observed = append(info.observed, hit.filterIdx)
		}
		start = hit.filterIdx + 1
	}
}

func hasEmptyTagList(f nostr.Filter) bool {
	for _, vals := range f.Tags {
		if len(vals) == 0 {
			return true
		}
	}
	return false
}

// scopeNeedsNarrowing reports whether f is not limited to what concerns the
// requester by anything the scope rule judges: it has no ids, is not a kind-0
// profile filter, has no empty tag list (which matches nothing), no authors
// (authors == [P] is P's own events; any other authors list is judged by
// violation), no #p (every value must be in S(P)) and no #d (every value must
// be P). What is left is anchored only by #e, #i or other tags whose values
// the rule cannot tie to P (an event id, a conversation hash anyone can
// compute from two public keys, a channel or user id written under another
// tag name), or not anchored at all. Such a filter is served with #p:[P]
// added (Relay.scopeNarrow): it then returns only events addressed to P.
func scopeNeedsNarrowing(f nostr.Filter) bool {
	if len(f.IDs) > 0 {
		return false
	}
	if len(f.Kinds) == 1 && f.Kinds[0] == 0 {
		return false
	}
	if hasEmptyTagList(f) || len(f.Authors) > 0 {
		return false
	}
	if _, ok := f.Tags["p"]; ok {
		return false
	}
	if _, ok := f.Tags["d"]; ok {
		return false
	}
	return true
}

// violation returns the first violation in filters. offset is the index of
// filters[0] in the request; st.drops collects left-records shadow observations (left
// untouched unless the left-records shadow is on) and st.pending is set when
// S(P) was not available (the request is then not judged).
func (s *scopeRule) violation(ctx context.Context, pubkey string, filters nostr.Filters, offset int, st *violationState) (*scopeHit, error) {
	for i, f := range filters {
		if len(f.IDs) > 0 {
			continue
		}
		if len(f.Kinds) == 1 && f.Kinds[0] == 0 {
			continue // profiles are public; kind-0 has its own budget
		}
		if slices.Contains(f.Kinds, kindGroupAlias) {
			return &scopeHit{rule: scopeRuleDeprecated, value: "39305", filterIdx: i}, nil
		}
		if hasEmptyTagList(f) {
			continue // an empty tag list matches nothing (store rejects it), so nothing can leak
		}
		// #i is not an exemption: its value is sha256 of two public keys,
		// which anyone can compute. A filter with #i is judged like any other
		// (authors, #p, #d below) and, when none of them limits it to P,
		// narrowed to P (scopeNeedsNarrowing).
		if slices.Contains(f.Kinds, kindChatState) && !(len(f.Authors) == 1 && f.Authors[0] == pubkey) {
			// own chat state: authors must be exactly the requester
			v := ""
			if len(f.Authors) > 0 {
				v = f.Authors[0]
			}
			return &scopeHit{rule: scopeRuleAuthors, value: v, filterIdx: i}, nil
		}

		for _, d := range f.Tags["d"] {
			if d != pubkey {
				return &scopeHit{rule: scopeRuleD, value: d, filterIdx: i}, nil
			}
		}

		authorsSelf := len(f.Authors) == 1 && f.Authors[0] == pubkey
		authorsService := len(f.Authors) > 0
		for _, a := range f.Authors {
			if _, ok := s.servicePubkeys[a]; !ok {
				authorsService = false
				break
			}
		}
		pTags, hasP := f.Tags["p"]
		hasAnyP := hasP && len(pTags) > 0
		if authorsService && !hasAnyP {
			if hasP && len(pTags) == 0 {
				continue // an empty #p matches nothing
			}
			return &scopeHit{rule: scopeRuleAuthors, value: f.Authors[0], filterIdx: i}, nil
		}
		if !authorsSelf && (len(f.Authors) > 0 || !hasAnyP) {
			// someone else's events, or no recipient constraint at all
			if len(f.Authors) > 0 && !hasAnyP {
				v := f.Authors[0]
				if len(f.Authors) > 1 {
					v = fmt.Sprintf("%s (+%d)", v, len(f.Authors)-1)
				}
				return &scopeHit{rule: scopeRuleAuthors, value: v, filterIdx: i}, nil
			}
			if !hasAnyP {
				// no authors and no #p: #d was checked above; anything else
				// (#e, #i, other tags, nothing) is narrowed to P in enforce
				continue
			}
		}
		if !authorsSelf {
			for _, v := range pTags {
				ok, err := s.cache.contains(ctx, pubkey, v)
				if errors.Is(err, errScopePending) || errors.Is(err, errScopeWaitTimeout) {
					st.pending = true
					return nil, nil // set still loading; do not judge this request
				}
				if err != nil {
					// Membership of v cannot be determined: a source table
					// is missing or the lookup failed. The filter needs it,
					// so it is not served as if the set were known: enforce
					// refuses, shadow logs. The source is retried on later
					// lookups.
					if !errors.Is(err, errScopeIncomplete) {
						s.warn(ctx, err)
					}
					st.unknown = true
					return &scopeHit{rule: scopeRuleUnavailable, value: v, filterIdx: i}, nil
				}
				if !ok {
					return &scopeHit{rule: scopeRuleP, value: v, filterIdx: i}, nil
				}
			}
			if s.cache.leftShadow {
				s.collectLeftShadow(pubkey, f, offset+i, pTags, &st.drops)
			}
		}

	}
	return nil, nil
}

func (s *scopeRule) warn(ctx context.Context, err error) {
	s.warnMu.Lock()
	defer s.warnMu.Unlock()
	if time.Since(s.lastWarn) < redisWarnEvery {
		return
	}
	s.lastWarn = time.Now()
	slog.WarnContext(ctx, "query_policy scope lookup failed; rule skipped", "error", errText(err))
}

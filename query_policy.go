package main

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/MosaviOrg/Mosavi-Relay-Service/internal/logmask"
	"github.com/MosaviOrg/Mosavi-Relay-Service/relayer/v2"
	"github.com/nbd-wtf/go-nostr"
	redis "github.com/redis/go-redis/v9"
)

// Query policy: decides whether a set of REQ/COUNT/HTTP filters is served.
//
// The blocklist is checked first and is enforced in every mode: it is a manual
// operator decision, not a heuristic. The remaining rules run in order (first
// hit wins) and are subject to NOSTR_RELAY_QUERY_POLICY_MODE:
//  1. any filter with a non-empty search field
//  2. anchor rule: a filter with ids passes as is; otherwise it needs kinds and
//     at least one anchor (authors, or a #p / #e / #i / #d tag key, even when the
//     tag list is empty, since an empty tag list matches nothing)
//  3. kind-0 profile budget per requesting pubkey, charged by number of authors
//
// NOSTR_RELAY_QUERY_POLICY_MODE selects off (skip rules 1-3), shadow (log what
// would be rejected but serve it) or enforce.
//
// A request without identity (no NIP-42 AUTH and no edge-supplied pubkey)
// has no allowed set and no pubkey of its own. NOSTR_RELAY_ANON_QUERY_MODE
// (off | shadow | enforce, default shadow) applies the strictest rule to it:
// only fetch by event id and kind-0 profiles are in scope, and the kind-0
// budget is charged to one shared anonymous bucket
// (NOSTR_RELAY_KIND0_LIMIT_ANON per window). off keeps the previous
// behaviour (no scope check, no budget for such requests).
//
// The anonymous mode takes effect on its own: a request without identity is
// judged by the whole chain (rules 1-3 and the anonymous rules) in the
// stricter of the two modes, so NOSTR_RELAY_ANON_QUERY_MODE=enforce rejects
// even while NOSTR_RELAY_QUERY_POLICY_MODE is shadow or off.
//
// The identity is only as trustworthy as the network in front of the relay:
// the edge-supplied pubkey (the "pubkey" header) is taken as sent. The
// security boundary is that only the gateway and internal services can reach
// the relay; these rules limit what a request may ask for, not who sent it.

const (
	policyModeOff     = "off"
	policyModeShadow  = "shadow"
	policyModeEnforce = "enforce"

	// Reasons sent to clients are deliberately generic so a rejected request
	// does not reveal which rule tripped or where the thresholds are. The
	// specific rule is only in the server log ("rule" attribute).
	policyReasonBlocked   = "blocked: not allowed"
	policyReasonSearch    = "blocked: filter not accepted"
	policyReasonNoKinds   = "blocked: filter not accepted"
	policyReasonNoAnchor  = "blocked: filter not accepted"
	policyReasonAuthors   = "blocked: filter not accepted"
	policyReasonKind0Rate = "rate-limited: too many requests"

	memLimiterMaxKeys    = 100000
	memLimiterPruneEvery = time.Minute
	redisWarnEvery       = time.Minute

	// Rules and the shared kind-0 bucket for requests without identity.
	// Pubkey buckets are keyed "pk:<hex>", so the anonymous key cannot
	// collide with them.
	anonRuleScope   = "scope-anonymous"
	anonRuleKind0   = "kind0-anonymous"
	anonLimiterKey  = "anon"
	anonKind0Limit  = 1000
	anonModeEnvName = "NOSTR_RELAY_ANON_QUERY_MODE"
)

// anchorTags are the tag filters that narrow a query to concrete objects.
var anchorTags = []string{"p", "e", "i", "d"}

// windowLimiter charges cost against key within a fixed window and returns the
// running total for that window.
type windowLimiter interface {
	Add(ctx context.Context, key string, cost int64, window time.Duration) (int64, error)
}

func windowBucket(now time.Time, window time.Duration) int64 {
	secs := int64(window / time.Second)
	if secs <= 0 {
		secs = 1
	}
	return now.Unix() / secs
}

// memLimiter is the in-process fallback. Entries from past windows are pruned
// periodically so a stream of fresh pubkeys cannot grow the map without bound.
type memLimiter struct {
	mu        sync.Mutex
	buckets   map[string]memBucket
	now       func() time.Time
	lastPrune time.Time
}

type memBucket struct {
	window int64
	count  int64
}

func newMemLimiter() *memLimiter {
	return &memLimiter{buckets: make(map[string]memBucket), now: time.Now}
}

func (m *memLimiter) Add(_ context.Context, key string, cost int64, window time.Duration) (int64, error) {
	now := m.now()
	bucket := windowBucket(now, window)

	m.mu.Lock()
	defer m.mu.Unlock()

	b := m.buckets[key]
	if b.window != bucket {
		b = memBucket{window: bucket}
	}
	b.count += cost
	m.buckets[key] = b

	if now.Sub(m.lastPrune) >= memLimiterPruneEvery || len(m.buckets) > memLimiterMaxKeys {
		for k, v := range m.buckets {
			if v.window < bucket {
				delete(m.buckets, k)
			}
		}
		m.lastPrune = now
	}
	return b.count, nil
}

// redisLimiter shares the window counters across relay instances. A Redis
// failure charges the local fallback instead so the policy never fails closed.
type redisLimiter struct {
	client   *redis.Client
	prefix   string
	timeout  time.Duration
	fallback *memLimiter

	warnMu   sync.Mutex
	lastWarn time.Time
}

func (r *redisLimiter) Add(ctx context.Context, key string, cost int64, window time.Duration) (int64, error) {
	bucket := windowBucket(time.Now(), window)
	rkey := fmt.Sprintf("%s:%s:%d", r.prefix, key, bucket)

	// The request context may be cancelled by a client disconnect while the
	// counter update is in flight; keep its values (trace ids) but not its
	// cancellation so the shared window stays accurate.
	cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), r.timeout)
	defer cancel()

	var incr *redis.IntCmd
	_, err := r.client.TxPipelined(cctx, func(p redis.Pipeliner) error {
		incr = p.IncrBy(cctx, rkey, cost)
		p.Expire(cctx, rkey, 2*window)
		return nil
	})
	if err != nil {
		r.warn(ctx, err)
		return r.fallback.Add(ctx, key, cost, window)
	}
	return incr.Val(), nil
}

func (r *redisLimiter) warn(ctx context.Context, err error) {
	r.warnMu.Lock()
	defer r.warnMu.Unlock()
	if time.Since(r.lastWarn) < redisWarnEvery {
		return
	}
	r.lastWarn = time.Now()
	slog.WarnContext(ctx, "query_policy redis error; using local counter", "error", errText(err))
}

type queryPolicy struct {
	mode                string
	perPubkey           int64
	window              time.Duration
	maxAuthorsPerFilter int
	lim                 windowLimiter
	backend             string
	botPubkey           string
	scope               *scopeRule
	// anonMode applies to requests without identity: off (or empty) skips
	// the anonymous rules, shadow logs their hits, enforce rejects.
	anonMode string
	// anonLimit is the kind-0 budget per window shared by all requests
	// without identity.
	anonLimit int64
}

// policyDecision describes the first rule a request tripped.
type policyDecision struct {
	ok        bool
	rule      string
	reason    string
	filterIdx int
	cost      int64
	count     int64
	limit     int64
	value     string // offending value for scope rules
	shadow    bool   // hit from a rule that runs in shadow mode on its own
	observe   bool   // hit on an observe-only kind: logged, never rejected
}

func envInt64(name string, def int64) int64 {
	if s := os.Getenv(name); s != "" {
		if n, err := strconv.ParseInt(s, 10, 64); err == nil && n >= 0 {
			return n
		}
	}
	return def
}

// loadQueryPolicyFromEnv builds the policy. It must run after
// initRedisPubSubFromEnv so the Redis client, when configured, is reused.
func (r *Relay) loadQueryPolicyFromEnv() {
	mode := policyModeFromEnv("NOSTR_RELAY_QUERY_POLICY_MODE")

	p := &queryPolicy{
		mode:                mode,
		perPubkey:           envInt64("NOSTR_RELAY_KIND0_LIMIT_PER_PUBKEY", 1000),
		window:              time.Duration(envInt64("NOSTR_RELAY_KIND0_WINDOW_SECS", 60)) * time.Second,
		maxAuthorsPerFilter: int(envInt64("NOSTR_RELAY_KIND0_MAX_AUTHORS_PER_FILTER", 500)),
	}
	if p.window <= 0 {
		p.window = time.Minute
	}
	p.anonMode = policyModeFromEnv(anonModeEnvName)
	p.anonLimit = envInt64("NOSTR_RELAY_KIND0_LIMIT_ANON", anonKind0Limit)

	mem := newMemLimiter()
	if r.redisClient != nil {
		p.lim = &redisLimiter{
			client:   r.redisClient,
			prefix:   "nostr-relay:qp:kind0",
			timeout:  time.Duration(envInt64("NOSTR_RELAY_KIND0_REDIS_TIMEOUT_MS", 200)) * time.Millisecond,
			fallback: mem,
		}
		p.backend = "redis"
	} else {
		p.lim = mem
		p.backend = "memory"
		// modeFor("") is the stricter of the two modes, so this also covers
		// an anonymous mode that runs while the query policy is off.
		if p.modeFor("") != policyModeOff {
			slog.Warn("query_policy using in-memory counters; the kind-0 budget is per instance, not shared")
		}
	}

	if r.botPrivateKey != "" {
		if pk, err := nostr.GetPublicKey(r.botPrivateKey); err == nil {
			p.botPubkey = pk
		} else {
			// err is not logged: a hex decode error of the configured private key can echo characters of it.
			slog.Warn("query_policy could not derive bot pubkey")
		}
	}

	scopeMode := policyModeFromEnv("NOSTR_RELAY_SCOPE_MODE")
	channelSchema := os.Getenv("NOSTR_RELAY_CHANNEL_SCHEMA")
	if channelSchema == "" {
		channelSchema = "mosavi_channel"
	}
	groupServiceSchema := os.Getenv("NOSTR_RELAY_GROUP_SERVICE_SCHEMA")
	if groupServiceSchema == "" {
		groupServiceSchema = "mosavi_group"
	}
	servicePubkeys := map[string]struct{}{}
	for _, k := range strings.Split(os.Getenv("NOSTR_RELAY_SERVICE_PUBKEYS"), ",") {
		if k = strings.TrimSpace(k); k != "" {
			servicePubkeys[k] = struct{}{}
		}
	}
	if p.botPubkey != "" {
		servicePubkeys[p.botPubkey] = struct{}{}
	}
	observeKinds := map[int]struct{}{}
	observeEnv, observeSet := os.LookupEnv("NOSTR_RELAY_SCOPE_OBSERVE_KINDS")
	if !observeSet {
		observeEnv = "1059,1004,1405,32042,5"
	}
	for _, k := range strings.Split(observeEnv, ",") {
		if n, err := strconv.Atoi(strings.TrimSpace(k)); err == nil {
			observeKinds[n] = struct{}{}
		}
	}
	scope := &scopeRule{
		mode:           scopeMode,
		servicePubkeys: servicePubkeys,
		observeKinds:   observeKinds,
	}
	scope.cache = newScopeCache(
		&dbScopeSource{
			db:                 r.ReaderDB,
			groupSchema:        r.GetGroupManagementSchema(),
			groupServiceSchema: groupServiceSchema,
			channelSchema:      channelSchema,
			timeout:            time.Duration(envInt64("NOSTR_RELAY_SCOPE_DB_TIMEOUT_MS", 5000)) * time.Millisecond,
		},
		time.Duration(envInt64("NOSTR_RELAY_SCOPE_CACHE_SECS", 300))*time.Second,
		time.Duration(envInt64("NOSTR_RELAY_SCOPE_REFRESH_SECS", 1))*time.Second,
	)
	scope.cache.onError = func(err error) { scope.warn(context.Background(), err) }
	scope.cache.syncWait = scopeSyncWaitFromEnv()
	p.scope = scope

	r.policy = p
	slog.Info("query_policy configured",
		"mode", p.mode,
		"backend", p.backend,
		"per_pubkey", p.perPubkey,
		"window_s", int64(p.window/time.Second),
		"max_authors_per_filter", p.maxAuthorsPerFilter,
		"bot_pubkey_set", p.botPubkey != "",
		"scope_mode", scopeMode,
		"channel_schema", channelSchema,
		"group_service_schema", groupServiceSchema,
		"service_pubkeys", len(servicePubkeys),
		"scope_observe_kinds", observeEnv,
		"scope_sync_wait_ms", scope.cache.syncWait.Milliseconds(),
		"anon_mode", p.anonMode,
		"anon_kind0_limit", p.anonLimit,
	)
}

// policyModeFromEnv reads an off / shadow / enforce switch. Unset is shadow;
// any other value is shadow too, with a warning.
func policyModeFromEnv(name string) string {
	v := os.Getenv(name)
	mode := strings.ToLower(strings.TrimSpace(v))
	switch mode {
	case policyModeOff, policyModeShadow, policyModeEnforce:
		return mode
	case "":
		return policyModeShadow
	}
	slog.Warn("policy mode must be off, shadow or enforce; using shadow", "name", name, "value", v)
	return policyModeShadow
}

// refusalLogLimiter lets one INFO line per minute through for each rule and
// masked pubkey; the other refusals of that key are DEBUG. Every refusal is
// counted in policy_stats.
var refusalLogLimiter = keyedLogLimiter{every: time.Minute, maxKeys: 4096}

// logRefusal logs a request refused by a policy (a client error): counted in
// policy_stats under statsKey, INFO at most once a minute per limitKey, DEBUG
// otherwise.
func logRefusal(ctx context.Context, statsKey, limitKey, msg string, attrs ...any) {
	policyStats.add(statsKey)
	level := slog.LevelDebug
	if ok, suppressed := refusalLogLimiter.allow(limitKey, time.Now()); ok {
		level = slog.LevelInfo
		attrs = append(attrs, "suppressed", suppressed)
	}
	slog.Log(ctx, level, msg, attrs...)
}

// logPolicyHit logs a per-request policy observation (shadow / observe /
// narrow): counted in policy_stats under statsKey, the line itself DEBUG.
func logPolicyHit(ctx context.Context, statsKey, msg string, attrs ...any) {
	policyStats.add(statsKey)
	slog.DebugContext(ctx, msg, attrs...)
}

const (
	scopeSyncWaitDefaultMS = 1500
	scopeSyncWaitMaxMS     = 5000
)

// scopeSyncWaitFromEnv returns how long a request waits for an unloaded S(P).
// NOSTR_RELAY_SCOPE_SYNC_WAIT=on enables the wait (default off: 0, the
// asynchronous behaviour where the first query of an unknown pubkey is not
// judged); NOSTR_RELAY_SCOPE_SYNC_WAIT_MS bounds it (default 1500, capped at
// 5000; 0 disables the wait like off).
func scopeSyncWaitFromEnv() time.Duration {
	switch strings.ToLower(strings.TrimSpace(os.Getenv("NOSTR_RELAY_SCOPE_SYNC_WAIT"))) {
	case "on":
	case "", "off":
		return 0
	default:
		slog.Warn("query_policy NOSTR_RELAY_SCOPE_SYNC_WAIT must be on or off; using off",
			"value", os.Getenv("NOSTR_RELAY_SCOPE_SYNC_WAIT"))
		return 0
	}
	ms := envInt64("NOSTR_RELAY_SCOPE_SYNC_WAIT_MS", scopeSyncWaitDefaultMS)
	if ms > scopeSyncWaitMaxMS {
		ms = scopeSyncWaitMaxMS
	}
	return time.Duration(ms) * time.Millisecond
}

func (r *Relay) isBlocked(pubkey string) bool {
	if pubkey == "" {
		return false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.blockedLocked(pubkey)
}

// filterHasAnchor reports whether a filter is narrowed to concrete objects.
// A present anchor tag key counts even when its list is empty: the store
// treats an empty tag set as matching nothing, whereas empty ids/authors lists
// are treated as "no condition" and therefore do not count.
func filterHasAnchor(f nostr.Filter) bool {
	if len(f.IDs) > 0 || len(f.Authors) > 0 {
		return true
	}
	for _, t := range anchorTags {
		if _, present := f.Tags[t]; present {
			return true
		}
	}
	return false
}

// hubTarget reports whether any filter targets the group bot as author or
// recipient. Such queries are only observed for now.
func (p *queryPolicy) hubTarget(filters nostr.Filters) string {
	if p.botPubkey == "" {
		return ""
	}
	for _, f := range filters {
		if slices.Contains(f.Authors, p.botPubkey) {
			return "authors"
		}
		if slices.Contains(f.Tags["p"], p.botPubkey) {
			return "#p"
		}
	}
	return ""
}

// evaluate runs the rule chain. Charging the kind-0 budget happens here even in
// shadow mode so shadow logs reflect real window totals. info (may be nil)
// receives the scope rule's per-filter detail for the exposure rewrite.
func (p *queryPolicy) evaluate(ctx context.Context, r *Relay, pubkey string, filters nostr.Filters, info *scopeCheckInfo) policyDecision {
	for i, f := range filters {
		if f.Search != "" {
			return policyDecision{rule: "search", reason: policyReasonSearch, filterIdx: i}
		}
	}

	for i, f := range filters {
		if len(f.IDs) > 0 {
			continue // fetch by event id is always narrow enough
		}
		if len(f.Kinds) == 0 {
			return policyDecision{rule: "no-kinds", reason: policyReasonNoKinds, filterIdx: i}
		}
		if !filterHasAnchor(f) {
			return policyDecision{rule: "no-anchor", reason: policyReasonNoAnchor, filterIdx: i}
		}
	}

	var scopeHit *policyDecision
	if pubkey == "" {
		if hit := p.anonScopeHit(filters); hit != nil {
			if !hit.shadow {
				return *hit
			}
			scopeHit = hit
		}
	} else if p.scope != nil && p.scope.mode != policyModeOff {
		hit, err := p.scope.checkDetail(ctx, pubkey, filters, info)
		if info != nil {
			info.ran = true
		}
		switch {
		case err != nil:
			if info != nil {
				info.unavailable = true
			}
			p.scope.warn(ctx, err)
		case hit != nil:
			d := policyDecision{rule: hit.rule, reason: policyReasonScope, filterIdx: hit.filterIdx, value: hit.value, shadow: p.scope.mode == policyModeShadow, observe: hit.observe}
			if !d.shadow && !d.observe {
				return d
			}
			scopeHit = &d
		}
	}

	var cost int64
	for i, f := range filters {
		if !slices.Contains(f.Kinds, 0) || len(f.Authors) == 0 {
			continue
		}
		if p.maxAuthorsPerFilter > 0 && len(f.Authors) > p.maxAuthorsPerFilter {
			return policyDecision{
				rule:      "kind0-authors",
				reason:    policyReasonAuthors,
				filterIdx: i,
				cost:      int64(len(f.Authors)),
				limit:     int64(p.maxAuthorsPerFilter),
			}
		}
		cost += int64(len(f.Authors))
	}
	// Requests with identity are charged to their own pubkey; requests
	// without identity to the shared anonymous bucket (only when the
	// anonymous rules are on).
	key, limit, rule, shadow := "pk:"+pubkey, p.perPubkey, "kind0-pubkey", false
	if pubkey == "" {
		key, limit, rule = anonLimiterKey, p.anonLimit, anonRuleKind0
		shadow = p.anonMode == policyModeShadow
		if !p.anonEnabled() {
			limit = 0
		}
	}
	if cost == 0 || limit <= 0 {
		if scopeHit != nil {
			return *scopeHit
		}
		return policyDecision{ok: true, cost: cost, filterIdx: -1}
	}

	count, _ := p.lim.Add(ctx, key, cost, p.window)
	if count > limit {
		d := policyDecision{
			rule:      rule,
			reason:    policyReasonKind0Rate,
			filterIdx: -1,
			cost:      cost,
			count:     count,
			limit:     limit,
			shadow:    shadow,
		}
		if !shadow || scopeHit == nil {
			return d
		}
	}
	if scopeHit != nil {
		scopeHit.cost, scopeHit.count, scopeHit.limit = cost, count, limit
		return *scopeHit
	}
	return policyDecision{ok: true, cost: cost, count: count, limit: limit, filterIdx: -1}
}

// anonEnabled reports whether the rules for requests without identity run.
func (p *queryPolicy) anonEnabled() bool {
	return p.anonMode == policyModeShadow || p.anonMode == policyModeEnforce
}

// modeRank orders the modes from the most permissive (off) to the strictest
// (enforce); an unknown value counts as off.
func modeRank(mode string) int {
	switch mode {
	case policyModeEnforce:
		return 2
	case policyModeShadow:
		return 1
	default:
		return 0
	}
}

// modeFor returns the mode the rule chain runs in for a request from pubkey.
// A request without identity runs in the stricter of the query policy mode
// and the anonymous mode, so NOSTR_RELAY_ANON_QUERY_MODE takes effect on its
// own, whatever NOSTR_RELAY_QUERY_POLICY_MODE is.
func (p *queryPolicy) modeFor(pubkey string) string {
	if pubkey == "" && modeRank(p.anonMode) > modeRank(p.mode) {
		return p.anonMode
	}
	return p.mode
}

// anonScopeHit judges a request without identity. Such a requester has no
// allowed set, so only what is public or cannot be enumerated is in scope:
// fetch by event id, kind-0 profiles, and filters with an empty tag list
// (they match nothing). Any other filter is out of scope.
func (p *queryPolicy) anonScopeHit(filters nostr.Filters) *policyDecision {
	if !p.anonEnabled() {
		return nil
	}
	for i, f := range filters {
		if len(f.IDs) > 0 {
			continue
		}
		if len(f.Kinds) == 1 && f.Kinds[0] == 0 {
			continue
		}
		if hasEmptyTagList(f) {
			continue
		}
		return &policyDecision{
			rule:      anonRuleScope,
			reason:    policyReasonScope,
			filterIdx: i,
			shadow:    p.anonMode == policyModeShadow,
		}
	}
	return nil
}

func filterKinds(filters nostr.Filters, idx int) []int {
	if idx < 0 || idx >= len(filters) {
		return nil
	}
	return filters[idx].Kinds
}

// AcceptReqWithReason implements relayer.ReqAccepterWithReason.
func (r *Relay) AcceptReqWithReason(ctx context.Context, id string, filters nostr.Filters, authedPubkey string) (bool, string) {
	ok, reason, _ := r.acceptReq(ctx, id, filters, authedPubkey, nil)
	return ok, reason
}

// AcceptReqRewrite implements relayer.ReqAccepterRewriter. It admits like
// AcceptReqWithReason; an accepted request is then narrowed by the scope rule
// (filters not limited to the requester get #p:[P], see scopeNarrow) and,
// when the exposure rewrite is on, by the exposure rules. With neither
// applying it returns no rewrite.
func (r *Relay) AcceptReqRewrite(ctx context.Context, id string, filters nostr.Filters, authedPubkey string) (bool, string, *relayer.ReqRewrite) {
	x := r.exposure
	var info *scopeCheckInfo
	if x != nil && x.mode != policyModeOff {
		info = &scopeCheckInfo{}
	}
	ok, reason, pubkey := r.acceptReq(ctx, id, filters, authedPubkey, info)
	if !ok {
		return false, reason, nil
	}
	narrowed := r.scopeNarrow(ctx, id, pubkey, filters)
	served := filters
	if narrowed != nil {
		served = narrowed
	}
	var rw *relayer.ReqRewrite
	if info != nil {
		rw = x.rewrite(ctx, id, pubkey, served, info)
	}
	if narrowed != nil {
		if rw == nil {
			rw = &relayer.ReqRewrite{Filters: narrowed}
		}
		// the served filters differ from the request: the store query and
		// the live subscription use them, and the internal req-accept API
		// returns them to the gateway
		rw.Changed = true
	}
	return true, "", rw
}

// scopeNarrow returns the request filters with #p:[P] added to every filter
// the scope rule cannot tie to the requester P (scopeNeedsNarrowing), or nil
// when none is narrowed. It narrows only when the rule chain runs in enforce
// for this request and the scope rule is enforce as well, and only for a
// request with identity (a request without identity is judged by the
// anonymous rules). In shadow it only logs the filters it would narrow.
func (r *Relay) scopeNarrow(ctx context.Context, id, pubkey string, filters nostr.Filters) nostr.Filters {
	p := r.policy
	if p == nil || p.scope == nil || p.scope.mode == policyModeOff || pubkey == "" {
		return nil
	}
	mode := p.modeFor(pubkey)
	if mode == policyModeOff {
		return nil
	}
	var idx []int
	for i, f := range filters {
		if scopeNeedsNarrowing(f) {
			idx = append(idx, i)
		}
	}
	if len(idx) == 0 {
		return nil
	}
	enforce := mode == policyModeEnforce && p.scope.mode == policyModeEnforce
	attrs := []any{"rule", scopeRuleNarrow, "path", relayer.GetQueryPath(ctx), "sub_id", id,
		"pubkey", logmask.Pubkey(pubkey), "filters", len(filters), "narrowed_filters", len(idx), "kinds", filterKinds(filters, idx[0])}
	if !enforce {
		logPolicyHit(ctx, "query_policy.shadow."+scopeRuleNarrow, "query_policy", append([]any{"action", "shadow"}, attrs...)...)
		return nil
	}
	logPolicyHit(ctx, "query_policy.narrow."+scopeRuleNarrow, "query_policy", append([]any{"action", "narrow"}, attrs...)...)
	out := slices.Clone(filters)
	for _, i := range idx {
		out[i] = withP(out[i], []string{pubkey})
	}
	return out
}

// acceptReq is the admission chain; it also returns the requester pubkey it
// judged (authed, else the edge-supplied userPubkey) and fills info when
// non-nil.
func (r *Relay) acceptReq(ctx context.Context, id string, filters nostr.Filters, authedPubkey string, info *scopeCheckInfo) (bool, string, string) {
	path := relayer.GetQueryPath(ctx)
	if path != "http" && len(filters) > relayLimitationDocument.MaxFilters {
		policyStats.add("query_policy.reject.max-filters")
		slog.DebugContext(ctx, "query_policy", "action", "reject", "rule", "max-filters", "path", path, "sub_id", id,
			"filters", len(filters), "max_filters", relayLimitationDocument.MaxFilters)
		return false, fmt.Sprintf("blocked: too many filters (max %d)", relayLimitationDocument.MaxFilters), ""
	}

	headerPubkey, _ := ctx.Value("userPubkey").(string)
	pubkey := authedPubkey
	if pubkey == "" {
		pubkey = headerPubkey
	}
	// The message text is kept as is: log-based dashboards (e.g. CloudWatch
	// Contributor Insights rules) key on msg starting with "AcceptReq from [".
	slog.DebugContext(ctx, "AcceptReq from ["+logmask.Pubkey(pubkey)+"]", "sub_id", id, "filters", len(filters))

	// Both identities are checked: a blocked edge (header) identity must not
	// escape by AUTHing as another key, nor a blocked AUTH key by sending a
	// different header.
	blocked := r.isBlocked(pubkey)
	if !blocked && headerPubkey != pubkey {
		blocked = r.isBlocked(headerPubkey)
	}
	if blocked {
		logRefusal(ctx, "query_policy.reject.blocklist", "blocklist/req/"+logmask.Pubkey(pubkey), "query_policy",
			"action", "reject", "rule", "blocklist", "reason", policyReasonBlocked, "path", path,
			"sub_id", id, "pubkey", logmask.Pubkey(pubkey), "filters", len(filters))
		return false, policyReasonBlocked, pubkey
	}

	p := r.policy
	if p == nil {
		return true, "", pubkey
	}
	mode := p.modeFor(pubkey)
	if mode == policyModeOff {
		return true, "", pubkey
	}

	if target := p.hubTarget(filters); target != "" {
		logPolicyHit(ctx, "query_policy.observe.hub-target", "query_policy",
			"action", "observe", "rule", "hub-target", "path", path,
			"pubkey", logmask.Pubkey(pubkey), "sub_id", id, "target", target, "filters", len(filters))
	}

	d := p.evaluate(ctx, r, pubkey, filters, info)
	if d.ok {
		return true, "", pubkey
	}

	action := "reject"
	switch {
	case d.observe:
		action = "observe"
	case mode == policyModeShadow || d.shadow:
		action = "shadow"
	}
	attrs := []any{"action", action, "rule", d.rule, "reason", d.reason, "path", path,
		"sub_id", id, "pubkey", logmask.Pubkey(pubkey),
		"filters", len(filters), "filter_idx", d.filterIdx, "kinds", filterKinds(filters, d.filterIdx),
		"cost", d.cost, "count", d.count, "limit", d.limit, "value", logmask.Pubkey(d.value),
		"window_s", int64(p.window / time.Second), "backend", p.backend}
	statsKey := "query_policy." + action + "." + d.rule
	if action == "reject" {
		// a refused client request: INFO once a minute per rule and pubkey
		logRefusal(ctx, statsKey, d.rule+"/"+logmask.Pubkey(pubkey), "query_policy", attrs...)
	} else {
		// shadow / observe: what enforce would refuse; DEBUG, counted
		logPolicyHit(ctx, statsKey, "query_policy", attrs...)
	}

	if mode == policyModeShadow || d.shadow || d.observe {
		return true, "", pubkey
	}
	return false, d.reason, pubkey
}

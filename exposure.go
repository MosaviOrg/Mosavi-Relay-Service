package main

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/MosaviOrg/Mosavi-Relay-Service/internal/logmask"
	"github.com/MosaviOrg/Mosavi-Relay-Service/relayer/v2"
	"github.com/jmoiron/sqlx"
	"github.com/nbd-wtf/go-nostr"
)

// Exposure rewrite: observe-kind narrowing (T-P), #i / #e-only narrowing (T-I)
// and the ids egress check (T-ID). After admission, an accepted
// request is narrowed to what concerns the requester R, using the allowed set
// A(R) = {R} ∪ S(P) (the scope rule's membership set):
//
//   - T-I (rule "i" / "e"): a filter with #i, or anchored only by #e (no
//     authors / #p / #d), gets #p ∩ A(R), or #p:[R] when it has no #p.
//     #p:[R] means "R is in a p tag" (the store matches tag names, NIP-01).
//     With the scope rule in enforce such a filter without #p already arrives
//     narrowed to #p:[R] (Relay.scopeNarrow), and a #p outside A(R) is refused
//     at admission unless every kind of the filter is an observe kind.
//   - T-P (rule "observe"): a filter the scope rule only observes (observe
//     kinds) gets #p ∩ (A(R) ∪ U), or #p:[R] when it has no #p. U is the
//     unknown-key exception for kind 1059 (one-time recipient keys that are
//     not in any membership table).
//   - a filter whose #p becomes empty is dropped (no query, no subscription);
//     when every filter is dropped the client gets EOSE / an empty list,
//     never CLOSED.
//   - T-ID (rule "ids"): ids filters are not rewritten; each returned event
//     must be related to R (egress check).
//
// The rewritten filters drive the store query AND the live subscription, so
// no paging holes appear and live pushes are narrowed the same way.
//
// NOSTR_RELAY_EXPOSURE_MODE: off (default, the relay behaves exactly as
// before: no rewrite object is produced), shadow (compute and log, serve the
// original filters), enforce (apply the rules listed in
// NOSTR_RELAY_EXPOSURE_RULES; T-P only for filters whose kinds are all in
// NOSTR_RELAY_EXPOSURE_OBSERVE_KINDS; everything else stays shadow).

const (
	exposureRuleI       = "i"
	exposureRuleE       = "e"
	exposureRuleIDs     = "ids"
	exposureRuleObserve = "observe"

	exposureOnErrOpen = "open"
	exposureOnErrSelf = "self"

	// scope_state values in the exposure log
	exposureScopeOK          = "ok"
	exposureScopeUnavailable = "unavailable" // open: rules needing A(R) skipped
	exposureScopeSelf        = "self"        // A(R) = {R} after a scope failure

	kindGiftWrap = 1059
)

var exposureRuleNames = []string{exposureRuleI, exposureRuleE, exposureRuleIDs, exposureRuleObserve}

type exposureConfig struct {
	mode         string
	rules        map[string]bool  // rules applied in enforce mode
	observeKinds map[int]struct{} // T-P is enforced only when every kind is listed
	iExemptKinds map[int]struct{} // T-I skipped when every kind is listed
	unknown1059  bool
	unknownTotal time.Duration // total U lookup time per request (0 = default)
	onScopeError string
}

type exposure struct {
	exposureConfig
	scope   *scopeRule
	unknown *unknownKeys // nil when the 1059 exception is off
}

func parseKindSet(name, v string) map[int]struct{} {
	out := map[int]struct{}{}
	for _, k := range strings.Split(v, ",") {
		k = strings.TrimSpace(k)
		if k == "" {
			continue
		}
		n, err := strconv.Atoi(k)
		if err != nil {
			slog.Warn("exposure ignoring invalid kind", "env", name, "value", k)
			continue
		}
		out[n] = struct{}{}
	}
	return out
}

func exposureConfigFromEnv() exposureConfig {
	c := exposureConfig{mode: policyModeOff, rules: map[string]bool{}, onScopeError: exposureOnErrOpen, unknown1059: true}
	switch m := strings.ToLower(strings.TrimSpace(os.Getenv("NOSTR_RELAY_EXPOSURE_MODE"))); m {
	case "", policyModeOff:
	case policyModeShadow, policyModeEnforce:
		c.mode = m
	default:
		slog.Warn("exposure NOSTR_RELAY_EXPOSURE_MODE must be off, shadow or enforce; using off", "value", m)
	}
	for _, r := range strings.Split(os.Getenv("NOSTR_RELAY_EXPOSURE_RULES"), ",") {
		r = strings.ToLower(strings.TrimSpace(r))
		if r == "" {
			continue
		}
		if !slices.Contains(exposureRuleNames, r) {
			slog.Warn("exposure ignoring unknown rule", "rule", r)
			continue
		}
		c.rules[r] = true
	}
	c.unknownTotal = time.Duration(envPositiveInt("NOSTR_RELAY_EXPOSURE_UNKNOWN_TOTAL_MS", unknownTotalDefaultMS, false)) * time.Millisecond
	c.observeKinds = parseKindSet("NOSTR_RELAY_EXPOSURE_OBSERVE_KINDS", os.Getenv("NOSTR_RELAY_EXPOSURE_OBSERVE_KINDS"))
	c.iExemptKinds = parseKindSet("NOSTR_RELAY_EXPOSURE_I_EXEMPT_KINDS", os.Getenv("NOSTR_RELAY_EXPOSURE_I_EXEMPT_KINDS"))
	switch v := strings.ToLower(strings.TrimSpace(os.Getenv("NOSTR_RELAY_EXPOSURE_UNKNOWN_1059"))); v {
	case "", "on":
	case "off":
		c.unknown1059 = false
	default:
		slog.Warn("exposure NOSTR_RELAY_EXPOSURE_UNKNOWN_1059 must be on or off; using on", "value", v)
	}
	switch v := strings.ToLower(strings.TrimSpace(os.Getenv("NOSTR_RELAY_EXPOSURE_ON_SCOPE_ERROR"))); v {
	case "", exposureOnErrOpen:
	case exposureOnErrSelf:
		c.onScopeError = exposureOnErrSelf
	default:
		slog.Warn("exposure NOSTR_RELAY_EXPOSURE_ON_SCOPE_ERROR must be open or self; using open", "value", v)
	}
	return c
}

func sortedKinds(m map[int]struct{}) []int {
	out := make([]int, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Ints(out)
	return out
}

// loadExposureFromEnv builds the exposure rewrite; it must run after
// loadQueryPolicyFromEnv (it shares the scope rule and its cache).
func (r *Relay) loadExposureFromEnv() {
	c := exposureConfigFromEnv()
	if c.mode == policyModeOff {
		r.exposure = nil
		slog.Info("exposure configured", "mode", policyModeOff)
		return
	}
	if r.policy == nil || r.policy.scope == nil {
		slog.Warn("exposure needs the query policy scope rule; exposure stays off")
		r.exposure = nil
		return
	}
	x := &exposure{exposureConfig: c, scope: r.policy.scope}
	if c.unknown1059 {
		if src, ok := x.scope.cache.src.(*dbScopeSource); ok {
			x.unknown = newUnknownKeys(r.profileExists, (&knownKeySource{
				db:                 r.ReaderDB,
				groupSchema:        src.groupSchema,
				groupServiceSchema: src.groupServiceSchema,
				channelSchema:      src.channelSchema,
			}).known)
		}
	}
	r.exposure = x

	rules := make([]string, 0, len(c.rules))
	for _, n := range exposureRuleNames {
		if c.rules[n] {
			rules = append(rules, n)
		}
	}
	slog.Info("exposure configured",
		"mode", c.mode, "rules", strings.Join(rules, ","),
		"observe_kinds", sortedKinds(c.observeKinds), "i_exempt_kinds", sortedKinds(c.iExemptKinds),
		"unknown_1059", c.unknown1059, "unknown_total_ms", c.unknownTotal.Milliseconds(), "on_scope_error", c.onScopeError,
		"scope_mode", x.scope.mode, "scope_sync_wait_ms", x.scope.cache.syncWait.Milliseconds())
	if x.scope.mode == policyModeOff {
		slog.Warn("exposure: NOSTR_RELAY_SCOPE_MODE=off, so observe violations are unknown and rule observe never applies")
	}
	if x.scope.cache.syncWait <= 0 {
		// The synchronous scope load (NOSTR_RELAY_SCOPE_SYNC_WAIT) is a separate switch. Without it
		// the first request of a pubkey on this task finds S(P) loading and
		// is logged with scope_state=unavailable instead of being rewritten.
		slog.Warn("exposure: NOSTR_RELAY_SCOPE_SYNC_WAIT is off; first requests of new pubkeys are not rewritten")
	}
}

// ---- per-filter plan ----

type filterPlan struct {
	rule      string       // "" = untouched
	out       nostr.Filter // rewritten filter (valid when changed)
	changed   bool         // out differs from the request filter
	drop      bool         // #p became empty: remove the filter
	removed   int          // #p values removed
	addedSelf bool         // #p:[R] added
	unknown   int          // #p values kept only through the 1059 exception
	needA     bool         // the rule needs A(R) but it was unavailable (open)
}

func onlyKinds(f nostr.Filter, set map[int]struct{}) bool {
	if len(f.Kinds) == 0 || len(set) == 0 {
		return false
	}
	for _, k := range f.Kinds {
		if _, ok := set[k]; !ok {
			return false
		}
	}
	return true
}

func allGiftWrap(f nostr.Filter) bool {
	if len(f.Kinds) == 0 {
		return false
	}
	for _, k := range f.Kinds {
		if k != kindGiftWrap {
			return false
		}
	}
	return true
}

// withP returns a copy of f whose #p is p; the request's tag map is never
// modified (it may be shared with logs and other goroutines).
func withP(f nostr.Filter, p []string) nostr.Filter {
	tags := make(nostr.TagMap, len(f.Tags)+1)
	for k, v := range f.Tags {
		tags[k] = v
	}
	tags["p"] = p
	f.Tags = tags
	return f
}

// allowedSet is A(R) for one request; ok == false means it is unavailable
// and the rules needing it are skipped (on_scope_error=open).
type allowedSet struct {
	set   map[string]struct{}
	ok    bool
	state string
}

func (a allowedSet) has(v string) bool {
	_, ok := a.set[v]
	return ok
}

// plan computes the rewrite of one filter. observeViolation is the scope
// rule's verdict for this filter; isUnknown (may be nil) is the 1059
// exception. It is pure apart from isUnknown.
func (x *exposure) plan(R string, f nostr.Filter, observeViolation bool, a func() allowedSet, isUnknown func(string) bool) filterPlan {
	if len(f.IDs) > 0 {
		return filterPlan{rule: exposureRuleIDs}
	}
	if len(f.Authors) == 1 && f.Authors[0] == R {
		return filterPlan{} // what R published
	}
	pVals, hasP := f.Tags["p"]
	rule := ""
	switch {
	case len(f.Tags["i"]) > 0:
		if onlyKinds(f, x.iExemptKinds) {
			return filterPlan{}
		}
		rule = exposureRuleI
	case len(f.Tags["e"]) > 0 && len(f.Authors) == 0 && !hasP && !tagPresent(f, "d") && !tagPresent(f, "i"):
		rule = exposureRuleE
	case observeViolation:
		rule = exposureRuleObserve
	default:
		return filterPlan{}
	}
	if hasP && len(pVals) == 0 {
		return filterPlan{} // an empty #p matches nothing already
	}
	if !hasP {
		return filterPlan{rule: rule, out: withP(f, []string{R}), changed: true, addedSelf: true}
	}
	as := a()
	if !as.ok {
		return filterPlan{rule: rule, needA: true}
	}
	useU := rule == exposureRuleObserve && isUnknown != nil && allGiftWrap(f)
	kept := make([]string, 0, len(pVals))
	p := filterPlan{rule: rule}
	for _, v := range pVals {
		switch {
		case as.has(v):
			kept = append(kept, v)
		case useU && isUnknown(v):
			kept = append(kept, v)
			p.unknown++
		default:
			p.removed++
		}
	}
	if p.removed == 0 {
		return p // nothing to narrow
	}
	p.changed = true
	if len(kept) == 0 {
		p.drop = true
		p.out = f
		return p
	}
	p.out = withP(f, kept)
	return p
}

func tagPresent(f nostr.Filter, k string) bool {
	_, ok := f.Tags[k]
	return ok
}

// enforced reports whether the plan's rule is applied in enforce mode.
func (x *exposure) enforced(p filterPlan, f nostr.Filter) bool {
	if x.mode != policyModeEnforce || !x.rules[p.rule] {
		return false
	}
	if p.rule == exposureRuleObserve {
		return onlyKinds(f, x.observeKinds)
	}
	return true
}

// ---- ids egress check (T-ID) ----

// related reports whether evt concerns R: R wrote it, it is a profile,
// the value of one of its single-letter tags is in A(R), a #p
// value turns out to be in S(P) after the scope cache's miss reload (a group
// key rotated moments ago), or it is a 1059 addressed to an unknown key.
func (x *exposure) related(ctx context.Context, R string, as allowedSet, isUnknown func(string) bool, evt *nostr.Event) bool {
	if evt.PubKey == R || evt.Kind == 0 {
		return true
	}
	for _, t := range evt.Tags {
		if len(t) >= 2 && len(t[0]) == 1 && as.has(t[1]) {
			return true
		}
	}
	if as.state == exposureScopeOK {
		for _, t := range evt.Tags {
			if len(t) >= 2 && t[0] == "p" {
				if ok, err := x.scope.cache.contains(ctx, R, t[1]); err == nil && ok {
					return true
				}
			}
		}
	}
	if evt.Kind == kindGiftWrap && isUnknown != nil {
		for _, t := range evt.Tags {
			if len(t) >= 2 && t[0] == "p" && !as.has(t[1]) && isUnknown(t[1]) {
				return true
			}
		}
	}
	return false
}

// wouldMatchP reports whether evt satisfies a rewritten #p (a p tag whose
// value is in p, as the store matches it). Used to count, in shadow, the
// events the rewrite would remove from a filter's result.
func wouldMatchP(p []string, evt *nostr.Event) bool {
	for _, t := range evt.Tags {
		if len(t) >= 2 && t[0] == "p" && slices.Contains(p, t[1]) {
			return true
		}
	}
	return false
}

// ---- request rewrite ----

type exposureReport struct {
	enforcedRules map[string]bool
	shadowRules   map[string]bool
	kinds         map[int]struct{}
	rewritten     int // filters with a rule that changes them
	dropped       int // filters (to be) dropped
	removed       int
	addedSelf     int
	unknown       int
	needA         int // filters whose rule was skipped: A(R) unavailable
	idsFilters    int

	wouldDrop  atomic.Int64 // shadow: events the rewrite / egress would remove
	egressDrop atomic.Int64 // enforce: events removed by the egress check

	u *unknownBudget // nil when the 1059 exception is off
}

// rewrite returns the rewrite for an accepted request, or nil when R is
// empty (internal services without the Pubkey header are never judged).
func (x *exposure) rewrite(ctx context.Context, id, R string, filters nostr.Filters, info *scopeCheckInfo) *relayer.ReqRewrite {
	if R == "" || len(filters) == 0 {
		return nil
	}
	path := relayer.GetQueryPath(ctx)
	observed := map[int]bool{}
	for _, i := range info.observed {
		observed[i] = true
	}
	// With on_scope_error=self and S(P) unavailable the scope rule could not
	// name the observe violations; with A(R) = {R} every observe-kind filter
	// not limited to R's own events is treated as one (its #p is narrowed to
	// R below, or #p:[R] added).
	selfFallback := info.ran && info.unavailable && x.onScopeError == exposureOnErrSelf

	var as allowedSet
	var asLoaded bool
	getA := func() allowedSet {
		if asLoaded {
			return as
		}
		asLoaded = true
		unavailable := info.ran && info.unavailable
		if !unavailable {
			// an incomplete set (a membership source is missing) counts as
			// unavailable: narrowing to it could drop what R may read
			e, err := x.scope.cache.get(ctx, R)
			if err == nil && !e.incomplete {
				as = allowedSet{set: e.set, ok: true, state: exposureScopeOK}
				return as
			}
		}
		if x.onScopeError == exposureOnErrSelf {
			as = allowedSet{set: map[string]struct{}{R: {}}, ok: true, state: exposureScopeSelf}
		} else {
			as = allowedSet{state: exposureScopeUnavailable}
		}
		return as
	}

	rep := &exposureReport{enforcedRules: map[string]bool{}, shadowRules: map[string]bool{}, kinds: map[int]struct{}{}}
	var isUnknown func(string) bool
	if x.unknown != nil {
		rep.u = newUnknownBudget(x.unknownTotal)
		isUnknown = func(v string) bool { return x.unknown.isUnknown(ctx, v, rep.u) }
	}

	rw := &relayer.ReqRewrite{
		Filters: slices.Clone(filters),
		Drop:    make([]bool, len(filters)),
		Egress:  make([]func(*nostr.Event) bool, len(filters)),
	}
	countPath := path == "count"
	touched := false
	for i, f := range filters {
		p := x.plan(R, f, observed[i] || (selfFallback && x.scope.observed(f)), getA, isUnknown)
		if p.rule == "" {
			continue
		}
		enforce := x.enforced(p, f)
		if p.rule == exposureRuleIDs {
			rep.idsFilters++
			as := getA()
			if !as.ok {
				// logged like the non-ids case below, so skipped_no_scope /
				// scope_state=unavailable also count ids filters
				rep.needA++
				touched = true
				continue
			}
			if enforce {
				rep.enforcedRules[p.rule] = true
				rw.Egress[i] = func(evt *nostr.Event) bool {
					if x.related(ctx, R, as, isUnknown, evt) {
						return true
					}
					rep.egressDrop.Add(1)
					return false
				}
			} else if !countPath {
				rep.shadowRules[p.rule] = true
				rw.Egress[i] = func(evt *nostr.Event) bool {
					if !x.related(ctx, R, as, isUnknown, evt) {
						rep.wouldDrop.Add(1)
					}
					return true
				}
			}
			continue
		}
		if p.needA {
			rep.needA++
			touched = true
			continue
		}
		if !p.changed {
			continue
		}
		touched = true
		rep.rewritten++
		rep.removed += p.removed
		rep.unknown += p.unknown
		if p.addedSelf {
			rep.addedSelf++
		}
		if p.drop {
			rep.dropped++
		}
		for _, k := range f.Kinds {
			rep.kinds[k] = struct{}{}
		}
		if enforce {
			rep.enforcedRules[p.rule] = true
			rw.Filters[i] = p.out
			rw.Drop[i] = p.drop
			rw.Changed = true
			continue
		}
		rep.shadowRules[p.rule] = true
		if countPath {
			continue
		}
		if p.drop {
			rw.Egress[i] = func(*nostr.Event) bool { rep.wouldDrop.Add(1); return true }
			continue
		}
		newP := p.out.Tags["p"]
		rw.Egress[i] = func(evt *nostr.Event) bool {
			if !wouldMatchP(newP, evt) {
				rep.wouldDrop.Add(1)
			}
			return true
		}
	}

	if !touched && rep.idsFilters == 0 {
		return nil // nothing to rewrite or check: serve as is
	}
	state := ""
	if asLoaded {
		state = as.state
	}
	rw.Done = func() { x.log(ctx, id, R, path, len(filters), state, touched, rep) }
	if !rw.Changed {
		// shadow only: serve the request filters untouched
		rw.Filters = filters
		rw.Drop = nil
	}
	return rw
}

func ruleList(m map[string]bool) string {
	out := make([]string, 0, len(m))
	for _, n := range exposureRuleNames {
		if m[n] {
			out = append(out, n)
		}
	}
	return strings.Join(out, ",")
}

// exposureLookupWarnLimiter bounds the warnings of failing unknown-key
// lookups (a database outage fails them for every request): one per 30 s
// with the number suppressed.
var exposureLookupWarnLimiter = logLimiter{every: 30 * time.Second}

// log writes one DEBUG line per request that was (or would be) narrowed, and
// per ids request where an event was (or would be) removed, and counts it in
// policy_stats. pubkeys are logged shortened, as in the scope invalidation /
// left-shadow logs; values and event contents are never logged.
func (x *exposure) log(ctx context.Context, id, R, path string, nFilters int, state string, rewritten bool, rep *exposureReport) {
	wouldDrop, egressDrop := rep.wouldDrop.Load(), rep.egressDrop.Load()
	if !rewritten && wouldDrop == 0 && egressDrop == 0 {
		return
	}
	action := policyModeShadow
	switch {
	case len(rep.enforcedRules) > 0 && len(rep.shadowRules) > 0:
		action = "mixed"
	case len(rep.enforcedRules) > 0:
		action = policyModeEnforce
	}
	logPolicyHit(ctx, "exposure."+action, "exposure",
		"action", action, "enforced", ruleList(rep.enforcedRules), "shadow", ruleList(rep.shadowRules),
		"path", path, "sub_id", id, "pubkey", logmask.Pubkey(R),
		"scope_state", state, "filters", nFilters, "kinds", sortedKinds(rep.kinds),
		"rewritten_filters", rep.rewritten, "dropped_filters", rep.dropped,
		"removed_values", rep.removed, "added_self", rep.addedSelf, "unknown_kept", rep.unknown,
		"skipped_no_scope", rep.needA, "ids_filters", rep.idsFilters,
		"would_drop_events", wouldDrop, "dropped_events", egressDrop,
		"unknown_lookups", rep.u.lookupCount(), "unknown_lookup_ms", rep.u.spentMillis(),
		"unknown_budget_exhausted", rep.u.wasExhausted())
}

// ---- unknown-key exception U (kind 1059) ----

const (
	unknownKeyTTL            = 10 * time.Minute
	unknownKeyMax            = 100000
	unknownLookupsPerRequest = 16
	unknownLookupTimeout     = 500 * time.Millisecond
	unknownTotalDefaultMS    = 1000
)

// unknownBudget bounds the U lookups of one request: at most
// unknownLookupsPerRequest lookups and at most total time spent in them
// (NOSTR_RELAY_EXPOSURE_UNKNOWN_TOTAL_MS, default 1s; the egress check of a
// request shares the same budget). A value that can no longer be looked up is
// not granted the exception, like a lookup failure. The counters feed the
// exposure log.
type unknownBudget struct {
	total     time.Duration
	remaining atomic.Int32 // lookups left
	lookups   atomic.Int32 // lookups made
	spent     atomic.Int64 // nanoseconds spent in lookups
	exhausted atomic.Bool  // a value was refused because the budget ran out
}

func newUnknownBudget(total time.Duration) *unknownBudget {
	if total <= 0 {
		total = unknownTotalDefaultMS * time.Millisecond
	}
	b := &unknownBudget{total: total}
	b.remaining.Store(unknownLookupsPerRequest)
	return b
}

// take reserves one lookup and returns its timeout, or false when the
// request's count or time budget is used up.
func (b *unknownBudget) take() (time.Duration, bool) {
	if b.remaining.Add(-1) < 0 {
		b.exhausted.Store(true)
		return 0, false
	}
	left := b.total - time.Duration(b.spent.Load())
	if left <= 0 {
		b.exhausted.Store(true)
		return 0, false
	}
	b.lookups.Add(1)
	return min(unknownLookupTimeout, left), true
}

func (b *unknownBudget) lookupCount() int32 {
	if b == nil {
		return 0
	}
	return b.lookups.Load()
}

func (b *unknownBudget) spentMillis() int64 {
	if b == nil {
		return 0
	}
	return time.Duration(b.spent.Load()).Milliseconds()
}

func (b *unknownBudget) wasExhausted() bool {
	return b != nil && b.exhausted.Load()
}

// unknownKeys classifies a #p value as an "unknown key": a 64-hex value that
// has no kind-0 profile and is not a known group id, group key or channel id.
// A lookup failure classifies the value as known (the exception is not
// granted); results are cached per value.
type unknownKeys struct {
	profile func(ctx context.Context, v string) (bool, error)
	known   func(ctx context.Context, v string) (bool, error)
	now     func() time.Time

	mu        sync.Mutex
	cache     map[string]unknownEntry
	lastPrune time.Time
}

type unknownEntry struct {
	unknown bool
	at      time.Time
}

func newUnknownKeys(profile, known func(context.Context, string) (bool, error)) *unknownKeys {
	return &unknownKeys{profile: profile, known: known, now: time.Now, cache: map[string]unknownEntry{}}
}

func isHexKey(v string) bool {
	if len(v) != 64 {
		return false
	}
	for i := 0; i < len(v); i++ {
		c := v[i]
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

// isUnknown answers from the cache, or looks the value up while the request's
// budget lasts (a request with many foreign values cannot fan out into many
// lookups, and a slow database cannot stall it for long).
func (u *unknownKeys) isUnknown(ctx context.Context, v string, budget *unknownBudget) bool {
	if !isHexKey(v) {
		return false
	}
	now := u.now()
	u.mu.Lock()
	e, ok := u.cache[v]
	u.mu.Unlock()
	if ok && now.Sub(e.at) < unknownKeyTTL {
		return e.unknown
	}
	timeout, ok := budget.take()
	if !ok {
		return false
	}
	start := time.Now()
	cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), timeout)
	defer cancel()
	unknown := false
	hasProfile, err := u.profile(cctx, v)
	if err == nil && !hasProfile {
		var isKnown bool
		isKnown, err = u.known(cctx, v)
		unknown = err == nil && !isKnown
	}
	budget.spent.Add(int64(time.Since(start)))
	if err != nil {
		if ok, suppressed := exposureLookupWarnLimiter.allow(time.Now()); ok {
			slog.WarnContext(ctx, "exposure unknown-key lookup failed; exception not granted", "error", errText(err), "suppressed", suppressed)
		}
		return false
	}
	u.mu.Lock()
	u.cache[v] = unknownEntry{unknown: unknown, at: now}
	if now.Sub(u.lastPrune) >= unknownKeyTTL || len(u.cache) > unknownKeyMax {
		for k, ce := range u.cache {
			if now.Sub(ce.at) >= unknownKeyTTL {
				delete(u.cache, k)
			}
		}
		if len(u.cache) > unknownKeyMax {
			u.cache = map[string]unknownEntry{v: {unknown: unknown, at: now}}
		}
		u.lastPrune = now
	}
	u.mu.Unlock()
	return unknown
}

// profileExists reports whether v has a kind-0 profile in the event store.
func (r *Relay) profileExists(ctx context.Context, v string) (bool, error) {
	store := r.ReaderStorage(ctx)
	if store == nil {
		store = r.Storage(ctx)
	}
	if store == nil {
		return false, fmt.Errorf("no store")
	}
	ch, err := store.QueryEvents(ctx, nostr.Filter{Authors: []string{v}, Kinds: []int{0}, Limit: 1})
	if err != nil {
		return false, err
	}
	found := false
	for range ch {
		found = true
	}
	if ctx.Err() != nil && !found {
		return false, ctx.Err()
	}
	return found, nil
}

// knownKeySource tells whether a value is a group id, a group key (gen
// pubkey) or a channel id. Each query looks the value up through an index
// declared in the owning service's schema (the group service's tables, the
// relayer's legacy group table, the channel service's tables).
type knownKeySource struct {
	db                 func() *sqlx.DB
	groupSchema        string
	groupServiceSchema string
	channelSchema      string

	// tables missing at the last attempt; retried after scopeSourceRetry
	missing missingTables
}

func (k *knownKeySource) queries() []string {
	gs, ls, cs := k.groupServiceSchema, k.groupSchema, k.channelSchema
	parts := make([]string, 0, 16)
	for _, h := range "0123456789abcdef" {
		// partial unique index idx_uniq_gen_pubkey_<table> (gen_pubkey) WHERE change_type = 'genkey'
		parts = append(parts, fmt.Sprintf(`SELECT 1 FROM %s.group_change_log_%c WHERE gen_pubkey = $1 AND change_type = 'genkey'`, gs, h))
	}
	return []string{
		`SELECT 1 FROM (` + strings.Join(parts, " UNION ALL ") + `) g LIMIT 1`,
		fmt.Sprintf(`SELECT 1 FROM %s.group_members WHERE group_id = $1 LIMIT 1`, gs),     // idx_group_member (group_id, member_pubkey)
		fmt.Sprintf(`SELECT 1 FROM %s.group_memberships WHERE group_id = $1 LIMIT 1`, ls), // idx_group_id_latest_member_pubkey
		fmt.Sprintf(`SELECT 1 FROM %s.channels WHERE id = $1 LIMIT 1`, cs),                // primary key
	}
}

func (k *knownKeySource) known(ctx context.Context, v string) (bool, error) {
	db := k.db()
	if db == nil {
		return false, fmt.Errorf("no database")
	}
	for _, q := range k.queries() {
		if k.missing.skip(q) {
			continue
		}
		var one int
		err := db.QueryRowxContext(ctx, q, v).Scan(&one)
		if err == nil || errors.Is(err, sql.ErrNoRows) {
			if k.missing.markPresent(q) {
				slog.Info("exposure known-key table available again")
			}
			if err == nil {
				return true, nil
			}
			continue
		}
		if isMissingRelation(err) {
			if k.missing.markMissing(q) {
				slog.Warn("exposure known-key table missing; source skipped and retried later",
					"retry_s", int64(k.missing.interval()/time.Second), "error", errText(err))
			}
			continue
		}
		return false, err
	}
	return false, nil
}

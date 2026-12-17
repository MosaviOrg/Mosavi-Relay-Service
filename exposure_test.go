package main

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/MosaviOrg/Mosavi-Relay-Service/relayer/v2"
	"github.com/nbd-wtf/go-nostr"
)

const (
	testStaleGen = "5555555555555555555555555555555555555555555555555555555555555555"
	testOneTime  = "6666666666666666666666666666666666666666666666666666666666666666"
	testIHash    = "7777777777777777777777777777777777777777777777777777777777777777"
)

var testObserveKinds = map[int]struct{}{1059: {}, 1004: {}, 1405: {}, 32042: {}, 5: {}, 39305: {}, 39306: {}, 106: {}}

func allRules() map[string]bool {
	return map[string]bool{exposureRuleI: true, exposureRuleE: true, exposureRuleIDs: true, exposureRuleObserve: true}
}

// newExposureRelay: scope rule enforce with the production observe kinds and
// an exposure layer in the given mode (enforce: every rule, every kind).
func newExposureRelay(mode string, src scopeSource) *Relay {
	r := newScopeTestRelay(policyModeEnforce, src)
	r.policy.scope.observeKinds = testObserveKinds
	if mode == policyModeOff {
		return r
	}
	r.exposure = &exposure{exposureConfig: exposureConfig{
		mode: mode, rules: allRules(), observeKinds: testObserveKinds,
		iExemptKinds: map[int]struct{}{}, onScopeError: exposureOnErrOpen,
	}, scope: r.policy.scope}
	return r
}

func myScope() *fakeScopeSource {
	return &fakeScopeSource{sets: map[string]map[string]struct{}{
		testPubkey: {testGen: {}, testGroup: {}, testChannel: {}},
	}}
}

func reqCtx(pubkey, path string) context.Context {
	ctx := context.WithValue(context.Background(), relayer.QueryPathContextKey, path)
	if pubkey != "" {
		ctx = context.WithValue(ctx, "userPubkey", pubkey)
	}
	return ctx
}

func admit(t *testing.T, r *Relay, path string, filters nostr.Filters) (bool, *relayer.ReqRewrite) {
	t.Helper()
	ok, _, rw := r.AcceptReqRewrite(reqCtx(testPubkey, path), "sub", filters, "")
	return ok, rw
}

func pOf(f nostr.Filter) []string { return f.Tags["p"] }

// served returns the filters the handler would query / subscribe.
func served(filters nostr.Filters, rw *relayer.ReqRewrite) nostr.Filters {
	if rw == nil {
		return filters
	}
	var out nostr.Filters
	for i, f := range rw.Filters {
		if i < len(rw.Drop) && rw.Drop[i] {
			continue
		}
		out = append(out, f)
	}
	return out
}

// ---- off ----

var offCases = []nostr.Filters{
	{{Kinds: []int{5}, Tags: nostr.TagMap{"p": {testStrange}}}},
	{{Kinds: []int{1059}, Tags: nostr.TagMap{"p": {testPubkey, testGen, testStaleGen}, "k": {"3048"}}}},
	{{Kinds: []int{106, 104}, Tags: nostr.TagMap{"i": {testIHash}}}},
	{{Kinds: []int{4}, Tags: nostr.TagMap{"i": {testStrange}}}},
	{{IDs: []string{"x"}}},
	{{Kinds: []int{4}, Authors: []string{testStrange}, Tags: nostr.TagMap{"p": {testFriend}}}}, // rejected
	{{Kinds: []int{5, 4}, Tags: nostr.TagMap{"p": {testStrange}}}},                             // mixed: rejected
	{{Kinds: []int{4}, Authors: []string{testPubkey}}},
}

// With the exposure rewrite off, AcceptReqRewrite admits exactly like
// AcceptReqWithReason; the only rewrite left is the scope rule's own
// narrowing of filters it cannot tie to the requester (here the #i-only
// filters, scope rule in enforce).
func TestExposureOffIsAcceptReqWithReason(t *testing.T) {
	r := newExposureRelay(policyModeOff, myScope())
	for _, fs := range offCases {
		ok1, reason1 := r.AcceptReqWithReason(reqCtx(testPubkey, "ws"), "s", fs, "")
		ok2, reason2, rw := r.AcceptReqRewrite(reqCtx(testPubkey, "ws"), "s", fs, "")
		if ok1 != ok2 || reason1 != reason2 {
			t.Errorf("%v: off must admit like AcceptReqWithReason (ok %v/%v reason %q/%q)", fs, ok1, ok2, reason1, reason2)
		}
		if !ok2 || !scopeNeedsNarrowing(fs[0]) {
			if rw != nil {
				t.Errorf("%v: no rewrite expected, got %v", fs, rw)
			}
			continue
		}
		if rw == nil || !rw.Changed || rw.Drop != nil || rw.Egress != nil || !reflect.DeepEqual(pOf(rw.Filters[0]), []string{testPubkey}) {
			t.Errorf("%v: want only the scope narrowing to #p:[me], got %v", fs, rw)
		}
	}
	// explicit mode off from the environment produces no exposure layer
	t.Setenv("NOSTR_RELAY_EXPOSURE_MODE", "off")
	r.loadExposureFromEnv()
	if r.exposure != nil {
		t.Fatal("mode off must leave r.exposure nil")
	}
}

func TestExposureConfigDefaults(t *testing.T) {
	for _, k := range []string{"NOSTR_RELAY_EXPOSURE_MODE", "NOSTR_RELAY_EXPOSURE_RULES", "NOSTR_RELAY_EXPOSURE_OBSERVE_KINDS",
		"NOSTR_RELAY_EXPOSURE_I_EXEMPT_KINDS", "NOSTR_RELAY_EXPOSURE_UNKNOWN_1059", "NOSTR_RELAY_EXPOSURE_ON_SCOPE_ERROR"} {
		t.Setenv(k, "")
	}
	c := exposureConfigFromEnv()
	if c.mode != policyModeOff || len(c.rules) != 0 || len(c.observeKinds) != 0 || !c.unknown1059 || c.onScopeError != exposureOnErrOpen {
		t.Fatalf("defaults: %+v", c)
	}
	t.Setenv("NOSTR_RELAY_EXPOSURE_MODE", "bogus")
	if exposureConfigFromEnv().mode != policyModeOff {
		t.Fatal("an invalid mode must fall back to off")
	}
	t.Setenv("NOSTR_RELAY_EXPOSURE_MODE", "Enforce")
	t.Setenv("NOSTR_RELAY_EXPOSURE_RULES", " i, ids ,nope")
	t.Setenv("NOSTR_RELAY_EXPOSURE_OBSERVE_KINDS", "106, 39306,x")
	t.Setenv("NOSTR_RELAY_EXPOSURE_ON_SCOPE_ERROR", "self")
	t.Setenv("NOSTR_RELAY_EXPOSURE_UNKNOWN_1059", "off")
	c = exposureConfigFromEnv()
	if c.mode != policyModeEnforce || !reflect.DeepEqual(c.rules, map[string]bool{"i": true, "ids": true}) ||
		!reflect.DeepEqual(sortedKinds(c.observeKinds), []int{106, 39306}) || c.onScopeError != exposureOnErrSelf || c.unknown1059 {
		t.Fatalf("parsed: %+v", c)
	}
}

// ---- shadow ----

func TestExposureShadowServesOriginal(t *testing.T) {
	logs := captureLogs(t)
	r := newExposureRelay(policyModeShadow, myScope())
	// scope rule in shadow too: in enforce it would narrow the #i filter
	// itself (scopeNarrow) before the exposure layer sees it
	r.policy.scope.mode = policyModeShadow
	fs := nostr.Filters{
		{Kinds: []int{5}, Tags: nostr.TagMap{"p": {testStrange}}},
		{Kinds: []int{106, 104}, Tags: nostr.TagMap{"i": {testIHash}}},
	}
	ok, rw := admit(t, r, "ws", fs)
	if !ok || rw == nil {
		t.Fatalf("ok=%v rw=%v", ok, rw)
	}
	if rw.Changed || rw.Drop != nil || !reflect.DeepEqual(rw.Filters, fs) {
		t.Fatalf("shadow must serve the request filters: %+v", rw)
	}
	if _, has := fs[1].Tags["p"]; has {
		t.Fatal("the request filter was mutated")
	}
	// would-drop counting through egress (always lets the event through)
	toOther := &nostr.Event{Kind: 5, PubKey: testFriend, Tags: nostr.Tags{{"p", testStrange}}}
	toMe := &nostr.Event{Kind: 106, PubKey: testService, Tags: nostr.Tags{{"p", testPubkey}, {"i", testIHash}}}
	notMe := &nostr.Event{Kind: 106, PubKey: testService, Tags: nostr.Tags{{"p", testFriend}, {"i", testIHash}}}
	if !rw.Egress[0](toOther) || !rw.Egress[1](toMe) || !rw.Egress[1](notMe) {
		t.Fatal("shadow egress must never drop")
	}
	rw.Done()
	var out string
	for _, line := range strings.Split(logs.String(), "\n") {
		if strings.Contains(line, "msg=exposure ") {
			out += line + "\n"
		}
	}
	for _, want := range []string{"msg=exposure", "action=shadow", "shadow=i,observe", "dropped_filters=1", "added_self=1", "would_drop_events=2", "pubkey=" + testPubkey[:4] + "..." + testPubkey[len(testPubkey)-4:] + " "} {
		if !strings.Contains(out, want) {
			t.Errorf("log lacks %q: %s", want, out)
		}
	}
	if strings.Contains(out, testPubkey) || strings.Contains(out, testStrange[:16]) {
		t.Errorf("the exposure line must not carry full pubkeys or filter values: %s", out)
	}
}

func TestExposureShadowCountPathHasNoEgress(t *testing.T) {
	r := newExposureRelay(policyModeShadow, myScope())
	_, rw := admit(t, r, "count", nostr.Filters{{IDs: []string{"x"}}, {Kinds: []int{5}, Tags: nostr.TagMap{"p": {testStrange}}}})
	if rw == nil {
		t.Fatal("want a (log-only) rewrite")
	}
	for i, eg := range rw.Egress {
		if eg != nil {
			t.Fatalf("filter %d: shadow COUNT must keep the store count (no egress)", i)
		}
	}
}

// ---- observe kinds (T-P) ----

func TestExposureObserveKindsEnforce(t *testing.T) {
	r := newExposureRelay(policyModeEnforce, myScope())
	cases := []struct {
		name    string
		f       nostr.Filter
		dropped bool
		wantP   []string // nil: untouched
	}{
		{"#p of another user dropped", nostr.Filter{Kinds: []int{5}, Tags: nostr.TagMap{"p": {testStrange}}}, true, nil},
		{"stale gen removed, own kept", nostr.Filter{Kinds: []int{1059}, Tags: nostr.TagMap{"p": {testPubkey, testGen, testStaleGen}, "k": {"3048"}}}, false, []string{testPubkey, testGen}},
		{"authors without #p gets #p:[R]", nostr.Filter{Kinds: []int{5}, Authors: []string{testFriend}}, false, []string{testPubkey}},
		{"service author without #p gets #p:[R]", nostr.Filter{Kinds: []int{106, 32042}, Authors: []string{testService}}, false, []string{testPubkey}},
		{"all in A(R): untouched", nostr.Filter{Kinds: []int{5, 39306}, Tags: nostr.TagMap{"p": {testGen, testChannel}}}, false, nil},
	}
	for _, tc := range cases {
		ok, rw := admit(t, r, "ws", nostr.Filters{tc.f})
		if !ok {
			t.Fatalf("%s: legitimate-shaped filter rejected", tc.name)
		}
		switch {
		case tc.dropped:
			if rw == nil || !rw.Changed || !rw.Drop[0] {
				t.Errorf("%s: want dropped, got %+v", tc.name, rw)
			}
		case tc.wantP == nil:
			if rw != nil && rw.Changed {
				t.Errorf("%s: want untouched, got %+v", tc.name, rw.Filters)
			}
		default:
			if rw == nil || !rw.Changed || rw.Drop[0] || !reflect.DeepEqual(pOf(rw.Filters[0]), tc.wantP) {
				t.Errorf("%s: want #p %v, got %+v", tc.name, tc.wantP, rw)
			}
			if !reflect.DeepEqual(rw.Filters[0].Kinds, tc.f.Kinds) || rw.Filters[0].Limit != tc.f.Limit {
				t.Errorf("%s: only #p may change", tc.name)
			}
		}
	}
}

func TestExposureMixedKindStillRejected(t *testing.T) {
	r := newExposureRelay(policyModeEnforce, myScope())
	if ok, _ := admit(t, r, "ws", nostr.Filters{{Kinds: []int{5, 4}, Tags: nostr.TagMap{"p": {testStrange}}}}); ok {
		t.Fatal("a mixed observe / non-observe filter must stay rejected")
	}
}

func TestExposureUntouched(t *testing.T) {
	r := newExposureRelay(policyModeEnforce, myScope())
	for _, fs := range []nostr.Filters{
		{{Kinds: []int{4}, Authors: []string{testPubkey}, Tags: nostr.TagMap{"p": {testStrange}}}}, // what I sent
		{{Kinds: []int{106}, Authors: []string{testPubkey}, Tags: nostr.TagMap{"i": {testIHash}}}},
		{{Kinds: []int{4, 1404}, Authors: []string{testFriend}, Tags: nostr.TagMap{"p": {testPubkey}}}},
		{{Kinds: []int{0}, Authors: []string{testStrange}}},
		{{Kinds: []int{106}, Tags: nostr.TagMap{"i": {}}}}, // empty #i matches nothing already
	} {
		ok, rw := admit(t, r, "ws", fs)
		if !ok || (rw != nil && rw.Changed) {
			t.Errorf("%v: want accepted and untouched, ok=%v rw=%+v", fs, ok, rw)
		}
	}
	// no pubkey (internal services): never judged, no rewrite
	ok, _, rw := r.AcceptReqRewrite(reqCtx("", "http"), "", nostr.Filters{{Kinds: []int{4}, Tags: nostr.TagMap{"i": {testIHash}}}, {IDs: []string{"x"}}}, "")
	if !ok || rw != nil {
		t.Fatalf("no pubkey: ok=%v rw=%v", ok, rw)
	}
}

func TestExposureGating(t *testing.T) {
	f := nostr.Filters{{Kinds: []int{5}, Tags: nostr.TagMap{"p": {testStrange}}}}

	r := newExposureRelay(policyModeEnforce, myScope())
	r.exposure.observeKinds = map[int]struct{}{106: {}, 39306: {}}
	if _, rw := admit(t, r, "ws", f); rw == nil || rw.Changed {
		t.Fatalf("kind 5 not in EXPOSURE_OBSERVE_KINDS: must stay shadow, got %+v", rw)
	}
	r.exposure.observeKinds = map[int]struct{}{5: {}}
	if _, rw := admit(t, r, "ws", f); rw == nil || !rw.Changed {
		t.Fatal("kind 5 listed: must be enforced")
	}
	r.exposure.rules = map[string]bool{exposureRuleI: true}
	if _, rw := admit(t, r, "ws", f); rw == nil || rw.Changed {
		t.Fatal("rule observe not listed: must stay shadow")
	}
}

// ---- #i and #e-only anchors (T-I) ----

func TestExposureIAndEAnchors(t *testing.T) {
	// Scope rule in enforce (the relay's normal setting): it narrows the
	// filters it cannot tie to the requester itself and refuses #p values
	// outside S(P) and foreign authors, whatever #i the filter carries.
	r := newExposureRelay(policyModeEnforce, myScope())
	cases := []struct {
		name  string
		f     nostr.Filter
		wantP []string // nil: refused at admission
	}{
		{"#i without #p", nostr.Filter{Kinds: []int{106, 104}, Tags: nostr.TagMap{"i": {testIHash}}}, []string{testPubkey}},
		// kind 104 is not an observe kind (observe-kind hits are only logged)
		{"#i with service author", nostr.Filter{Kinds: []int{104}, Authors: []string{testService}, Tags: nostr.TagMap{"i": {testIHash}}}, nil},
		{"any kind with #i:[V]", nostr.Filter{Kinds: []int{4, 1404, 5, 39306}, Tags: nostr.TagMap{"i": {testStrange}}}, []string{testPubkey}},
		{"#i with a foreign #p", nostr.Filter{Kinds: []int{104}, Tags: nostr.TagMap{"i": {testIHash}, "p": {testPubkey, testStrange}}}, nil},
		{"#e only anchor", nostr.Filter{Kinds: []int{32042}, Tags: nostr.TagMap{"e": {testIHash}}}, []string{testPubkey}},
	}
	for _, tc := range cases {
		ok, rw := admit(t, r, "http", nostr.Filters{tc.f})
		if tc.wantP == nil {
			if ok {
				t.Errorf("%s: must be refused, got rw=%+v", tc.name, rw)
			}
			continue
		}
		if !ok || rw == nil || !rw.Changed || !reflect.DeepEqual(pOf(rw.Filters[0]), tc.wantP) {
			t.Errorf("%s: ok=%v rw=%+v want #p %v", tc.name, ok, rw, tc.wantP)
			continue
		}
		if !reflect.DeepEqual(rw.Filters[0].Tags["i"], tc.f.Tags["i"]) {
			t.Errorf("%s: #i must be kept", tc.name)
		}
	}

	// Scope rule in shadow: the exposure rule T-I itself narrows.
	r.policy.scope.mode = policyModeShadow
	for _, tc := range []struct {
		name  string
		f     nostr.Filter
		wantP []string
	}{
		{"#i without #p", nostr.Filter{Kinds: []int{106, 104}, Tags: nostr.TagMap{"i": {testIHash}}}, []string{testPubkey}},
		{"#i with service author", nostr.Filter{Kinds: []int{32042}, Authors: []string{testService}, Tags: nostr.TagMap{"i": {testIHash}}}, []string{testPubkey}},
		{"#i with #p: intersect", nostr.Filter{Kinds: []int{106}, Tags: nostr.TagMap{"i": {testIHash}, "p": {testPubkey, testStrange}}}, []string{testPubkey}},
		{"#e only anchor", nostr.Filter{Kinds: []int{32042}, Tags: nostr.TagMap{"e": {testIHash}}}, []string{testPubkey}},
	} {
		ok, rw := admit(t, r, "http", nostr.Filters{tc.f})
		if !ok || rw == nil || !rw.Changed || !reflect.DeepEqual(pOf(rw.Filters[0]), tc.wantP) {
			t.Errorf("shadow scope, %s: ok=%v rw=%+v want #p %v", tc.name, ok, rw, tc.wantP)
		}
	}
	// #i with only foreign #p: dropped
	_, rw := admit(t, r, "http", nostr.Filters{{Kinds: []int{106}, Tags: nostr.TagMap{"i": {testIHash}, "p": {testStrange}}}})
	if rw == nil || !rw.Drop[0] {
		t.Fatal("#i with only foreign #p must be dropped")
	}
	// rule e off: #e-only untouched; i-exempt kinds untouched
	r.exposure.rules = map[string]bool{exposureRuleI: true}
	r.exposure.iExemptKinds = map[int]struct{}{105: {}}
	if _, rw := admit(t, r, "http", nostr.Filters{{Kinds: []int{32042}, Tags: nostr.TagMap{"e": {testIHash}}}}); rw != nil && rw.Changed {
		t.Fatal("rule e not enabled: #e-only must stay untouched")
	}
	if _, rw := admit(t, r, "http", nostr.Filters{{Kinds: []int{105}, Tags: nostr.TagMap{"i": {testIHash}}}}); rw != nil {
		t.Fatal("i-exempt kind must not be planned at all")
	}
}

// Live subscriptions use the rewritten filter: go-nostr Match only lets
// events addressed to R through.
func TestExposureIAndEAnchorsLiveMatch(t *testing.T) {
	r := newExposureRelay(policyModeEnforce, myScope())
	_, rw := admit(t, r, "ws", nostr.Filters{{Kinds: []int{106, 104}, Tags: nostr.TagMap{"i": {testIHash}}}})
	live := served(nil, rw)
	call := func(p ...string) *nostr.Event {
		tags := nostr.Tags{{"i", testIHash}}
		for _, v := range p {
			tags = append(tags, nostr.Tag{"p", v})
		}
		return &nostr.Event{Kind: 104, PubKey: testService, Tags: tags}
	}
	if !live.Match(call(testPubkey, testFriend)) {
		t.Fatal("a call between me and a friend must still be pushed")
	}
	if live.Match(call(testFriend, testStrange)) {
		t.Fatal("a call between two others must not be pushed")
	}
}

// ---- ids egress (T-ID) ----

func TestExposureIDsEgress(t *testing.T) {
	src := myScope()
	r := newExposureRelay(policyModeEnforce, src)
	c := r.policy.scope.cache
	now := time.Unix(1_000_000, 0)
	c.now = func() time.Time { return now }

	_, rw := admit(t, r, "http", nostr.Filters{{IDs: []string{"a", "b"}}})
	if rw == nil || rw.Changed || rw.Egress[0] == nil {
		t.Fatalf("ids: want an egress check without rewriting, got %+v", rw)
	}
	eg := rw.Egress[0]
	cases := []struct {
		name string
		evt  *nostr.Event
		want bool
	}{
		{"my own event", &nostr.Event{Kind: 4, PubKey: testPubkey, Tags: nostr.Tags{{"p", testStrange}}}, true},
		{"dm to me", &nostr.Event{Kind: 4, PubKey: testFriend, Tags: nostr.Tags{{"p", testPubkey}}}, true},
		{"dm between others", &nostr.Event{Kind: 4, PubKey: testFriend, Tags: nostr.Tags{{"p", testStrange}}}, false},
		{"group wrap to my gen", &nostr.Event{Kind: 1059, PubKey: testOneTime, Tags: nostr.Tags{{"p", testGen}}}, true},
		{"channel message", &nostr.Event{Kind: 4001, PubKey: testFriend, Tags: nostr.Tags{{"p", testChannel}}}, true},
		{"39301 pointing at me via #d", &nostr.Event{Kind: 39301, PubKey: testFriend, Tags: nostr.Tags{{"d", testPubkey}}}, true},
		{"profile", &nostr.Event{Kind: 0, PubKey: testStrange}, true},
	}
	for _, tc := range cases {
		if got := eg(tc.evt); got != tc.want {
			t.Errorf("%s: related=%v want %v", tc.name, got, tc.want)
		}
	}

	// a key rotated after S(P) was cached: the miss reload finds it
	newGen := "8888888888888888888888888888888888888888888888888888888888888888"
	src.sets[testPubkey][newGen] = struct{}{}
	now = now.Add(time.Minute) // past refreshAfter
	if !eg(&nostr.Event{Kind: 1059, PubKey: testOneTime, Tags: nostr.Tags{{"p", newGen}}}) {
		t.Fatal("a just-rotated group key must pass through the miss reload")
	}

	// COUNT in enforce keeps the egress (counted by query)
	_, rw = admit(t, r, "count", nostr.Filters{{IDs: []string{"a"}}})
	if rw == nil || rw.Egress[0] == nil {
		t.Fatal("enforce COUNT of ids must count through egress")
	}
}

// ---- S(P) unavailable: on_scope_error open / self ----

func TestExposureScopeUnavailable(t *testing.T) {
	logs := captureLogs(t)
	src := &gatedScopeSource{release: make(chan struct{}), sets: map[string]map[string]struct{}{testPubkey: {testGen: {}}}}
	defer close(src.release)
	for _, mode := range []string{exposureOnErrOpen, exposureOnErrSelf} {
		r, c := newSyncWaitRelay(src, 30*time.Millisecond)
		r.policy.scope.observeKinds = testObserveKinds
		r.exposure = &exposure{exposureConfig: exposureConfig{mode: policyModeEnforce, rules: allRules(), observeKinds: testObserveKinds, onScopeError: mode}, scope: r.policy.scope}
		_ = c
		fs := nostr.Filters{
			{Kinds: []int{1059}, Tags: nostr.TagMap{"p": {testPubkey, testGen}, "k": {"3048"}}},
			{Kinds: []int{106, 104}, Tags: nostr.TagMap{"i": {testIHash}}},
			{IDs: []string{"x"}},
		}
		ok, rw := admit(t, r, "ws", fs)
		if !ok || rw == nil {
			t.Fatalf("%s: ok=%v rw=%v", mode, ok, rw)
		}
		// T-I without #p needs only R: applied in both modes
		if !reflect.DeepEqual(pOf(rw.Filters[1]), []string{testPubkey}) {
			t.Errorf("%s: #i filter not narrowed to R: %v", mode, rw.Filters[1])
		}
		switch mode {
		case exposureOnErrOpen:
			if !reflect.DeepEqual(pOf(rw.Filters[0]), []string{testPubkey, testGen}) || rw.Egress[2] != nil {
				t.Errorf("open: rules needing S(P) must be skipped: %+v", rw)
			}
		case exposureOnErrSelf:
			// A(R) = {R}: the observe-kind filter keeps only R, and ids
			// egress only accepts events about R
			if !reflect.DeepEqual(pOf(rw.Filters[0]), []string{testPubkey}) {
				t.Errorf("self: observe filter not narrowed to R: %v", rw.Filters[0])
			}
			if rw.Egress[2] == nil || rw.Egress[2](&nostr.Event{Kind: 1059, PubKey: testOneTime, Tags: nostr.Tags{{"p", testGen}}}) {
				t.Errorf("self: ids egress must only accept events about R")
			}
		}
		rw.Done()
	}
	if !strings.Contains(logs.String(), "scope_state=unavailable") || !strings.Contains(logs.String(), "scope_state=self") {
		t.Errorf("scope state not logged: %s", logs.String())
	}
}

// ---- U: the kind-1059 unknown-key exception ----

func TestExposureUnknown1059(t *testing.T) {
	var profileCalls atomic.Int32
	profiles := map[string]bool{testStrange: true}
	known := map[string]bool{testStaleGen: true}
	r := newExposureRelay(policyModeEnforce, myScope())
	r.exposure.unknown = newUnknownKeys(
		func(_ context.Context, v string) (bool, error) { profileCalls.Add(1); return profiles[v], nil },
		func(_ context.Context, v string) (bool, error) { return known[v], nil },
	)
	fs := nostr.Filters{{Kinds: []int{1059}, Tags: nostr.TagMap{"p": {testOneTime, testStrange, testStaleGen}, "k": {"3042"}}}}
	_, rw := admit(t, r, "http", fs)
	if rw == nil || !reflect.DeepEqual(pOf(rw.Filters[0]), []string{testOneTime}) {
		t.Fatalf("only the one-time key may stay (user with profile and known group key removed): %+v", rw)
	}
	admit(t, r, "http", fs)
	if n := profileCalls.Load(); n != 3 {
		t.Fatalf("profile lookups = %d, want 3 (second request served from cache)", n)
	}
	// not for other kinds
	_, rw = admit(t, r, "http", nostr.Filters{{Kinds: []int{5}, Tags: nostr.TagMap{"p": {testOneTime}}}})
	if rw == nil || !rw.Drop[0] {
		t.Fatal("the exception is for kind 1059 only")
	}
	// a lookup failure does not grant the exception
	r.exposure.unknown = newUnknownKeys(
		func(context.Context, string) (bool, error) { return false, errors.New("db down") },
		func(context.Context, string) (bool, error) { return false, nil },
	)
	_, rw = admit(t, r, "http", nostr.Filters{{Kinds: []int{1059}, Tags: nostr.TagMap{"p": {testOneTime}}}})
	if rw == nil || !rw.Drop[0] {
		t.Fatal("a failed lookup must not grant the exception")
	}
	// non-hex values are never unknown keys
	u := newUnknownKeys(func(context.Context, string) (bool, error) { return false, nil }, func(context.Context, string) (bool, error) { return false, nil })
	budget := newUnknownBudget(0)
	if u.isUnknown(context.Background(), "group-xyz", budget) {
		t.Fatal("non-hex value classified as unknown key")
	}
	budget.remaining.Store(0)
	if u.isUnknown(context.Background(), testOneTime, budget) {
		t.Fatal("an exhausted lookup budget must not grant the exception")
	}
	if !budget.wasExhausted() {
		t.Fatal("an exhausted lookup count must be recorded for the log")
	}
}

// The U lookups of one request share a total time
// limit; once it is used up, values are not granted the exception, and the
// time spent is logged.
func TestExposureUnknownTotalTimeout(t *testing.T) {
	logs := captureLogs(t)
	var calls atomic.Int32
	slow := func(ctx context.Context, _ string) (bool, error) {
		calls.Add(1)
		<-ctx.Done() // the database never answers
		return false, ctx.Err()
	}
	r := newExposureRelay(policyModeEnforce, myScope())
	r.exposure.unknownTotal = 40 * time.Millisecond
	r.exposure.unknown = newUnknownKeys(slow, func(context.Context, string) (bool, error) { return false, nil })
	vals := []string{}
	for _, c := range "89abcdef" {
		vals = append(vals, strings.Repeat(string(c), 64))
	}
	fs := nostr.Filters{{Kinds: []int{1059}, Tags: nostr.TagMap{"p": vals, "k": {"3042"}}}}
	start := time.Now()
	ok, rw := admit(t, r, "http", fs)
	elapsed := time.Since(start)
	if !ok || rw == nil || !rw.Drop[0] {
		t.Fatalf("values not looked up in time must not be granted the exception: ok=%v rw=%+v", ok, rw)
	}
	// 8 values x 500 ms per lookup would be 4 s; the total limit stops it
	// after the first lookup has used up the 40 ms
	if elapsed > 400*time.Millisecond {
		t.Fatalf("request took %v; the total U limit was not applied", elapsed)
	}
	if n := calls.Load(); n != 1 {
		t.Fatalf("lookups = %d, want 1 (the first one used up the total time)", n)
	}
	rw.Done()
	out := logs.String()
	for _, want := range []string{"unknown_lookups=1", "unknown_budget_exhausted=true", "unknown_lookup_ms="} {
		if !strings.Contains(out, want) {
			t.Errorf("log lacks %q: %s", want, out)
		}
	}
	if strings.Contains(out, "unknown_lookup_ms=0 ") {
		t.Errorf("the time spent in U must be logged: %s", out)
	}

	// the default comes from the environment (1 s) and is configurable
	if c := exposureConfigFromEnv(); c.unknownTotal != time.Second {
		t.Fatalf("default total = %v, want 1s", c.unknownTotal)
	}
	t.Setenv("NOSTR_RELAY_EXPOSURE_UNKNOWN_TOTAL_MS", "250")
	if c := exposureConfigFromEnv(); c.unknownTotal != 250*time.Millisecond {
		t.Fatalf("total = %v, want 250ms", c.unknownTotal)
	}
	t.Setenv("NOSTR_RELAY_EXPOSURE_UNKNOWN_TOTAL_MS", "0")
	if c := exposureConfigFromEnv(); c.unknownTotal != time.Second {
		t.Fatalf("invalid total must fall back to 1s, got %v", c.unknownTotal)
	}
}

// An ids filter whose rule is skipped because A(R)
// is unavailable (on_scope_error=open) is logged like the other filters.
func TestExposureIDsSkippedIsLogged(t *testing.T) {
	logs := captureLogs(t)
	src := &gatedScopeSource{release: make(chan struct{}), sets: map[string]map[string]struct{}{testPubkey: {testGen: {}}}}
	defer close(src.release)
	r, _ := newSyncWaitRelay(src, 30*time.Millisecond)
	r.policy.scope.observeKinds = testObserveKinds
	r.exposure = &exposure{exposureConfig: exposureConfig{mode: policyModeShadow, rules: allRules(), observeKinds: testObserveKinds, onScopeError: exposureOnErrOpen}, scope: r.policy.scope}
	fs := nostr.Filters{{IDs: []string{"x"}}}
	ok, rw := admit(t, r, "ws", fs)
	if !ok || rw == nil {
		t.Fatalf("ok=%v rw=%v", ok, rw)
	}
	if rw.Changed || rw.Egress[0] != nil || !reflect.DeepEqual(rw.Filters, fs) {
		t.Fatalf("an ids filter without A(R) must be served as is: %+v", rw)
	}
	rw.Done()
	out := logs.String()
	for _, want := range []string{"msg=exposure ", "skipped_no_scope=1", "scope_state=unavailable", "ids_filters=1"} {
		if !strings.Contains(out, want) {
			t.Errorf("log lacks %q: %s", want, out)
		}
	}
}

// With the scope rule in shadow, a real violation no
// longer hides the observe-only filters after it from the rewrite; the
// verdict is unchanged, and check (info == nil) is unchanged.
func TestScopeCheckDetailCollectsObservedAfterRealViolation(t *testing.T) {
	r := newExposureRelay(policyModeEnforce, myScope())
	s := r.policy.scope
	fs := nostr.Filters{
		{Kinds: []int{5}, Tags: nostr.TagMap{"p": {testStrange}}},                        // observe-only violation
		{Kinds: []int{4}, Authors: []string{testFriend}},                                 // real violation (authors)
		{Kinds: []int{1059}, Tags: nostr.TagMap{"p": {testStrange}, "k": {"3042"}}},      // observe-only violation
		{Kinds: []int{4}, Authors: []string{testPubkey}, Tags: nostr.TagMap{"p": {"x"}}}, // fine
		{Kinds: []int{1004}, Tags: nostr.TagMap{"p": {testPubkey}}},                      // fine
	}
	ctx := reqCtx(testPubkey, "ws")
	plain, err := s.check(ctx, testPubkey, fs)
	if err != nil {
		t.Fatal(err)
	}
	var info scopeCheckInfo
	detail, err := s.checkDetail(ctx, testPubkey, fs, &info)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(plain, detail) || plain == nil || plain.observe || plain.filterIdx != 1 {
		t.Fatalf("verdict changed: check=%+v checkDetail=%+v", plain, detail)
	}
	if !reflect.DeepEqual(info.observed, []int{0, 2}) || info.unavailable {
		t.Fatalf("observed = %v (unavailable=%v), want [0 2]", info.observed, info.unavailable)
	}

	// end to end: scope rule in shadow serves the request; exposure enforce
	// now narrows the observe filter after the real violation too
	s.mode = policyModeShadow
	ok, rw := admit(t, r, "ws", fs)
	if !ok || rw == nil {
		t.Fatalf("scope shadow must serve the request: ok=%v rw=%v", ok, rw)
	}
	if !rw.Drop[0] || !rw.Drop[2] {
		t.Fatalf("both observe-only filters must be dropped (#p outside A(R)): %+v", rw.Drop)
	}
	if rw.Drop[1] || rw.Drop[3] || rw.Drop[4] {
		t.Fatalf("other filters must be untouched: %+v", rw.Drop)
	}
}

func TestKnownKeyQueriesUseIndexedColumns(t *testing.T) {
	k := &knownKeySource{groupSchema: "moss_api", groupServiceSchema: "mosavi_group", channelSchema: "mosavi_channel"}
	qs := k.queries()
	if len(qs) != 4 || strings.Count(qs[0], "change_type = 'genkey'") != 16 {
		t.Fatalf("queries: %v", qs)
	}
	for _, q := range qs {
		if !strings.Contains(q, "$1") || !strings.Contains(q, "LIMIT 1") {
			t.Errorf("query must be a single-value existence check: %s", q)
		}
	}
}

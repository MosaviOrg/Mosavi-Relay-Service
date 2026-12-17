package main

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/MosaviOrg/Mosavi-Relay-Service/relayer/v2"
	"github.com/nbd-wtf/go-nostr"
)

const (
	testPubkey = "f5a3e736732e29f1b5dd8024717e83025352452de79802e18f73c64301d8c894"
	testBot    = "9f740c29ef9d6ff4e7898f3526649dfc79368af4cd8db0c7a59c6aa6612142e4"
)

func TestMemLimiterWindowAndPrune(t *testing.T) {
	now := time.Unix(1_000_000, 0)
	m := newMemLimiter()
	m.now = func() time.Time { return now }
	m.lastPrune = now
	ctx := context.Background()

	if got, _ := m.Add(ctx, "a", 3, time.Minute); got != 3 {
		t.Fatalf("first add: got %d want 3", got)
	}
	if got, _ := m.Add(ctx, "a", 4, time.Minute); got != 7 {
		t.Fatalf("second add: got %d want 7", got)
	}

	// next window resets the count
	now = now.Add(time.Minute)
	if got, _ := m.Add(ctx, "a", 1, time.Minute); got != 1 {
		t.Fatalf("new window: got %d want 1", got)
	}

	// a stale key is pruned once the prune interval has passed
	m.Add(ctx, "stale", 1, time.Minute)
	now = now.Add(2 * time.Minute)
	m.Add(ctx, "a", 1, time.Minute)
	m.mu.Lock()
	_, staleExists := m.buckets["stale"]
	m.mu.Unlock()
	if staleExists {
		t.Fatalf("stale key was not pruned")
	}
}

func newTestRelay(mode string, perPubkey int64, maxAuthors int) *Relay {
	return &Relay{
		blockset: map[string]struct{}{},
		policy: &queryPolicy{
			mode:                mode,
			perPubkey:           perPubkey,
			window:              time.Minute,
			maxAuthorsPerFilter: maxAuthors,
			lim:                 newMemLimiter(),
			backend:             "memory",
			botPubkey:           testBot,
		},
	}
}

func policyCtx(path, pubkey string) context.Context {
	ctx := context.WithValue(context.Background(), relayer.QueryPathContextKey, path)
	if pubkey != "" {
		ctx = context.WithValue(ctx, "userPubkey", pubkey)
	}
	return ctx
}

func authors(n int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = strings.Repeat("a", 63) + string(rune('0'+i%10))
	}
	return out
}

func TestPolicyRulesEnforce(t *testing.T) {
	tests := []struct {
		name       string
		filters    nostr.Filters
		wantOK     bool
		wantPrefix string
	}{
		{"search rejected", nostr.Filters{{Kinds: []int{1}, Authors: authors(1), Search: "x"}}, false, policyReasonSearch},
		{"ids without kinds accepted", nostr.Filters{{IDs: []string{"abc"}, Limit: 1}}, true, ""},
		{"empty ids list rejected", nostr.Filters{{Kinds: []int{1}, IDs: []string{}}}, false, policyReasonNoAnchor},
		{"empty authors list rejected", nostr.Filters{{Kinds: []int{0}, Authors: []string{}}}, false, policyReasonNoAnchor},
		{"empty #p list accepted", nostr.Filters{{Kinds: []int{39306}, Tags: nostr.TagMap{"p": {}}}}, true, ""},
		{"empty filter rejected", nostr.Filters{{}}, false, policyReasonNoKinds},
		{"limit only rejected", nostr.Filters{{Limit: 10}}, false, policyReasonNoKinds},
		{"kinds only rejected", nostr.Filters{{Kinds: []int{0}, Limit: 500}}, false, policyReasonNoAnchor},
		{"kinds with time window rejected", nostr.Filters{{Kinds: []int{1059}, Since: ptrTs(1), Until: ptrTs(2)}}, false, policyReasonNoAnchor},
		{"kinds with #k only rejected", nostr.Filters{{Kinds: []int{1059}, Tags: nostr.TagMap{"k": {"3048"}}}}, false, policyReasonNoAnchor},
		{"kinds with #i accepted", nostr.Filters{{Kinds: []int{1}, Tags: nostr.TagMap{"i": {"anything"}}}}, true, ""},
		{"kinds with #p multi accepted", nostr.Filters{{Kinds: []int{1059}, Tags: nostr.TagMap{"p": {"g1", "g2", "g3"}, "k": {"3048"}}}}, true, ""},
		{"kinds with #e accepted", nostr.Filters{{Kinds: []int{7}, Tags: nostr.TagMap{"e": {"evt"}}}}, true, ""},
		{"kinds with #d accepted", nostr.Filters{{Kinds: []int{30000}, Tags: nostr.TagMap{"d": {"x"}}}}, true, ""},
		{"kinds with authors accepted", nostr.Filters{{Kinds: []int{0}, Authors: authors(3)}}, true, ""},
		{"one filter without anchor rejects the whole request", nostr.Filters{
			{Kinds: []int{0}, Authors: authors(1)},
			{Kinds: []int{1059}, Tags: nostr.TagMap{"p": {testPubkey}}},
			{Kinds: []int{4001}},
		}, false, policyReasonNoAnchor},
		{"bot as author is only observed", nostr.Filters{{Kinds: []int{39305}, Authors: []string{testBot}}}, true, ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r := newTestRelay(policyModeEnforce, 1000, 500)
			ok, reason := r.AcceptReqWithReason(policyCtx("ws", testPubkey), "sub", tc.filters, "")
			if ok != tc.wantOK {
				t.Fatalf("ok=%v reason=%q, want ok=%v", ok, reason, tc.wantOK)
			}
			if !ok && !strings.HasPrefix(reason, tc.wantPrefix) {
				t.Fatalf("reason %q does not start with %q", reason, tc.wantPrefix)
			}
		})
	}
}

func ptrTs(v int64) *nostr.Timestamp {
	ts := nostr.Timestamp(v)
	return &ts
}

func TestPolicyBlocklist(t *testing.T) {
	for _, mode := range []string{policyModeEnforce, policyModeShadow, policyModeOff} {
		r := newTestRelay(mode, 1000, 500)
		r.blockset[testPubkey] = struct{}{}
		ok, reason := r.AcceptReqWithReason(policyCtx("ws", testPubkey), "sub", nostr.Filters{{Kinds: []int{1}, Authors: authors(1)}}, "")
		if ok || reason != policyReasonBlocked {
			t.Fatalf("mode %s: blocked pubkey: ok=%v reason=%q", mode, ok, reason)
		}
	}
	r := newTestRelay(policyModeEnforce, 1000, 500)
	r.blockset[testPubkey] = struct{}{}
	// authenticated pubkey takes precedence over the header pubkey
	if ok, _ := r.AcceptReqWithReason(policyCtx("ws", "other"), "sub", nostr.Filters{{Kinds: []int{1}, Authors: authors(1)}}, testPubkey); ok {
		t.Fatalf("blocked authed pubkey was accepted")
	}
}

func TestPolicyKind0Budget(t *testing.T) {
	r := newTestRelay(policyModeEnforce, 5, 500)
	ctx := policyCtx("ws", testPubkey)
	twoFilters := nostr.Filters{
		{Kinds: []int{0}, Authors: authors(2)},
		{Kinds: []int{0, 3}, Authors: authors(1)},
	}
	// cost 3 -> total 3, within budget
	if ok, reason := r.AcceptReqWithReason(ctx, "s1", twoFilters, ""); !ok {
		t.Fatalf("first request rejected: %s", reason)
	}
	// cost 3 -> total 6 > 5
	ok, reason := r.AcceptReqWithReason(ctx, "s2", twoFilters, "")
	if ok || reason != policyReasonKind0Rate {
		t.Fatalf("second request: ok=%v reason=%q", ok, reason)
	}
	// non kind-0 filters do not consume the budget
	if ok, reason := r.AcceptReqWithReason(ctx, "s3", nostr.Filters{{Kinds: []int{1}, Authors: authors(4)}}, ""); !ok {
		t.Fatalf("kind-1 query rejected: %s", reason)
	}
	// another pubkey has its own budget
	if ok, reason := r.AcceptReqWithReason(policyCtx("ws", "other"), "s4", twoFilters, ""); !ok {
		t.Fatalf("other pubkey rejected: %s", reason)
	}
}

func TestPolicyMaxAuthorsPerFilter(t *testing.T) {
	r := newTestRelay(policyModeEnforce, 1000, 2)
	ok, reason := r.AcceptReqWithReason(policyCtx("http", testPubkey), "", nostr.Filters{{Kinds: []int{0}, Authors: authors(3)}}, "")
	if ok || reason != policyReasonAuthors {
		t.Fatalf("ok=%v reason=%q", ok, reason)
	}
	// the cap applies to kind-0 only
	if ok, reason := r.AcceptReqWithReason(policyCtx("http", testPubkey), "", nostr.Filters{{Kinds: []int{1}, Authors: authors(3)}}, ""); !ok {
		t.Fatalf("kind-1 with 3 authors rejected: %s", reason)
	}
}

func TestPolicyModes(t *testing.T) {
	bad := nostr.Filters{{Kinds: []int{0}, Limit: 10}}

	shadow := newTestRelay(policyModeShadow, 1000, 500)
	if ok, _ := shadow.AcceptReqWithReason(policyCtx("ws", testPubkey), "s", bad, ""); !ok {
		t.Fatalf("shadow mode rejected a request")
	}

	off := newTestRelay(policyModeOff, 1000, 500)
	if ok, _ := off.AcceptReqWithReason(policyCtx("ws", testPubkey), "s", nostr.Filters{{Search: "x"}}, ""); !ok {
		t.Fatalf("off mode rejected a request")
	}

	nilPolicy := &Relay{}
	if ok, _ := nilPolicy.AcceptReqWithReason(policyCtx("ws", testPubkey), "s", bad, ""); !ok {
		t.Fatalf("nil policy rejected a request")
	}
}

func TestPolicyEmptyTagFromJSON(t *testing.T) {
	var fs nostr.Filters
	if err := json.Unmarshal([]byte(`[{"kinds":[1059],"since":1,"until":2,"#k":["3040"],"#p":[]},{"kinds":[4,1059,39302],"since":1,"limit":10000}]`), &fs); err != nil {
		t.Fatal(err)
	}
	r := newTestRelay(policyModeEnforce, 1000, 500)
	if ok, reason := r.AcceptReqWithReason(policyCtx("http", testPubkey), "", fs[:1], ""); !ok {
		t.Fatalf("empty #p from JSON rejected: %s", reason)
	}
	if ok, reason := r.AcceptReqWithReason(policyCtx("ws", testPubkey), "m5", fs[1:], ""); ok || reason != policyReasonNoAnchor {
		t.Fatalf("missing #p accepted: ok=%v reason=%q", ok, reason)
	}
}

func TestPolicyMaxFiltersByPath(t *testing.T) {
	r := newTestRelay(policyModeOff, 1000, 500)
	many := make(nostr.Filters, relayLimitationDocument.MaxFilters+1)
	for i := range many {
		many[i] = nostr.Filter{Kinds: []int{1}, Authors: authors(1)}
	}
	if ok, reason := r.AcceptReqWithReason(policyCtx("ws", testPubkey), "s", many, ""); ok || !strings.HasPrefix(reason, "blocked: too many filters") {
		t.Fatalf("ws: ok=%v reason=%q", ok, reason)
	}
	if ok, _ := r.AcceptReqWithReason(policyCtx("http", testPubkey), "", many, ""); !ok {
		t.Fatalf("http path should not apply the websocket filter cap")
	}
}

func TestRedactDSN(t *testing.T) {
	cases := map[string]string{
		"postgres://relay_dbuser:example-password-1!@db.example:5432/mosavi?sslmode=require": "postgres://relay_dbuser:xxxxx@db.example:5432/mosavi?sslmode=require",
		"postgres://user@db.example/mosavi":                                                  "postgres://user@db.example/mosavi",
		"nostr-relay.sqlite":                                                                 "nostr-relay.sqlite",
	}
	for in, want := range cases {
		if got := redactDSN(in); got != want {
			t.Errorf("redactDSN(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestRedactDSNHidesKeywordAndQueryPasswords(t *testing.T) {
	if got := redactDSN("host=db user=u password=secretpw dbname=x"); strings.Contains(got, "secretpw") {
		t.Errorf("keyword DSN leaked: %q", got)
	}
	if got := redactDSN("postgres://u:p@h/d?password=zzzpw&sslmode=require"); strings.Contains(got, "zzzpw") || strings.Contains(got, ":p@") {
		t.Errorf("query password leaked: %q", got)
	}
}

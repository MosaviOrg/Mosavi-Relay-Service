package main

import (
	"testing"

	"github.com/nbd-wtf/go-nostr"
)

// Requests without identity (no AUTH, no edge pubkey) get the strictest
// policy when NOSTR_RELAY_ANON_QUERY_MODE is shadow or enforce: only fetch by
// id and kind-0 profiles are in scope, and kind-0 is charged to one shared
// anonymous bucket.

const anonTestPubkey = "4f9c5aa19e97f286dbb583ef9f927fd28d79499f209757b5eb4efa8a901f85cd"

func newAnonTestRelay(mode, anonMode string, anonLimit int64) *Relay {
	r := newTestRelay(mode, 1000, 500)
	r.policy.anonMode = anonMode
	r.policy.anonLimit = anonLimit
	return r
}

func TestPolicyAnonymousScope(t *testing.T) {
	foreign := nostr.Filters{{Kinds: []int{1059}, Tags: nostr.TagMap{"p": {anonTestPubkey}}}}
	cases := []struct {
		name    string
		filters nostr.Filters
		wantOK  bool
	}{
		{"recipient filter rejected", foreign, false},
		{"authors filter rejected", nostr.Filters{{Kinds: []int{1}, Authors: []string{anonTestPubkey}}}, false},
		{"#d filter rejected", nostr.Filters{{Kinds: []int{30000}, Tags: nostr.TagMap{"d": {anonTestPubkey}}}}, false},
		{"#e filter rejected", nostr.Filters{{Kinds: []int{7}, Tags: nostr.TagMap{"e": {"evt"}}}}, false},
		{"#i filter rejected", nostr.Filters{{Kinds: []int{1}, Tags: nostr.TagMap{"i": {"x"}}}}, false},
		{"fetch by id accepted", nostr.Filters{{IDs: []string{"abc"}}}, true},
		{"kind-0 profiles accepted", nostr.Filters{{Kinds: []int{0}, Authors: authors(3)}}, true},
		{"empty tag list accepted", nostr.Filters{{Kinds: []int{1059}, Tags: nostr.TagMap{"p": {}}}}, true},
		{"one out-of-scope filter rejects the request", nostr.Filters{
			{Kinds: []int{0}, Authors: authors(1)},
			foreign[0],
		}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := newAnonTestRelay(policyModeEnforce, policyModeEnforce, 1000)
			ok, reason := r.AcceptReqWithReason(policyCtx("ws", ""), "s", tc.filters, "")
			if ok != tc.wantOK {
				t.Fatalf("anonymous: ok=%v reason=%q, want ok=%v", ok, reason, tc.wantOK)
			}
			if !ok && reason != policyReasonScope {
				t.Fatalf("reason = %q, want %q", reason, policyReasonScope)
			}
			// the same filters with an identity are not judged by the anonymous rule
			if ok, reason := r.AcceptReqWithReason(policyCtx("ws", anonTestPubkey), "s", tc.filters, ""); !ok {
				t.Fatalf("identified request rejected: %q", reason)
			}
			if ok, reason := r.AcceptReqWithReason(policyCtx("ws", ""), "s", tc.filters, anonTestPubkey); !ok {
				t.Fatalf("authenticated request rejected: %q", reason)
			}
		})
	}
}

func TestPolicyAnonymousModes(t *testing.T) {
	foreign := nostr.Filters{{Kinds: []int{1059}, Tags: nostr.TagMap{"p": {anonTestPubkey}}}}
	cases := []struct {
		name, mode, anonMode string
		wantOK               bool
	}{
		{"enforce rejects", policyModeEnforce, policyModeEnforce, false},
		{"shadow serves", policyModeEnforce, policyModeShadow, true},
		{"off serves (previous behaviour)", policyModeEnforce, policyModeOff, true},
		{"unset serves (previous behaviour)", policyModeEnforce, "", true},
		// the anonymous mode takes effect on its own
		{"anonymous enforce under policy shadow rejects", policyModeShadow, policyModeEnforce, false},
		{"anonymous enforce under policy off rejects", policyModeOff, policyModeEnforce, false},
		{"anonymous shadow under policy off serves", policyModeOff, policyModeShadow, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := newAnonTestRelay(tc.mode, tc.anonMode, 1000)
			for _, path := range []string{"ws", "count", "http"} {
				if ok, reason := r.AcceptReqWithReason(policyCtx(path, ""), "s", foreign, ""); ok != tc.wantOK {
					t.Fatalf("%s: ok=%v reason=%q, want ok=%v", path, ok, reason, tc.wantOK)
				}
			}
		})
	}
}

// With the anonymous mode stricter than the query policy mode, only requests
// without identity are judged in the stricter mode: the whole chain (search,
// anchor, scope, kind-0 budget) rejects them, while identified requests keep
// the query policy mode.
func TestPolicyAnonymousEnforceIndependentOfPolicyMode(t *testing.T) {
	cases := []struct {
		name       string
		filters    nostr.Filters
		wantReason string
	}{
		{"out of scope", nostr.Filters{{Kinds: []int{1059}, Tags: nostr.TagMap{"p": {anonTestPubkey}}}}, policyReasonScope},
		{"all profiles (no anchor)", nostr.Filters{{Kinds: []int{0}, Limit: 500}}, policyReasonNoAnchor},
		{"profile search", nostr.Filters{{Kinds: []int{0}, Authors: authors(1), Search: "x"}}, policyReasonSearch},
		{"no kinds", nostr.Filters{{Tags: nostr.TagMap{"p": {}}}}, policyReasonNoKinds},
	}
	for _, policyMode := range []string{policyModeShadow, policyModeOff} {
		for _, tc := range cases {
			t.Run(policyMode+"/"+tc.name, func(t *testing.T) {
				r := newAnonTestRelay(policyMode, policyModeEnforce, 1000)
				ok, reason := r.AcceptReqWithReason(policyCtx("http", ""), "", tc.filters, "")
				if ok || reason != tc.wantReason {
					t.Fatalf("anonymous: ok=%v reason=%q, want rejected with %q", ok, reason, tc.wantReason)
				}
				// an identified request with the same filters keeps the
				// query policy mode (shadow / off): served
				if ok, reason := r.AcceptReqWithReason(policyCtx("http", anonTestPubkey), "", tc.filters, ""); !ok {
					t.Fatalf("identified request rejected: %q", reason)
				}
			})
		}
	}

	// the shared anonymous kind-0 budget is enforced under a shadow policy
	r := newAnonTestRelay(policyModeShadow, policyModeEnforce, 2)
	if ok, reason := r.AcceptReqWithReason(policyCtx("ws", ""), "s", nostr.Filters{{Kinds: []int{0}, Authors: authors(3)}}, ""); ok || reason != policyReasonKind0Rate {
		t.Fatalf("anonymous over budget: ok=%v reason=%q", ok, reason)
	}
	// still allowed: fetch by id
	if ok, reason := r.AcceptReqWithReason(policyCtx("ws", ""), "s", nostr.Filters{{IDs: []string{"abc"}}}, ""); !ok {
		t.Fatalf("anonymous fetch by id rejected: %q", reason)
	}
}

func TestPolicyAnonymousKind0Bucket(t *testing.T) {
	twoFilters := nostr.Filters{
		{Kinds: []int{0}, Authors: authors(2)},
		{Kinds: []int{0, 3}, Authors: authors(1)},
	}

	r := newAnonTestRelay(policyModeEnforce, policyModeEnforce, 5)
	anon := policyCtx("ws", "")
	// cost 3 -> total 3, within the anonymous budget
	if ok, reason := r.AcceptReqWithReason(anon, "s1", nostr.Filters{twoFilters[0], {Kinds: []int{0}, Authors: authors(1)}}, ""); !ok {
		t.Fatalf("first anonymous request rejected: %s", reason)
	}
	// cost 3 -> total 6 > 5; the bucket is shared by every anonymous request
	if ok, reason := r.AcceptReqWithReason(policyCtx("http", ""), "", nostr.Filters{twoFilters[0], {Kinds: []int{0}, Authors: authors(1)}}, ""); ok || reason != policyReasonKind0Rate {
		t.Fatalf("second anonymous request: ok=%v reason=%q", ok, reason)
	}
	// a pubkey keeps its own budget
	if ok, reason := r.AcceptReqWithReason(policyCtx("ws", anonTestPubkey), "s3", nostr.Filters{twoFilters[0], {Kinds: []int{0}, Authors: authors(1)}}, ""); !ok {
		t.Fatalf("identified request rejected: %s", reason)
	}

	// shadow: over budget is logged but served
	shadow := newAnonTestRelay(policyModeEnforce, policyModeShadow, 1)
	if ok, reason := shadow.AcceptReqWithReason(anon, "s4", nostr.Filters{{Kinds: []int{0}, Authors: authors(3)}}, ""); !ok {
		t.Fatalf("shadow anonymous request rejected: %s", reason)
	}

	// off: no anonymous budget at all (previous behaviour)
	off := newAnonTestRelay(policyModeEnforce, policyModeOff, 1)
	for i := 0; i < 3; i++ {
		if ok, reason := off.AcceptReqWithReason(anon, "s5", nostr.Filters{{Kinds: []int{0}, Authors: authors(3)}}, ""); !ok {
			t.Fatalf("off: anonymous request %d rejected: %s", i, reason)
		}
	}

	// a mixed request (out of scope + over budget) in shadow is still served
	mixed := newAnonTestRelay(policyModeEnforce, policyModeShadow, 1)
	if ok, reason := mixed.AcceptReqWithReason(anon, "s6", nostr.Filters{{Kinds: []int{0, 1}, Authors: authors(3)}}, ""); !ok {
		t.Fatalf("shadow mixed request rejected: %s", reason)
	}
}

func TestPolicyAnonymousModeFromEnv(t *testing.T) {
	cases := []struct {
		env, limitEnv string
		wantMode      string
		wantLimit     int64
	}{
		{"", "", policyModeShadow, anonKind0Limit},
		{"enforce", "20", policyModeEnforce, 20},
		{" OFF ", "", policyModeOff, anonKind0Limit},
		{"bogus", "-1", policyModeShadow, anonKind0Limit},
	}
	for _, tc := range cases {
		t.Run(tc.env, func(t *testing.T) {
			t.Setenv(anonModeEnvName, tc.env)
			t.Setenv("NOSTR_RELAY_KIND0_LIMIT_ANON", tc.limitEnv)
			r := &Relay{}
			r.loadQueryPolicyFromEnv()
			if r.policy.anonMode != tc.wantMode || r.policy.anonLimit != tc.wantLimit {
				t.Fatalf("anonMode=%q anonLimit=%d, want %q %d", r.policy.anonMode, r.policy.anonLimit, tc.wantMode, tc.wantLimit)
			}
		})
	}
}

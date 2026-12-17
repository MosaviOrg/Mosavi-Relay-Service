package main

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/nbd-wtf/go-nostr"
)

const (
	testFriend  = "1111111111111111111111111111111111111111111111111111111111111111"
	testStrange = "2222222222222222222222222222222222222222222222222222222222222222"
	testGen     = "3333333333333333333333333333333333333333333333333333333333333333"
	testGroup   = "group-aaaa"
	testChannel = "channel-bbbb"
)

type fakeScopeSource struct {
	sets  map[string]map[string]struct{}
	err   error
	loads int
}

func (f *fakeScopeSource) Load(_ context.Context, pubkey string) (map[string]struct{}, error) {
	f.loads++
	if f.err != nil {
		return nil, f.err
	}
	set := map[string]struct{}{pubkey: {}}
	for v := range f.sets[pubkey] {
		set[v] = struct{}{}
	}
	return set, nil
}

const testService = "c21cf92574e7db086a3777aa9bfa9cc0a8c4e38687574f6dc4fabcce22a270ed"

func newScopeTestRelay(mode string, src scopeSource) *Relay {
	r := newTestRelay(policyModeEnforce, 0, 500)
	c := newScopeCache(src, 5*time.Minute, 10*time.Second)
	c.sync = true
	r.policy.scope = &scopeRule{mode: mode, cache: c,
		servicePubkeys: map[string]struct{}{testService: {}, testBot: {}}}
	return r
}

func TestScopeRules(t *testing.T) {
	src := &fakeScopeSource{sets: map[string]map[string]struct{}{
		testPubkey: {testGen: {}, testGroup: {}, testChannel: {}},
	}}
	tests := []struct {
		name     string
		filters  nostr.Filters
		wantRule string // "" = allowed
	}{
		{"my own events, any recipient", nostr.Filters{{Kinds: []int{4, 1404}, Authors: []string{testPubkey}, Tags: nostr.TagMap{"p": {testStrange}}}}, ""},
		{"friend to me", nostr.Filters{{Kinds: []int{4, 1404}, Authors: []string{testFriend}, Tags: nostr.TagMap{"p": {testPubkey}}}}, ""},
		{"stranger to stranger", nostr.Filters{{Kinds: []int{4, 1404}, Authors: []string{testStrange}, Tags: nostr.TagMap{"p": {testFriend}}}}, scopeRuleP},
		{"someone else's everything", nostr.Filters{{Kinds: []int{4, 1404}, Authors: []string{testStrange}}}, scopeRuleAuthors},
		{"gift wrap to me and my groups", nostr.Filters{{Kinds: []int{1059}, Tags: nostr.TagMap{"p": {testPubkey, testGen}, "k": {"3048"}}}}, ""},
		{"gift wrap for a group I am not in", nostr.Filters{{Kinds: []int{1059}, Tags: nostr.TagMap{"p": {"4444444444444444444444444444444444444444444444444444444444444444"}}}}, scopeRuleP},
		{"empty #p is harmless", nostr.Filters{{Kinds: []int{39306}, Tags: nostr.TagMap{"p": {}}}}, ""},
		{"friend state about me", nostr.Filters{{Kinds: []int{39301, 39306}, Tags: nostr.TagMap{"d": {testPubkey}}}}, ""},
		{"friend state about someone else", nostr.Filters{{Kinds: []int{39301}, Tags: nostr.TagMap{"d": {testFriend}}}}, scopeRuleD},
		{"my contacts without #d", nostr.Filters{{Kinds: []int{39301, 39302}, Authors: []string{testPubkey}}}, ""},
		{"chat state needs authors", nostr.Filters{{Kinds: []int{39302}, Tags: nostr.TagMap{"d": {testPubkey}}}}, scopeRuleAuthors},
		{"chat state of someone else", nostr.Filters{{Kinds: []int{39302}, Authors: []string{testFriend}}}, scopeRuleAuthors},
		{"chat state with mixed authors", nostr.Filters{{Kinds: []int{39302}, Authors: []string{testPubkey, testFriend}}}, scopeRuleAuthors},
		{"retired alias kind", nostr.Filters{{Kinds: []int{39305}, Authors: []string{testBot}, Tags: nostr.TagMap{"d": {testGroup}}}}, scopeRuleDeprecated},
		{"channel I am in", nostr.Filters{{Kinds: []int{4001, 5}, Tags: nostr.TagMap{"p": {testChannel}}}}, ""},
		{"channel I am not in", nostr.Filters{{Kinds: []int{4001, 5}, Tags: nostr.TagMap{"p": {"channel-zzzz"}}}}, scopeRuleP},
		{"kind 0 is exempt", nostr.Filters{{Kinds: []int{0}, Authors: []string{testStrange, testFriend}}}, ""},
		{"ids are exempt", nostr.Filters{{IDs: []string{"abc"}}}, ""},
		// admitted, and narrowed to the requester (TestScopeNarrowing)
		{"#e only is admitted", nostr.Filters{{Kinds: []int{7}, Tags: nostr.TagMap{"e": {"evt"}}}}, ""},
		{"#i alone is admitted", nostr.Filters{{Kinds: []int{106, 104}, Tags: nostr.TagMap{"i": {"6f" + testFriend[2:]}}}}, ""},
		// #i is no exemption: anyone can compute it from two public keys
		{"#i with other authors", nostr.Filters{{Kinds: []int{106}, Authors: []string{testStrange}, Tags: nostr.TagMap{"i": {"6f" + testFriend[2:]}}}}, scopeRuleAuthors},
		{"#i with a #p outside the set", nostr.Filters{{Kinds: []int{104}, Tags: nostr.TagMap{"i": {"6f" + testFriend[2:]}, "p": {testStrange}}}}, scopeRuleP},
		{"#i with my #p", nostr.Filters{{Kinds: []int{104}, Tags: nostr.TagMap{"i": {"6f" + testFriend[2:]}, "p": {testPubkey}}}}, ""},
		{"#e with a channel I am not in under #p", nostr.Filters{{Kinds: []int{4001}, Tags: nostr.TagMap{"e": {"evt"}, "p": {"channel-zzzz"}}}}, scopeRuleP},
		{"service key with #p to me", nostr.Filters{{Kinds: []int{106, 32042}, Authors: []string{testService}, Tags: nostr.TagMap{"p": {testPubkey}}}}, ""},
		{"service key with #p to my group", nostr.Filters{{Kinds: []int{1004, 1405}, Authors: []string{testService}, Tags: nostr.TagMap{"p": {testGen}}}}, ""},
		{"service key with #p to stranger", nostr.Filters{{Kinds: []int{1004, 1405}, Authors: []string{testService}, Tags: nostr.TagMap{"p": {testStrange}}}}, scopeRuleP},
		{"service key with #i only", nostr.Filters{{Kinds: []int{106}, Authors: []string{testService}, Tags: nostr.TagMap{"i": {"6f" + testFriend[2:]}}}}, scopeRuleAuthors},
		{"service key with empty #p", nostr.Filters{{Kinds: []int{1004, 1405}, Authors: []string{testService}, Tags: nostr.TagMap{"p": {}}}}, ""},
		{"service key alone is everything", nostr.Filters{{Kinds: []int{105}, Authors: []string{testService}}}, scopeRuleAuthors},
		{"bot alias list for my group is still retired", nostr.Filters{{Kinds: []int{39305}, Authors: []string{testBot}, Tags: nostr.TagMap{"d": {testGroup}}}}, scopeRuleDeprecated},
		{"empty #i with a service author matches nothing", nostr.Filters{{Kinds: []int{32041}, Authors: []string{testService}, Tags: nostr.TagMap{"i": {}}}}, ""},
		{"empty #i with a stranger author matches nothing", nostr.Filters{{Kinds: []int{32041}, Authors: []string{testStrange}, Tags: nostr.TagMap{"i": {}}}}, ""},
		{"second filter violates", nostr.Filters{
			{Kinds: []int{0}, Authors: []string{testPubkey}},
			{Kinds: []int{4}, Authors: []string{testStrange}},
		}, scopeRuleAuthors},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r := newScopeTestRelay(policyModeEnforce, src)
			ok, reason := r.AcceptReqWithReason(policyCtx("ws", testPubkey), "s", tc.filters, "")
			hit, _ := r.policy.scope.check(context.Background(), testPubkey, tc.filters)
			got := ""
			if hit != nil {
				got = hit.rule
			}
			if got != tc.wantRule {
				t.Fatalf("rule = %q, want %q (ok=%v reason=%q)", got, tc.wantRule, ok, reason)
			}
			if (tc.wantRule == "") != ok {
				t.Fatalf("ok=%v for rule %q", ok, tc.wantRule)
			}
			if !ok && reason != policyReasonScope {
				t.Fatalf("reason=%q", reason)
			}
		})
	}
}

func TestScopeShadowAndLookupFailure(t *testing.T) {
	bad := nostr.Filters{{Kinds: []int{4}, Authors: []string{testStrange}, Tags: nostr.TagMap{"p": {testFriend}}}}

	shadow := newScopeTestRelay(policyModeShadow, &fakeScopeSource{sets: map[string]map[string]struct{}{}})
	if ok, _ := shadow.AcceptReqWithReason(policyCtx("ws", testPubkey), "s", bad, ""); !ok {
		t.Fatalf("scope shadow rejected a request")
	}

	// a failed lookup leaves the membership unknown: enforce refuses the
	// filters that need it (fail closed), shadow serves them
	failing := newScopeTestRelay(policyModeEnforce, &fakeScopeSource{err: errors.New("db down")})
	if ok, reason := failing.AcceptReqWithReason(policyCtx("ws", testPubkey), "s", bad, ""); ok || reason != policyReasonScope {
		t.Fatalf("lookup failure in enforce: ok=%v reason=%q, want refused", ok, reason)
	}
	own := nostr.Filters{{Kinds: []int{4}, Authors: []string{testPubkey}}}
	if ok, reason := failing.AcceptReqWithReason(policyCtx("ws", testPubkey), "s", own, ""); !ok {
		t.Fatalf("a filter that needs no membership was refused: %q", reason)
	}
	failingShadow := newScopeTestRelay(policyModeShadow, &fakeScopeSource{err: errors.New("db down")})
	if ok, _ := failingShadow.AcceptReqWithReason(policyCtx("ws", testPubkey), "s", bad, ""); !ok {
		t.Fatalf("lookup failure in shadow must not reject")
	}

	off := newScopeTestRelay(policyModeOff, &fakeScopeSource{sets: map[string]map[string]struct{}{}})
	if ok, _ := off.AcceptReqWithReason(policyCtx("ws", testPubkey), "s", bad, ""); !ok {
		t.Fatalf("scope off rejected a request")
	}
}

func TestScopeAsyncLoadDoesNotJudgeFirstRequest(t *testing.T) {
	src := &fakeScopeSource{sets: map[string]map[string]struct{}{}}
	c := newScopeCache(src, 5*time.Minute, 10*time.Second) // async
	r := newTestRelay(policyModeEnforce, 0, 500)
	r.policy.scope = &scopeRule{mode: policyModeEnforce, cache: c}
	bad := nostr.Filters{{Kinds: []int{4}, Authors: []string{testStrange}, Tags: nostr.TagMap{"p": {testFriend}}}}
	if ok, _ := r.AcceptReqWithReason(policyCtx("ws", testPubkey), "s", bad, ""); !ok {
		t.Fatalf("first request must pass while the set loads")
	}
	deadline := time.Now().Add(2 * time.Second)
	for {
		c.mu.Lock()
		_, loaded := c.entries[testPubkey]
		c.mu.Unlock()
		if loaded || time.Now().After(deadline) {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if ok, _ := r.AcceptReqWithReason(policyCtx("ws", testPubkey), "s", bad, ""); ok {
		t.Fatalf("second request must be judged once the set is loaded")
	}
}

func TestScopeCacheRefreshOnMiss(t *testing.T) {
	src := &fakeScopeSource{sets: map[string]map[string]struct{}{testPubkey: {}}}
	c := newScopeCache(src, 5*time.Minute, 10*time.Second)
	c.sync = true
	now := time.Unix(1_000_000, 0)
	c.now = func() time.Time { return now }
	ctx := context.Background()

	if ok, _ := c.contains(ctx, testPubkey, testGen); ok {
		t.Fatalf("unexpected member")
	}
	loads := src.loads
	// membership appears; within refreshAfter the cached miss stands
	src.sets[testPubkey][testGen] = struct{}{}
	if ok, _ := c.contains(ctx, testPubkey, testGen); ok || src.loads != loads {
		t.Fatalf("refreshed too early (ok=%v loads=%d)", ok, src.loads)
	}
	// after refreshAfter a miss triggers exactly one reload
	now = now.Add(11 * time.Second)
	if ok, _ := c.contains(ctx, testPubkey, testGen); !ok || src.loads != loads+1 {
		t.Fatalf("expected refresh on miss (ok=%v loads=%d)", ok, src.loads)
	}
}

// A client that joins a channel and subscribes right away must be accepted on
// that very request: the reload on a miss runs inline even when the cache
// otherwise loads in the background.
func TestScopeCacheMissReloadsInline(t *testing.T) {
	src := &fakeScopeSource{sets: map[string]map[string]struct{}{testPubkey: {}}}
	c := newScopeCache(src, 5*time.Minute, time.Second) // async
	now := time.Unix(1_000_000, 0)
	c.now = func() time.Time { return now }
	ctx := context.Background()

	if _, err := c.load(ctx, testPubkey); err != nil {
		t.Fatal(err)
	}
	loads := src.loads
	src.sets[testPubkey][testGen] = struct{}{} // joined
	now = now.Add(2 * time.Second)
	ok, err := c.contains(ctx, testPubkey, testGen)
	if err != nil || !ok || src.loads != loads+1 {
		t.Fatalf("expected inline reload to accept the new member (ok=%v err=%v loads=%d)", ok, err, src.loads)
	}
	// still missing after a reload: rejected, and the cooldown holds
	if ok, _ := c.contains(ctx, testPubkey, testStrange); ok || src.loads != loads+1 {
		t.Fatalf("bogus value must be rejected without another reload (ok=%v loads=%d)", ok, src.loads)
	}
}

func TestScopeObserveKinds(t *testing.T) {
	src := &fakeScopeSource{sets: map[string]map[string]struct{}{}}
	r := newScopeTestRelay(policyModeEnforce, src)
	r.policy.scope.observeKinds = map[int]struct{}{1059: {}, 5: {}}
	foreign := nostr.TagMap{"p": {testStrange}}

	// every kind observe-only: logged but allowed
	ok, _ := r.AcceptReqWithReason(policyCtx("ws", testPubkey), "s", nostr.Filters{{Kinds: []int{1059, 5}, Tags: foreign}}, "")
	if !ok {
		t.Fatalf("observe-only kinds must not be rejected")
	}
	hit, _ := r.policy.scope.check(context.Background(), testPubkey, nostr.Filters{{Kinds: []int{1059}, Tags: foreign}})
	if hit == nil || !hit.observe || hit.rule != scopeRuleP {
		t.Fatalf("expected an observe-only scope-p hit, got %+v", hit)
	}
	// a mixed filter is judged normally
	if ok, _ := r.AcceptReqWithReason(policyCtx("ws", testPubkey), "s", nostr.Filters{{Kinds: []int{4, 1059}, Tags: foreign}}, ""); ok {
		t.Fatalf("mixed filter must be rejected")
	}
	// a later filter that is not exempt still rejects the request
	if ok, _ := r.AcceptReqWithReason(policyCtx("ws", testPubkey), "s", nostr.Filters{{Kinds: []int{1059}, Tags: foreign}, {Kinds: []int{4}, Tags: foreign}}, ""); ok {
		t.Fatalf("non-exempt filter must be rejected")
	}
}

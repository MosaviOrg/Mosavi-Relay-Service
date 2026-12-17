package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"

	"github.com/MosaviOrg/Mosavi-Eventstore/sqlite3"
	"github.com/MosaviOrg/Mosavi-Relay-Service/relayer/v2"
	"github.com/nbd-wtf/go-nostr"
)

// A filter the scope rule cannot tie to the requester (anchored only by #e,
// #i or other tags) is narrowed to #p:[requester] in enforce. Before, the
// rule let #i filters through unjudged and #e-only filters through as they
// were, so naming a channel, group or user id under #e / #i read history
// outside the requester's scope wherever the store matches tag values
// without the tag name.

const (
	narrowForeignChannel = "8c1d2e3f4a5b6c7d8e9f0a1b2c3d4e5f8c1d2e3f4a5b6c7d8e9f0a1b2c3d4e5f"
	narrowConvo          = "4d3c2b1a09f8e7d64d3c2b1a09f8e7d64d3c2b1a09f8e7d64d3c2b1a09f8e7d6"
)

func TestScopeNarrowing(t *testing.T) {
	src := &fakeScopeSource{sets: map[string]map[string]struct{}{
		testPubkey: {testGen: {}, testGroup: {}, testChannel: {}},
	}}
	narrowed := []struct {
		name string
		f    nostr.Filter
	}{
		{"#i only (client call records)", nostr.Filter{Kinds: []int{104}, Tags: nostr.TagMap{"i": {narrowConvo}}}},
		{"#e only", nostr.Filter{Kinds: []int{7}, Tags: nostr.TagMap{"e": {"evt"}}}},
		{"foreign channel id under #e", nostr.Filter{Kinds: []int{4001}, Tags: nostr.TagMap{"e": {narrowForeignChannel}}}},
		{"foreign channel id under #i", nostr.Filter{Kinds: []int{4001}, Tags: nostr.TagMap{"i": {narrowForeignChannel}}}},
		{"#e and #i", nostr.Filter{Kinds: []int{4001, 104}, Tags: nostr.TagMap{"e": {"evt"}, "i": {narrowConvo}}}},
	}
	untouched := []struct {
		name string
		f    nostr.Filter
	}{
		{"my channel under #p with #e", nostr.Filter{Kinds: []int{4001}, Tags: nostr.TagMap{"p": {testChannel}, "e": {"evt"}}}},
		{"my own events with #i", nostr.Filter{Kinds: []int{104}, Authors: []string{testPubkey}, Tags: nostr.TagMap{"i": {narrowConvo}}}},
		{"ids", nostr.Filter{IDs: []string{"abc"}}},
		{"profiles", nostr.Filter{Kinds: []int{0}, Authors: []string{testStrange}}},
		{"#d about me", nostr.Filter{Kinds: []int{39301}, Tags: nostr.TagMap{"d": {testPubkey}}}},
		{"empty #i matches nothing", nostr.Filter{Kinds: []int{104}, Tags: nostr.TagMap{"i": {}}}},
	}

	t.Run("enforce narrows each such filter, keeps the others", func(t *testing.T) {
		r := newScopeTestRelay(policyModeEnforce, src)
		for _, tc := range narrowed {
			req := nostr.Filters{untouched[0].f, tc.f}
			ok, reason, rw := r.AcceptReqRewrite(policyCtx("http", testPubkey), "s", req, "")
			if !ok {
				t.Fatalf("%s: refused: %q", tc.name, reason)
			}
			if rw == nil || !rw.Changed || len(rw.Filters) != 2 || rw.Drop != nil || rw.Egress != nil {
				t.Fatalf("%s: want a narrowing rewrite, got %+v", tc.name, rw)
			}
			if !reflect.DeepEqual(rw.Filters[0], req[0]) {
				t.Errorf("%s: a filter with my #p was changed: %v", tc.name, rw.Filters[0])
			}
			got := rw.Filters[1]
			if !reflect.DeepEqual(got.Tags["p"], []string{testPubkey}) {
				t.Errorf("%s: #p = %v, want [me]", tc.name, got.Tags["p"])
			}
			for k, v := range tc.f.Tags {
				if !reflect.DeepEqual(got.Tags[k], v) {
					t.Errorf("%s: #%s must be kept, got %v", tc.name, k, got.Tags[k])
				}
			}
			if _, has := tc.f.Tags["p"]; has {
				t.Errorf("%s: the request filter was mutated", tc.name)
			}
		}
		for _, tc := range untouched {
			ok, reason, rw := r.AcceptReqRewrite(policyCtx("http", testPubkey), "s", nostr.Filters{tc.f}, "")
			if !ok || rw != nil {
				t.Errorf("%s: ok=%v reason=%q rw=%+v, want served as sent", tc.name, ok, reason, rw)
			}
		}
	})

	t.Run("live events are matched against the narrowed filter", func(t *testing.T) {
		r := newScopeTestRelay(policyModeEnforce, src)
		_, _, rw := r.AcceptReqRewrite(policyCtx("ws", testPubkey), "s", nostr.Filters{{Kinds: []int{104}, Tags: nostr.TagMap{"i": {narrowConvo}}}}, "")
		call := func(p ...string) *nostr.Event {
			tags := nostr.Tags{{"i", narrowConvo}}
			for _, v := range p {
				tags = append(tags, nostr.Tag{"p", v})
			}
			return &nostr.Event{Kind: 104, Tags: tags}
		}
		if !rw.Filters.Match(call(testPubkey, testFriend)) {
			t.Fatal("a call record between me and a friend must still match")
		}
		if rw.Filters.Match(call(testFriend, testStrange)) {
			t.Fatal("a call record between two others must not match")
		}
	})

	t.Run("shadow logs and serves as sent", func(t *testing.T) {
		logs := captureLogs(t)
		for _, modes := range [][2]string{{policyModeEnforce, policyModeShadow}, {policyModeShadow, policyModeEnforce}} {
			r := newScopeTestRelay(modes[1], src)
			r.policy.mode = modes[0]
			ok, _, rw := r.AcceptReqRewrite(policyCtx("http", testPubkey), "s", nostr.Filters{narrowed[2].f}, "")
			if !ok || rw != nil {
				t.Fatalf("policy %s scope %s: ok=%v rw=%+v, want served as sent", modes[0], modes[1], ok, rw)
			}
		}
		out := logs.String()
		if !strings.Contains(out, "rule=scope-narrow") || !strings.Contains(out, "action=shadow") {
			t.Fatalf("shadow must log the narrowing: %s", out)
		}
		if strings.Contains(out, testPubkey) {
			t.Fatalf("the log must not carry the full pubkey: %s", out)
		}
	})

	t.Run("scope off or no identity: nothing narrowed", func(t *testing.T) {
		off := newScopeTestRelay(policyModeOff, src)
		if _, _, rw := off.AcceptReqRewrite(policyCtx("http", testPubkey), "s", nostr.Filters{narrowed[2].f}, ""); rw != nil {
			t.Fatalf("scope off: rw=%+v", rw)
		}
		r := newScopeTestRelay(policyModeEnforce, src)
		if _, _, rw := r.AcceptReqRewrite(policyCtx("http", ""), "s", nostr.Filters{narrowed[2].f}, ""); rw != nil {
			t.Fatalf("no identity: rw=%+v", rw)
		}
	})
}

// End to end over /query with a store that matches tag values without the
// tag name (the SQLite backend, like the PostgreSQL backend before it matched
// names): a channel id written under #e or #i no longer returns the
// messages of a channel the requester is not in.
func TestRoutesQueryForeignChannelUnderEOrI(t *testing.T) {
	r, ts := newNarrowRoutesServer(t, map[string]string{
		"NOSTR_RELAY_QUERY_POLICY_MODE": "enforce",
		"NOSTR_RELAY_SCOPE_MODE":        "enforce",
	})
	ctx := context.Background()
	foreignMsg := &nostr.Event{ID: strings.Repeat("a", 64), PubKey: testStrange, CreatedAt: 1700000001, Kind: 4001,
		Tags: nostr.Tags{{"p", narrowForeignChannel}}, Content: "not for the requester", Sig: strings.Repeat("0", 128)}
	callToMe := &nostr.Event{ID: strings.Repeat("b", 64), PubKey: testStrange, CreatedAt: 1700000002, Kind: 104,
		Tags: nostr.Tags{{"i", narrowConvo}, {"p", testStrange}, {"p", routesTestPubkey}}, Content: "call", Sig: strings.Repeat("0", 128)}
	callOthers := &nostr.Event{ID: strings.Repeat("c", 64), PubKey: testStrange, CreatedAt: 1700000003, Kind: 104,
		Tags: nostr.Tags{{"i", narrowConvo}, {"p", testStrange}, {"p", testFriend}}, Content: "call", Sig: strings.Repeat("0", 128)}
	for _, ev := range []*nostr.Event{foreignMsg, callToMe, callOthers} {
		if err := r.Storage(ctx).SaveEvent(ctx, ev); err != nil {
			t.Fatal(err)
		}
	}

	query := func(filter string) []string {
		t.Helper()
		_, body := doRoute(t, ts, http.MethodPost, "/query", `{"filters":[`+filter+`]}`, map[string]string{"pubkey": routesTestPubkey})
		var resp relayer.QueryResponse
		if err := json.Unmarshal([]byte(body), &resp); err != nil || resp.Code != 0 {
			t.Fatalf("query %s: %q (err %v)", filter, body, err)
		}
		var ids []string
		for _, ev := range resp.Data {
			ids = append(ids, ev.ID[:1])
		}
		sort.Strings(ids)
		return ids
	}
	if got := query(`{"kinds":[4001],"#e":["` + narrowForeignChannel + `"]}`); len(got) != 0 {
		t.Fatalf("foreign channel under #e returned %v", got)
	}
	if got := query(`{"kinds":[4001],"#i":["` + narrowForeignChannel + `"]}`); len(got) != 0 {
		t.Fatalf("foreign channel under #i returned %v", got)
	}
	// the client's call record query keeps working, for the requester's calls only
	if got := query(`{"kinds":[104],"#i":["` + narrowConvo + `"]}`); !reflect.DeepEqual(got, []string{"b"}) {
		t.Fatalf("call records = %v, want only the one addressed to the requester", got)
	}
}

func newNarrowRoutesServer(t *testing.T, env map[string]string) (*Relay, *httptest.Server) {
	t.Helper()
	for _, k := range []string{
		"NOSTR_RELAY_QUERY_POLICY_MODE", "NOSTR_RELAY_SCOPE_MODE", "NOSTR_RELAY_EXPOSURE_MODE",
		anonModeEnvName, "NOSTR_RELAY_REDIS_ADDR", "NOSTR_RELAY_BLOCKED_PUBKEYS",
	} {
		t.Setenv(k, "")
	}
	for k, v := range env {
		t.Setenv(k, v)
	}
	r := &Relay{
		driverName: "sqlite3",
		sqlite3Storage: &sqlite3.SQLite3Backend{
			DatabaseURL:    filepath.Join(t.TempDir(), "narrow.sqlite"),
			QueryLimit:     relayLimitationDocument.MaxLimit,
			QueryTagsLimit: relayLimitationDocument.MaxEventTags,
		},
	}
	server, err := relayer.NewServer(r)
	if err != nil {
		t.Fatal(err)
	}
	r.ready()
	mountRoutes(server, r, "")
	ts := httptest.NewServer(server)
	t.Cleanup(func() {
		ts.Close()
		if db := r.DB(); db != nil {
			db.Close()
		}
	})
	return r, ts
}

package main

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/jmoiron/sqlx"
	_ "github.com/mattn/go-sqlite3"
	"github.com/nbd-wtf/go-nostr"
)

// The relay may start before the group and channel services have created
// their membership tables. A missing table is retried (at most every
// scopeSourceRetry) instead of being skipped until a restart, and while it is
// missing the scope rule in enforce mode refuses the filters whose membership
// it cannot confirm instead of judging them on an incomplete set.

const (
	missingSrcChannel = "channel-7e41c0d2"
	missingSrcGen     = "5b2d8f0e6a7c4193b8e1d0f2a6c5e7b9d3f1a0c8e6b4d2f0a9c7e5b3d1f8a6c4"
)

func newMissingSourceDB(t *testing.T) *sqlx.DB {
	t.Helper()
	db, err := sqlx.Open("sqlite3", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	db.SetMaxOpenConns(1) // attached in-memory schemas live on one connection
	t.Cleanup(func() { db.Close() })
	stmts := []string{
		`ATTACH DATABASE ':memory:' AS moss_api`,
		`ATTACH DATABASE ':memory:' AS mosavi_group`,
		`ATTACH DATABASE ':memory:' AS mosavi_channel`, // its tables come later
		`CREATE TABLE moss_api.group_memberships (member_pubkey TEXT, gen_pubkey TEXT, group_id TEXT)`,
		`CREATE TABLE mosavi_group.group_gen_keys (trace_id TEXT, group_id TEXT, ver INTEGER, member_pubkey TEXT)`,
		`CREATE TABLE mosavi_group.group_metadata_event_index (group_id TEXT, ver INTEGER, gen_pubkey TEXT)`,
		`CREATE TABLE mosavi_group.group_members (group_id TEXT, member_pubkey TEXT, left_at INTEGER)`,
	}
	for _, h := range "0123456789abcdef" {
		stmts = append(stmts, fmt.Sprintf(`CREATE TABLE mosavi_group.group_change_log_%c (group_id TEXT, trace_id TEXT, change_type TEXT, gen_pubkey TEXT)`, h))
	}
	for _, s := range stmts {
		if _, err := db.Exec(s); err != nil {
			t.Fatalf("%s: %v", s, err)
		}
	}
	return db
}

func TestScopeMissingSourceRetriedAndFailsClosed(t *testing.T) {
	captureLogs(t)
	db := newMissingSourceDB(t)
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := db.Exec(q, args...); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	exec(`INSERT INTO moss_api.group_memberships VALUES (?, ?, 'legacy-group')`, testPubkey, missingSrcGen)

	now := time.Unix(2_000_000, 0)
	clock := func() time.Time { return now }
	queries := 0
	src := &dbScopeSource{
		db:                 func() *sqlx.DB { return db },
		groupSchema:        "moss_api",
		groupServiceSchema: "mosavi_group",
		channelSchema:      "mosavi_channel",
		timeout:            5 * time.Second,
	}
	src.missing.now = clock
	counting := scopeSourceFunc(func(ctx context.Context, pubkey string) (map[string]struct{}, error) {
		queries++
		return src.Load(ctx, pubkey)
	})
	c := newScopeCache(counting, 5*time.Minute, 10*time.Second)
	c.sync = true
	c.now = clock
	r := newTestRelay(policyModeEnforce, 0, 500)
	r.policy.scope = &scopeRule{mode: policyModeEnforce, cache: c}

	channelReq := nostr.Filters{{Kinds: []int{4001}, Tags: nostr.TagMap{"p": {missingSrcChannel}}}}
	groupReq := nostr.Filters{{Kinds: []int{1059}, Tags: nostr.TagMap{"p": {missingSrcGen}}}}
	ownReq := nostr.Filters{{Kinds: []int{1}, Authors: []string{testPubkey}}}
	accept := func(f nostr.Filters) (bool, string) {
		return r.AcceptReqWithReason(policyCtx("ws", testPubkey), "s", f, "")
	}

	// channel tables missing: the channel filter cannot be confirmed -> refused
	if ok, reason := accept(channelReq); ok || reason != policyReasonScope {
		t.Fatalf("channel filter while the channel tables are missing: ok=%v reason=%q, want refused", ok, reason)
	}
	// what the available sources confirm, and what needs no membership, is served
	if ok, reason := accept(groupReq); !ok {
		t.Fatalf("group filter confirmed by an available source refused: %q", reason)
	}
	if ok, reason := accept(ownReq); !ok {
		t.Fatalf("own-events filter refused: %q", reason)
	}

	// the channel service creates its tables; the requester is a member
	exec(`CREATE TABLE mosavi_channel.channel_members (channel_id TEXT, pubkey TEXT, left_at TIMESTAMP)`)
	exec(`CREATE TABLE mosavi_channel.channels (id TEXT, deleted_at TIMESTAMP)`)
	exec(`INSERT INTO mosavi_channel.channel_members VALUES (?, ?, NULL)`, missingSrcChannel, testPubkey)

	// within the retry interval the missing source is not queried again
	now = now.Add(11 * time.Second)
	if ok, _ := accept(channelReq); ok {
		t.Fatal("served before the missing source was retried")
	}
	if !src.missing.skip(src.queries()[len(src.queries())-1]) {
		t.Fatal("the channel source was retried before the retry interval")
	}

	// after the retry interval the table is found and the set completed,
	// without a restart
	now = now.Add(scopeSourceRetry)
	if ok, reason := accept(channelReq); !ok {
		t.Fatalf("channel filter after the table appeared: refused (%q)", reason)
	}
	c.mu.Lock()
	e := c.entries[testPubkey]
	c.mu.Unlock()
	if e.incomplete {
		t.Fatal("set still marked incomplete after every source loaded")
	}
	// a complete set judges normally: a channel the requester is not in
	if ok, reason := accept(nostr.Filters{{Kinds: []int{4001}, Tags: nostr.TagMap{"p": {"channel-not-mine"}}}}); ok || reason != policyReasonScope {
		t.Fatalf("foreign channel with a complete set: ok=%v reason=%q", ok, reason)
	}
	if queries == 0 {
		t.Fatal("source never queried")
	}
}

// In shadow mode an unconfirmable filter is logged and served.
func TestScopeMissingSourceShadowServes(t *testing.T) {
	logs := captureLogs(t)
	db := newMissingSourceDB(t)
	src := &dbScopeSource{
		db:                 func() *sqlx.DB { return db },
		groupSchema:        "moss_api",
		groupServiceSchema: "mosavi_group",
		channelSchema:      "mosavi_channel",
		timeout:            5 * time.Second,
	}
	c := newScopeCache(src, 5*time.Minute, 10*time.Second)
	c.sync = true
	r := newTestRelay(policyModeShadow, 0, 500)
	r.policy.scope = &scopeRule{mode: policyModeShadow, cache: c}

	req := nostr.Filters{{Kinds: []int{4001}, Tags: nostr.TagMap{"p": {missingSrcChannel}}}}
	if ok, reason := r.AcceptReqWithReason(policyCtx("ws", testPubkey), "s", req, ""); !ok {
		t.Fatalf("shadow refused: %q", reason)
	}
	out := logs.String()
	for _, want := range []string{"rule=" + scopeRuleUnavailable, "action=shadow", "scope source table missing"} {
		if !strings.Contains(out, want) {
			t.Fatalf("log lacks %q:\n%s", want, out)
		}
	}
}

type scopeSourceFunc func(ctx context.Context, pubkey string) (map[string]struct{}, error)

func (f scopeSourceFunc) Load(ctx context.Context, pubkey string) (map[string]struct{}, error) {
	return f(ctx, pubkey)
}

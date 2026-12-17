package main

import (
	"context"
	"fmt"
	"maps"
	"testing"
	"time"

	"github.com/jmoiron/sqlx"
	_ "github.com/mattn/go-sqlite3"
)

// The left-records shadow SQL runs against SQLite with the three schemas
// attached (same table and column names as the group service, the channel
// service and the relay's legacy table: the group service's gorm models
// group_member.go / group_gen_key.go, the channel service's channel.go /
// channel_member.go). Postgres-only syntax is not used by these queries.
func newShadowSQLite(t *testing.T) *sqlx.DB {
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
		`ATTACH DATABASE ':memory:' AS mosavi_channel`,
		`CREATE TABLE moss_api.group_memberships (member_pubkey TEXT, gen_pubkey TEXT, group_id TEXT)`,
		`CREATE TABLE mosavi_group.group_gen_keys (trace_id TEXT, group_id TEXT, ver INTEGER, member_pubkey TEXT)`,
		`CREATE TABLE mosavi_group.group_metadata_event_index (group_id TEXT, ver INTEGER, gen_pubkey TEXT)`,
		`CREATE TABLE mosavi_group.group_members (group_id TEXT, member_pubkey TEXT, left_at INTEGER)`,
		`CREATE TABLE mosavi_channel.channel_members (channel_id TEXT, pubkey TEXT, left_at TIMESTAMP)`,
		`CREATE TABLE mosavi_channel.channels (id TEXT, deleted_at TIMESTAMP)`,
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

func TestScopeLeftShadowSQL(t *testing.T) {
	db := newShadowSQLite(t)
	P := testPubkey
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := db.Exec(q, args...); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	// legacy relay group (no left marker): always current
	exec(`INSERT INTO moss_api.group_memberships VALUES (?, 'genL', 'legacyG')`, P)
	// a1: current member
	exec(`INSERT INTO mosavi_group.group_members VALUES ('a1', ?, NULL)`, P)
	exec(`INSERT INTO mosavi_group.group_gen_keys VALUES ('t1', 'a1', 1, ?)`, P)
	exec(`INSERT INTO mosavi_group.group_change_log_a VALUES ('a1', 't1', 'genkey', 'genA')`)
	exec(`INSERT INTO mosavi_group.group_metadata_event_index VALUES ('a1', 1, 'genA2')`)
	// b1: left
	exec(`INSERT INTO mosavi_group.group_members VALUES ('b1', ?, 1700000000000)`, P)
	exec(`INSERT INTO mosavi_group.group_gen_keys VALUES ('t2', 'b1', 1, ?)`, P)
	exec(`INSERT INTO mosavi_group.group_change_log_b VALUES ('b1', 't2', 'genkey', 'genB')`)
	exec(`INSERT INTO mosavi_group.group_metadata_event_index VALUES ('b1', 1, 'genB2')`)
	// c1: left and rejoined (history row + current row)
	exec(`INSERT INTO mosavi_group.group_members VALUES ('c1', ?, 1700000000000)`, P)
	exec(`INSERT INTO mosavi_group.group_members VALUES ('c1', ?, NULL)`, P)
	exec(`INSERT INTO mosavi_group.group_gen_keys VALUES ('t3', 'c1', 1, ?)`, P)
	exec(`INSERT INTO mosavi_group.group_change_log_c VALUES ('c1', 't3', 'genkey', 'genC')`)
	// d1: key rows but no member row (missing data, not "left")
	exec(`INSERT INTO mosavi_group.group_gen_keys VALUES ('t4', 'd1', 1, ?)`, P)
	// channels: ch1 current, ch2 current but dissolved, ch3 left
	exec(`INSERT INTO mosavi_channel.channels VALUES ('ch1', NULL), ('ch2', '2026-11-01'), ('ch3', NULL)`)
	exec(`INSERT INTO mosavi_channel.channel_members VALUES ('ch1', ?, NULL), ('ch2', ?, NULL), ('ch3', ?, '2026-11-01')`, P, P, P)
	// someone else's rows must not leak in
	exec(`INSERT INTO mosavi_group.group_members VALUES ('b1', ?, NULL)`, testFriend)

	src := &dbScopeSource{
		db: func() *sqlx.DB { return db }, groupSchema: "moss_api", groupServiceSchema: "mosavi_group",
		channelSchema: "mosavi_channel", timeout: 5 * time.Second,
	}
	ctx := context.Background()
	set, err := src.Load(ctx, P)
	if err != nil {
		t.Fatal(err)
	}
	set2, left, err := src.LoadWithLeft(ctx, P)
	if err != nil {
		t.Fatal(err)
	}
	if !maps.Equal(set, set2) {
		t.Fatalf("LoadWithLeft set differs from Load:\n%v\n%v", set, set2)
	}
	wantSet := []string{P, "genL", "legacyG", "a1", "genA", "genA2", "b1", "genB", "genB2", "c1", "genC", "d1", "ch1", "ch2"}
	if len(set) != len(wantSet) {
		t.Fatalf("S(P) = %v, want %v", set, wantSet)
	}
	for _, v := range wantSet {
		if _, ok := set[v]; !ok {
			t.Fatalf("S(P) lacks %s: %v", v, set)
		}
	}
	wantLeft := map[string]string{"b1": scopeValueGroupID, "genB": scopeValueGenPubkey, "genB2": scopeValueGenPubkey, "ch2": scopeValueChannelID}
	if !maps.Equal(left, wantLeft) {
		t.Fatalf("leftOnly = %v, want %v", left, wantLeft)
	}

	// a missing table in the current variant (no channels table) keeps the
	// values as current instead of reporting them as left
	if _, err := db.Exec(`DROP TABLE mosavi_channel.channels`); err != nil {
		t.Fatal(err)
	}
	_, left, err = src.LoadWithLeft(ctx, P)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := left["ch2"]; ok {
		t.Fatalf("channel reported as left without the channels table: %v", left)
	}
}

package relayer

import (
	"context"
	"os"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/MosaviOrg/Mosavi-Eventstore"
	"github.com/MosaviOrg/Mosavi-Eventstore/postgresql"
	"github.com/nbd-wtf/go-nostr"
)

// End to end on PostgreSQL: a member's 3047 cannot take the "latest" flag
// from the other members or freeze group_current_members, a normal 3046
// rotation still works afterwards, and rows stored with a future time before
// the bound existed are repaired by the next rotation.
//
// Needs a scratch PostgreSQL database: RELAY_TEST_POSTGRES_URL (for example
// postgres://user@127.0.0.1:55432/relaytest?sslmode=disable). The test
// creates the event and group management tables it needs and only touches
// rows of a group id of its own. Skipped when the variable is unset.
func TestGroupLatestFlagsOnPostgres(t *testing.T) {
	url := os.Getenv("RELAY_TEST_POSTGRES_URL")
	if url == "" {
		t.Skip("RELAY_TEST_POSTGRES_URL not set")
	}
	t.Setenv("GROUP_MGMT_SCHEMA", "")
	t.Setenv("RELAY_GROUP_SCHEMA", "")
	pg := &postgresql.PostgresBackend{DatabaseURL: url}
	if err := pg.Init(); err != nil {
		t.Fatalf("store init: %v", err)
	}
	t.Cleanup(pg.Close)
	s, r := newTestServer(t, &fakeStore{})
	r.store = pg
	groupSchemaOnce = sync.Once{} // other tests may have used it with a mock
	ctx := context.Background()
	if err := s.ensureGroupMembershipsSchemaInline(ctx, pg); err != nil {
		t.Fatalf("schema: %v", err)
	}

	group := "latest-test-" + strconv.FormatInt(time.Now().UnixNano(), 36)
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := pg.DB.ExecContext(ctx, q, args...); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	t.Cleanup(func() {
		for _, tbl := range []string{"group_memberships", "admin_keys", "group_current_members", "group_approval_status", "member_alias"} {
			pg.DB.Exec(`DELETE FROM moss_api.`+tbl+` WHERE group_id = $1`, group)
		}
	})

	botSK := nostr.GeneratePrivateKey()
	newKey := func() (string, string) {
		sk := nostr.GeneratePrivateKey()
		pk, _ := nostr.GetPublicKey(sk)
		return sk, pk
	}
	adminSK, admin := newKey()
	memberSK, member := newKey()
	_, added := newKey()
	_, k1 := newKey()
	_, k2 := newKey()
	_, k3 := newKey()
	_, chosen := newKey()

	// the admin (also owner) of an existing group
	exec(`INSERT INTO moss_api.admin_keys (event_id, group_id, owner_pubkey, user_pubkey, encrypted_private_key, latest, created_at, inserted_at)
		VALUES ('setup', $1, $2, $2, 'enc', true, now() - interval '1 hour', now() - interval '1 hour')`, group, admin)

	run := func(ev *nostr.Event) error {
		t.Helper()
		tx, err := pg.DB.BeginTxx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		tctx := eventstore.WithTx(ctx, tx)
		if ev.Kind == 3046 {
			err = s.handleSessionKeyRotationEvent(tctx, ev, botSK)
		} else {
			err = s.handleMemberAdditionEvent(tctx, ev, botSK)
		}
		if err != nil {
			tx.Rollback()
		} else if cerr := tx.Commit(); cerr != nil {
			t.Fatal(cerr)
		}
		discardPostCommitBroadcast(tx)
		return err
	}
	rotation := func(gen string, createdAt int64, members ...string) *nostr.Event {
		parts := make([]string, len(members))
		for i, m := range members {
			parts[i] = `["` + m + `","enc"]`
		}
		return nip04GroupEvent(t, 3046, adminSK, botSK, `{"type":"members","groupId":"`+group+`","genPubkey":"`+gen+
			`","members":[`+strings.Join(parts, ",")+`],"createdAt":`+strconv.FormatInt(createdAt, 10)+`}`)
	}
	addition := func(gen string, createdAt int64) *nostr.Event {
		return nip04GroupEvent(t, 3047, memberSK, botSK, `{"groupId":"`+group+`","genPubkey":"`+gen+
			`","members":[["`+added+`","enc-added"]],"createdAt":`+strconv.FormatInt(createdAt, 10)+`}`)
	}
	latestOf := func() map[string]string {
		t.Helper()
		rows, err := pg.DB.QueryContext(ctx, `SELECT member_pubkey, gen_pubkey FROM moss_api.group_memberships WHERE group_id = $1 AND latest = true`, group)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		out := map[string]string{}
		for rows.Next() {
			var m, g string
			rows.Scan(&m, &g)
			out[m] = g
		}
		return out
	}
	maxCurrent := func() time.Time {
		t.Helper()
		var tm time.Time
		if err := pg.DB.QueryRowContext(ctx, `SELECT MAX(created_at) FROM moss_api.group_current_members WHERE group_id = $1`, group).Scan(&tm); err != nil {
			t.Fatal(err)
		}
		return tm
	}
	future := time.Now().Add(10 * 365 * 24 * time.Hour).Unix()
	t0 := time.Now().Add(-100 * time.Second).Unix()

	// 1. the admin hands out gen key k1
	if err := run(rotation(k1, t0, admin, member)); err != nil {
		t.Fatalf("first rotation: %v", err)
	}
	if got := latestOf(); got[admin] != k1 || got[member] != k1 || len(got) != 2 {
		t.Fatalf("after the first rotation: %v", got)
	}

	// 2. a member names a gen key of its own with a far-future time: refused
	if err := run(addition(chosen, future)); err == nil || !strings.Contains(err.Error(), "forbidden") {
		t.Fatalf("addition with another gen key: err = %v, want refused", err)
	}
	if got := latestOf(); got[admin] != k1 || got[member] != k1 || len(got) != 2 {
		t.Fatalf("a refused addition changed the latest flags: %v", got)
	}

	// 3. the same with the current gen key: accepted, dated like k1
	if err := run(addition(k1, future)); err != nil {
		t.Fatalf("addition with the current gen key: %v", err)
	}
	if got := latestOf(); got[admin] != k1 || got[member] != k1 || got[added] != k1 {
		t.Fatalf("after the addition: %v", got)
	}
	var addedAt time.Time
	if err := pg.DB.QueryRowContext(ctx, `SELECT created_at FROM moss_api.group_memberships WHERE group_id = $1 AND member_pubkey = $2`, group, added).Scan(&addedAt); err != nil {
		t.Fatal(err)
	}
	if addedAt.Unix() != t0 || maxCurrent().Unix() != t0 {
		t.Fatalf("addition stored at %v / current members at %v, want the gen key's time %v", addedAt, maxCurrent(), time.Unix(t0, 0))
	}

	// 4. a normal rotation still becomes latest and refreshes the snapshot;
	// a far-future createdAt of the admin is stored as the receive time
	if err := run(rotation(k2, future, admin, member, added)); err != nil {
		t.Fatalf("second rotation: %v", err)
	}
	if got := latestOf(); got[admin] != k2 || got[member] != k2 || got[added] != k2 || len(got) != 3 {
		t.Fatalf("after the second rotation: %v", got)
	}
	if d := time.Since(maxCurrent()); d < -time.Minute || d > time.Minute {
		t.Fatalf("snapshot time %v, want about now", maxCurrent())
	}

	// 5. rows stored with a future time before the bound existed (a former
	// attack): the next rotation still wins and refreshes the snapshot
	exec(`INSERT INTO moss_api.group_memberships (event_id, group_id, member_pubkey, encrypted_session_key, admin_pubkey, gen_pubkey, latest, decrypt_type, created_at, inserted_at)
		VALUES ('old-future', $1, $2, 'enc', $2, $3, false, 0, now() + interval '10 years', now() - interval '10 seconds')`, group, member, chosen)
	exec(`UPDATE moss_api.group_current_members SET created_at = now() + interval '10 years' WHERE group_id = $1`, group)
	// (createdAt a few seconds ahead, within the bound: snapshot times are
	// compared at sub-second precision, the claimed time has whole seconds)
	if err := run(rotation(k3, time.Now().Add(5*time.Second).Unix(), admin, member)); err != nil {
		t.Fatalf("third rotation: %v", err)
	}
	if got := latestOf(); got[admin] != k3 || got[member] != k3 || len(got) != 2 {
		t.Fatalf("after the repair rotation: %v", got)
	}
	if d := time.Since(maxCurrent()); d < -time.Minute || d > time.Minute {
		t.Fatalf("snapshot not refreshed: %v", maxCurrent())
	}
	var current int
	pg.DB.QueryRowContext(ctx, `SELECT count(*) FROM moss_api.group_current_members WHERE group_id = $1`, group).Scan(&current)
	if current != 2 {
		t.Fatalf("current members = %d, want 2 (the snapshot of the last rotation)", current)
	}
}

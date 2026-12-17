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

// Concurrent group management events of one group, on PostgreSQL. A 3047
// addition running while a 3046 rotation of the same group was still
// uncommitted read the old current gen key and committed rows marked latest
// for it after the rotation: two "latest" gen keys until the next rotation.
// Likewise a 3047 running while a 20042 switching join approval on was
// uncommitted was let through. The handlers take a per-group lock first
// (lockGroup): the 3047 waits for the other transaction, then sees its result
// and is refused.
//
// Needs RELAY_TEST_POSTGRES_URL (see TestGroupLatestFlagsOnPostgres); only
// rows of a group id of its own are touched. Skipped when unset.
func TestGroupWritesSerialisedOnPostgres(t *testing.T) {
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
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := pg.DB.ExecContext(ctx, q, args...); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	// the dissolved flag read and written by 20042 (its column comes from the
	// group service's schema, not from the relay's)
	exec(`ALTER TABLE moss_api.group_approval_status ADD COLUMN IF NOT EXISTS is_dissolved BOOLEAN NOT NULL DEFAULT false`)

	group := "lock-test-" + strconv.FormatInt(time.Now().UnixNano(), 36)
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

	// the admin (also owner) of an existing group
	exec(`INSERT INTO moss_api.admin_keys (event_id, group_id, owner_pubkey, user_pubkey, encrypted_private_key, latest, created_at, inserted_at)
		VALUES ('setup', $1, $2, $2, 'enc', true, now() - interval '1 hour', now() - interval '1 hour')`, group, admin)

	type handler func(context.Context, *nostr.Event, string) error
	rotate, add, approval := s.handleSessionKeyRotationEvent, s.handleMemberAdditionEvent, s.handleJoinApprovalEvent

	// run handles ev in a transaction of its own, committed when it succeeds
	run := func(h handler, ev *nostr.Event) error {
		tx, err := pg.DB.BeginTxx(ctx, nil)
		if err != nil {
			return err
		}
		defer discardPostCommitBroadcast(tx)
		if err := h(eventstore.WithTx(ctx, tx), ev, botSK); err != nil {
			tx.Rollback()
			return err
		}
		return tx.Commit()
	}
	// concurrent handles first in a transaction that stays open while second
	// is handled in another one, then commits first; second must wait for it.
	// It returns the result of second.
	concurrent := func(first handler, firstEv *nostr.Event, second handler, secondEv *nostr.Event) error {
		t.Helper()
		tx1, err := pg.DB.BeginTxx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer discardPostCommitBroadcast(tx1)
		if err := first(eventstore.WithTx(ctx, tx1), firstEv, botSK); err != nil {
			tx1.Rollback()
			t.Fatalf("first event: %v", err)
		}
		done := make(chan error, 1)
		go func() { done <- run(second, secondEv) }()
		select {
		case err := <-done:
			tx1.Rollback()
			t.Fatalf("an event of the group was handled while another one's transaction was open (err %v)", err)
		case <-time.After(300 * time.Millisecond):
		}
		if err := tx1.Commit(); err != nil {
			t.Fatal(err)
		}
		select {
		case err := <-done:
			return err
		case <-time.After(10 * time.Second):
			t.Fatal("the waiting event was not handled after the other transaction committed")
		}
		return nil
	}

	rotation := func(gen string, createdAt int64, members ...string) *nostr.Event {
		parts := make([]string, len(members))
		for i, m := range members {
			parts[i] = `["` + m + `","enc"]`
		}
		return nip04GroupEvent(t, 3046, adminSK, botSK, `{"type":"members","groupId":"`+group+`","genPubkey":"`+gen+
			`","members":[`+strings.Join(parts, ",")+`],"createdAt":`+strconv.FormatInt(createdAt, 10)+`}`)
	}
	addition := func(gen string) *nostr.Event {
		return nip04GroupEvent(t, 3047, memberSK, botSK, `{"groupId":"`+group+`","genPubkey":"`+gen+
			`","members":[["`+added+`","enc-added"]],"createdAt":`+strconv.FormatInt(time.Now().Unix(), 10)+`}`)
	}
	latestGens := func() []string {
		t.Helper()
		var gens []string
		if err := pg.DB.SelectContext(ctx, &gens, `SELECT DISTINCT gen_pubkey FROM moss_api.group_memberships WHERE group_id = $1 AND latest = true`, group); err != nil {
			t.Fatal(err)
		}
		return gens
	}
	addedRows := func() int {
		t.Helper()
		var n int
		if err := pg.DB.GetContext(ctx, &n, `SELECT count(*) FROM moss_api.group_memberships WHERE group_id = $1 AND member_pubkey = $2`, group, added); err != nil {
			t.Fatal(err)
		}
		return n
	}

	// (rotations of different seconds: the newest time decides the latest key)
	if err := run(rotate, rotation(k1, time.Now().Add(-100*time.Second).Unix(), admin, member)); err != nil {
		t.Fatalf("first rotation: %v", err)
	}

	// a member adds someone with gen key k1 while the admin rotates to k2
	err := concurrent(rotate, rotation(k2, time.Now().Add(-50*time.Second).Unix(), admin, member), add, addition(k1))
	if err == nil || !strings.Contains(err.Error(), "forbidden: gen pubkey is not the current gen key") {
		t.Fatalf("addition with the replaced gen key: err = %v, want refused", err)
	}
	if gens := latestGens(); len(gens) != 1 || gens[0] != k2 {
		t.Fatalf("latest gen keys %v, want only the rotated one", gens)
	}
	if n := addedRows(); n != 0 {
		t.Fatalf("%d rows of the refused addition", n)
	}

	// a member adds someone while an admin switches join approval on
	err = concurrent(approval, joinApprovalEvent(t, adminSK, botSK, `{"groupId":"`+group+`","review":true}`), add, addition(k2))
	if err == nil || !strings.Contains(err.Error(), "requires join approval") {
		t.Fatalf("addition while join approval is switched on: err = %v, want refused", err)
	}
	if n := addedRows(); n != 0 {
		t.Fatalf("%d rows of the refused addition", n)
	}
}

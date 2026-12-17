package relayer

import (
	"context"
	"database/sql/driver"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/DATA-DOG/go-sqlmock"
	"github.com/MosaviOrg/Mosavi-Eventstore"
	"github.com/MosaviOrg/Mosavi-Eventstore/postgresql"
	"github.com/nbd-wtf/go-nostr"
)

// A 3047 "addition" is sent by any current member. Its genPubkey and
// createdAt used to be stored as sent: a far-future createdAt made the
// sender's chosen gen key the only "latest" one (every other member lost the
// flag) and dated group_current_members so far ahead that no later 3046
// snapshot was "newer". Now the event must name the group's current gen key
// and the rows take that key's time; the latest flags are not recomputed.

var (
	reJoinApproval  = regexp.QuoteMeta(`SELECT is_join_approval_required FROM moss_api.group_approval_status WHERE group_id = $1 LIMIT 1`)
	reIsMember      = regexp.QuoteMeta(`SELECT 1 FROM moss_api.group_memberships WHERE group_id = $1 AND member_pubkey = $2 AND latest = true LIMIT 1`)
	reCurrentGenKey = `SELECT gen_pubkey, pre_gen_pubkey, created_at\s+FROM moss_api\.group_memberships\s+WHERE group_id = \$1 AND latest = true\s+ORDER BY created_at DESC`
	reHasCurrent    = regexp.QuoteMeta(`SELECT 1 FROM moss_api.group_current_members WHERE group_id = $1 LIMIT 1`)
	reInsertMember  = `INSERT INTO moss_api\.group_memberships`
	reUpsertCurrent = `INSERT INTO moss_api\.group_current_members`
)

// expectGroupLock expects the per-group lock that every group management
// handler takes first in its transaction (see lockGroup).
func expectGroupLock(mock sqlmock.Sqlmock, group string) {
	mock.ExpectExec(regexp.QuoteMeta(`SELECT pg_advisory_xact_lock($1)`)).WithArgs(groupLockKey(group)).
		WillReturnResult(sqlmock.NewResult(0, 0))
}

func newGroupMockServer(t *testing.T) (*Server, sqlmock.Sqlmock, context.Context) {
	t.Helper()
	s, mock, _ := newJoinApprovalServer(t)
	pg := s.relay.Storage(context.Background()).(*postgresql.PostgresBackend)
	mock.ExpectBegin()
	tx, err := pg.DB.Beginx()
	if err != nil {
		t.Fatal(err)
	}
	return s, mock, eventstore.WithTx(context.Background(), tx)
}

func additionEvent(t *testing.T, senderSK, botSK, group, gen string, createdAt int64, member string) *nostr.Event {
	t.Helper()
	body := `{"groupId":"` + group + `","genPubkey":"` + gen + `","preGenPubkey":"` + strings.Repeat("9", 64) +
		`","members":[["` + member + `","enc-for-member"]],"createdAt":` + itoa(createdAt) + `}`
	return nip04GroupEvent(t, 3047, senderSK, botSK, body)
}

func TestMemberAdditionRefusesOtherGenKey(t *testing.T) {
	const group = "addition-test-group"
	currentGen := strings.Repeat("1a", 32)
	chosenGen := strings.Repeat("2b", 32)
	genAt := time.Unix(1760000000, 0).UTC()
	for _, createdAt := range []int64{time.Now().Add(10 * 365 * 24 * time.Hour).Unix(), 1760000500} {
		s, mock, ctx := newGroupMockServer(t)
		botSK := nostr.GeneratePrivateKey()
		ev := additionEvent(t, nostr.GeneratePrivateKey(), botSK, group, chosenGen, createdAt, strings.Repeat("c", 64))

		expectGroupLock(mock, group)
		mock.ExpectQuery(reJoinApproval).WithArgs(group).WillReturnRows(sqlmock.NewRows([]string{"r"}))
		mock.ExpectQuery(reIsMember).WithArgs(group, ev.PubKey).WillReturnRows(sqlmock.NewRows([]string{"x"}).AddRow(1))
		mock.ExpectQuery(reCurrentGenKey).WithArgs(group).
			WillReturnRows(sqlmock.NewRows([]string{"gen_pubkey", "pre_gen_pubkey", "created_at"}).AddRow(currentGen, nil, genAt))

		err := s.handleMemberAdditionEvent(ctx, ev, botSK)
		if err == nil || !strings.Contains(err.Error(), "forbidden: gen pubkey is not the current gen key") {
			t.Fatalf("createdAt %d: err = %v, want the gen key refused", createdAt, err)
		}
		// nothing written: no membership row, no latest flag change, no snapshot
		if err := mock.ExpectationsWereMet(); err != nil {
			t.Fatalf("database use: %v", err)
		}
	}
}

func TestMemberAdditionRefusesGroupWithoutGenKey(t *testing.T) {
	const group = "addition-nogen-group"
	s, mock, ctx := newGroupMockServer(t)
	botSK := nostr.GeneratePrivateKey()
	ev := additionEvent(t, nostr.GeneratePrivateKey(), botSK, group, strings.Repeat("3c", 32), 1760000100, strings.Repeat("c", 64))
	expectGroupLock(mock, group)
	mock.ExpectQuery(reJoinApproval).WithArgs(group).WillReturnRows(sqlmock.NewRows([]string{"r"}))
	mock.ExpectQuery(reIsMember).WithArgs(group, ev.PubKey).WillReturnRows(sqlmock.NewRows([]string{"x"}).AddRow(1))
	mock.ExpectQuery(reCurrentGenKey).WithArgs(group).
		WillReturnRows(sqlmock.NewRows([]string{"gen_pubkey", "pre_gen_pubkey", "created_at"}))
	if err := s.handleMemberAdditionEvent(ctx, ev, botSK); err == nil || !strings.Contains(err.Error(), "no current gen key") {
		t.Fatalf("err = %v, want refused", err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("database use: %v", err)
	}
}

// The current gen key is accepted; the rows take its time (not the far-future
// createdAt of the content), are marked latest, and the latest flags of the
// other members are not touched.
func TestMemberAdditionUsesCurrentGenKeyTime(t *testing.T) {
	const group = "addition-ok-group"
	currentGen := strings.Repeat("4d", 32)
	preGen := strings.Repeat("5e", 32)
	member := strings.Repeat("d", 64)
	genAt := time.Unix(1760000000, 0).UTC()
	future := time.Now().Add(10 * 365 * 24 * time.Hour).Unix()

	s, mock, ctx := newGroupMockServer(t)
	botSK := nostr.GeneratePrivateKey()
	ev := additionEvent(t, nostr.GeneratePrivateKey(), botSK, group, currentGen, future, member)

	expectGroupLock(mock, group)
	mock.ExpectQuery(reJoinApproval).WithArgs(group).WillReturnRows(sqlmock.NewRows([]string{"r"}))
	mock.ExpectQuery(reIsMember).WithArgs(group, ev.PubKey).WillReturnRows(sqlmock.NewRows([]string{"x"}).AddRow(1))
	mock.ExpectQuery(reCurrentGenKey).WithArgs(group).
		WillReturnRows(sqlmock.NewRows([]string{"gen_pubkey", "pre_gen_pubkey", "created_at"}).AddRow(currentGen, preGen, genAt))
	mock.ExpectQuery(reHasCurrent).WithArgs(group).WillReturnRows(sqlmock.NewRows([]string{"x"}).AddRow(1))
	mock.ExpectQuery(reIsMember).WithArgs(group, member).WillReturnRows(sqlmock.NewRows([]string{"x"}))
	// event_id, group_id, member, encrypted key, admin pubkey, gen, pre-gen, latest, decrypt type, created_at, inserted_at
	mock.ExpectExec(reInsertMember).
		WithArgs(ev.ID, group, member, "enc-for-member", ev.PubKey, currentGen, &preGen, true, 0, genAt.Unix(), sqlmock.AnyArg()).
		WillReturnResult(sqlmock.NewResult(0, 1))
	mock.ExpectExec(reUpsertCurrent).WithArgs(group, member, genAt, sqlmock.AnyArg()).WillReturnResult(sqlmock.NewResult(0, 1))

	if err := s.handleMemberAdditionEvent(ctx, ev, botSK); err != nil {
		t.Fatalf("addition: %v", err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("database use: %v", err)
	}
}

// boundedGroupTime: a 3046 createdAt is kept within now + groupTimeMaxSkew.
func TestBoundedGroupTime(t *testing.T) {
	now := time.Unix(1760000000, 0)
	cases := []struct {
		claimed int64
		evt     nostr.Timestamp
		want    int64
	}{
		{1759999000, 1759999500, 1759999000}, // a past time is kept (ordering by the sender)
		{now.Add(groupTimeMaxSkew).Unix(), 0, now.Add(groupTimeMaxSkew).Unix()},
		{now.Add(groupTimeMaxSkew).Unix() + 1, 0, now.Unix()},      // beyond the bound: receive time
		{now.Add(10 * 365 * 24 * time.Hour).Unix(), 0, now.Unix()}, // far future
		{0, 1759999900, 1759999900},                                // missing: the event's created_at
		{0, nostr.Timestamp(now.Add(time.Hour).Unix()), now.Unix()},
		{-5, 0, now.Unix()},
	}
	for _, c := range cases {
		if got := boundedGroupTime(c.claimed, c.evt, now); got != c.want {
			t.Errorf("boundedGroupTime(%d, %d) = %d, want %d", c.claimed, c.evt, got, c.want)
		}
	}
}

// A 3046 rotation by an admin with a far-future createdAt is stored with the
// receive time, and rows already stored with a future time are brought back
// before the latest gen key is chosen.
func TestGenKeyUpdateBoundsFutureTime(t *testing.T) {
	const group = "rotation-bound-group"
	member := strings.Repeat("e", 64)
	gen := strings.Repeat("6f", 32)
	s, mock, ctx := newGroupMockServer(t)
	botSK := nostr.GeneratePrivateKey()
	future := time.Now().Add(10 * 365 * 24 * time.Hour).Unix()
	ev := nip04GroupEvent(t, 3046, nostr.GeneratePrivateKey(), botSK,
		`{"type":"members","groupId":"`+group+`","genPubkey":"`+gen+`","members":[["`+member+`","enc"]],"createdAt":`+itoa(future)+`}`)

	expectGroupLock(mock, group)
	mock.ExpectQuery(reIsAdmin).WithArgs(group, ev.PubKey).WillReturnRows(sqlmock.NewRows([]string{"x"}).AddRow(1))
	mock.ExpectQuery(`SELECT member_pubkey FROM moss_api\.group_memberships WHERE event_id`).WillReturnRows(sqlmock.NewRows([]string{"m"}))
	mock.ExpectExec(reInsertMember).
		WithArgs(ev.ID, group, member, "enc", ev.PubKey, gen, sqlmock.AnyArg(), false, 0, nearNow{}, sqlmock.AnyArg()).
		WillReturnResult(sqlmock.NewResult(0, 1))
	mock.ExpectExec(`UPDATE moss_api\.group_memberships SET created_at = LEAST\(inserted_at, now\(\)\) WHERE group_id = \$1 AND created_at > now\(\) \+ \$2`).
		WithArgs(group, int64(groupTimeMaxSkew/time.Second)).WillReturnResult(sqlmock.NewResult(0, 1))
	mock.ExpectQuery(`SELECT gen_pubkey\s+FROM moss_api\.group_memberships`).WithArgs(group).
		WillReturnRows(sqlmock.NewRows([]string{"gen_pubkey"}).AddRow(gen))
	mock.ExpectExec(`UPDATE moss_api\.group_memberships\s+SET latest = false`).WillReturnResult(sqlmock.NewResult(0, 2))
	mock.ExpectExec(`UPDATE moss_api\.group_memberships\s+SET latest = true`).WillReturnResult(sqlmock.NewResult(0, 1))
	mock.ExpectExec(`UPDATE moss_api\.group_current_members SET created_at = LEAST\(updated_at, now\(\)\)`).
		WithArgs(group, int64(groupTimeMaxSkew/time.Second)).WillReturnResult(sqlmock.NewResult(0, 3))
	mock.ExpectQuery(regexp.QuoteMeta(`SELECT MAX(created_at) FROM moss_api.group_current_members WHERE group_id = $1`)).
		WillReturnRows(sqlmock.NewRows([]string{"max"}).AddRow(time.Now().Add(-time.Hour)))
	mock.ExpectExec(`DELETE FROM moss_api\.group_current_members`).WillReturnResult(sqlmock.NewResult(0, 3))
	mock.ExpectExec(reUpsertCurrent).WithArgs(group, member, nearNowTime{}, sqlmock.AnyArg()).WillReturnResult(sqlmock.NewResult(0, 1))

	if err := s.handleSessionKeyRotationEvent(ctx, ev, botSK); err != nil {
		t.Fatalf("rotation: %v", err)
	}
	// the alias republication after the rotation is not part of this test
	// (its queries are unexpected here and only logged by the handler)
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("database use: %v", err)
	}
}

// nearNow matches a unix-seconds argument within a few seconds of now.
type nearNow struct{}

func (nearNow) Match(v driver.Value) bool {
	n, ok := v.(int64)
	d := time.Now().Unix() - n
	return ok && d >= -5 && d <= 5
}

// nearNowTime matches a time argument within a few seconds of now.
type nearNowTime struct{}

func (nearNowTime) Match(v driver.Value) bool {
	tm, ok := v.(time.Time)
	d := time.Since(tm)
	return ok && d > -5*time.Second && d < 5*time.Second
}

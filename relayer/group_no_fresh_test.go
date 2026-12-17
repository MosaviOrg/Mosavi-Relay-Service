package relayer

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/DATA-DOG/go-sqlmock"
	"github.com/MosaviOrg/Mosavi-Eventstore"
	"github.com/MosaviOrg/Mosavi-Eventstore/postgresql"
	"github.com/jmoiron/sqlx"
	"github.com/nbd-wtf/go-nostr"
	"github.com/nbd-wtf/go-nostr/nip04"
)

// Legacy group-management events have no "fresh group" rule: for a group id
// without admin_keys rows nobody may register as owner, add memberships,
// mark it dissolved or publish its shareable flag. Before, the first sender
// of a 3046 "admins" event became the owner of any unknown id and could then
// pass the admin / owner checks (for example of 20042).

const reAdminKeysWrite = `(INSERT INTO|UPDATE) moss_api\.admin_keys`

func nip04GroupEvent(t *testing.T, kind int, senderSK, botSK, content string) *nostr.Event {
	t.Helper()
	botPK, err := nostr.GetPublicKey(botSK)
	if err != nil {
		t.Fatal(err)
	}
	shared, err := nip04.ComputeSharedSecret(botPK, senderSK)
	if err != nil {
		t.Fatal(err)
	}
	enc, err := nip04.Encrypt(content, shared)
	if err != nil {
		t.Fatal(err)
	}
	ev := &nostr.Event{Kind: kind, CreatedAt: 1760000100, Content: enc, Tags: nostr.Tags{{"p", botPK}}}
	if err := ev.Sign(senderSK); err != nil {
		t.Fatal(err)
	}
	return ev
}

func TestGroupMgmtUnknownGroupRefused(t *testing.T) {
	const group = "no-fresh-test-group"
	member := strings.Repeat("c", 64)

	cases := []struct {
		name   string
		kind   int
		body   string
		expect func(mock sqlmock.Sqlmock, ev *nostr.Event)
	}{
		{
			name: "3046 admins: nobody becomes owner of an unknown id",
			kind: 3046,
			body: `{"type":"admins","groupId":"` + group + `","roles":[["` + member + `","enc"]],"createdAt":1760000100}`,
			expect: func(mock sqlmock.Sqlmock, ev *nostr.Event) {
				mock.ExpectQuery(reIsOwner).WithArgs(group, ev.PubKey).WillReturnRows(sqlmock.NewRows([]string{"x"}))
			},
		},
		{
			name: "3046 members: no memberships for an unknown id",
			kind: 3046,
			body: `{"type":"members","groupId":"` + group + `","genPubkey":"` + member + `","members":[["` + member + `","enc"]],"createdAt":1760000100}`,
			expect: func(mock sqlmock.Sqlmock, ev *nostr.Event) {
				mock.ExpectQuery(reIsAdmin).WithArgs(group, ev.PubKey).WillReturnRows(sqlmock.NewRows([]string{"x"}))
			},
		},
		{
			name: "3046 disband: an unknown id is not marked dissolved",
			kind: 3046,
			body: `{"type":"disband","groupId":"` + group + `"}`,
			expect: func(mock sqlmock.Sqlmock, ev *nostr.Event) {
				mock.ExpectQuery(reIsOwner).WithArgs(group, ev.PubKey).WillReturnRows(sqlmock.NewRows([]string{"x"}))
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s, mock, botSK := newJoinApprovalServer(t)
			ev := nip04GroupEvent(t, tc.kind, nostr.GeneratePrivateKey(), botSK, tc.body)
			tc.expect(mock, ev)

			err := s.handleSessionKeyRotationEvent(context.Background(), ev, botSK)
			if err == nil || !strings.Contains(err.Error(), "forbidden") {
				t.Fatalf("err = %v, want forbidden", err)
			}
			if err := mock.ExpectationsWereMet(); err != nil {
				t.Fatalf("unexpected database use: %v", err)
			}
		})
	}

	t.Run("20041: no shareable flag for an unknown id", func(t *testing.T) {
		s, mock, botSK := newJoinApprovalServer(t)
		ev := joinApprovalEvent(t, nostr.GeneratePrivateKey(), botSK, `{"groupId":"`+group+`","shareable":true}`)
		ev.Kind = 20041
		mock.ExpectQuery(reIsAdmin).WithArgs(group, ev.PubKey).WillReturnRows(sqlmock.NewRows([]string{"x"}))

		if err := s.handleIsShareableEvent(context.Background(), ev, botSK); err == nil || !strings.Contains(err.Error(), "forbidden") {
			t.Fatalf("err = %v, want forbidden", err)
		}
		if err := mock.ExpectationsWereMet(); err != nil {
			t.Fatalf("unexpected database use: %v", err)
		}
	})
}

// The bypass the fresh rule allowed: register as owner of an unknown id with
// 3046 "admins", then switch its join approval with 20042. Both are refused.
func TestGroupMgmtNoOwnerTakeoverBeforeJoinApproval(t *testing.T) {
	const group = "takeover-test-group"
	s, mock, botSK := newJoinApprovalServer(t)
	attacker := nostr.GeneratePrivateKey()
	admins := nip04GroupEvent(t, 3046, attacker, botSK,
		`{"type":"admins","groupId":"`+group+`","roles":[["`+strings.Repeat("d", 64)+`","enc"]],"createdAt":1760000100}`)
	approval := joinApprovalEvent(t, attacker, botSK, `{"groupId":"`+group+`","review":false}`)

	mock.ExpectQuery(reIsOwner).WithArgs(group, admins.PubKey).WillReturnRows(sqlmock.NewRows([]string{"x"}))
	mock.ExpectQuery(reIsAdmin).WithArgs(group, approval.PubKey).WillReturnRows(sqlmock.NewRows([]string{"x"}))
	mock.ExpectQuery(reIsOwner).WithArgs(group, approval.PubKey).WillReturnRows(sqlmock.NewRows([]string{"x"}))

	if err := s.handleSessionKeyRotationEvent(context.Background(), admins, botSK); err == nil || !strings.Contains(err.Error(), "forbidden") {
		t.Fatalf("3046 admins: err = %v, want forbidden", err)
	}
	if err := s.handleJoinApprovalEvent(context.Background(), approval, botSK); err == nil || !strings.Contains(err.Error(), "forbidden") {
		t.Fatalf("20042: err = %v, want forbidden", err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("unexpected database use: %v", err)
	}
}

// A failed permission lookup refuses and writes nothing (it used to be
// treated as a fresh group and allowed).
func TestGroupMgmtLookupErrorRefuses(t *testing.T) {
	const group = "lookup-error-test-group"
	cases := []struct {
		name, body string
		query      string
	}{
		{"3046 admins", `{"type":"admins","groupId":"` + group + `","roles":[["` + strings.Repeat("e", 64) + `","enc"]]}`, reIsOwner},
		{"3046 members", `{"type":"members","groupId":"` + group + `","members":[["` + strings.Repeat("e", 64) + `","enc"]]}`, reIsAdmin},
		{"3046 disband", `{"type":"disband","groupId":"` + group + `"}`, reIsOwner},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s, mock, botSK := newJoinApprovalServer(t)
			ev := nip04GroupEvent(t, 3046, nostr.GeneratePrivateKey(), botSK, tc.body)
			mock.ExpectQuery(tc.query).WithArgs(group, ev.PubKey).WillReturnError(errors.New("db down"))

			err := s.handleSessionKeyRotationEvent(context.Background(), ev, botSK)
			if err == nil || !strings.Contains(err.Error(), "permission check failed") {
				t.Fatalf("err = %v, want permission check failure", err)
			}
			if err := mock.ExpectationsWereMet(); err != nil {
				t.Fatalf("unexpected database use: %v", err)
			}
		})
	}

	t.Run("20041", func(t *testing.T) {
		s, mock, botSK := newJoinApprovalServer(t)
		ev := joinApprovalEvent(t, nostr.GeneratePrivateKey(), botSK, `{"groupId":"`+group+`","shareable":true}`)
		ev.Kind = 20041
		mock.ExpectQuery(reIsAdmin).WithArgs(group, ev.PubKey).WillReturnError(errors.New("db down"))
		if err := s.handleIsShareableEvent(context.Background(), ev, botSK); err == nil || !strings.Contains(err.Error(), "permission check failed") {
			t.Fatalf("err = %v, want permission check failure", err)
		}
	})

	t.Run("20042 disband status", func(t *testing.T) {
		s, mock, botSK := newJoinApprovalServer(t)
		ev := joinApprovalEvent(t, nostr.GeneratePrivateKey(), botSK, `{"groupId":"`+group+`","review":true}`)
		mock.ExpectQuery(reIsAdmin).WithArgs(group, ev.PubKey).WillReturnRows(sqlmock.NewRows([]string{"x"}).AddRow(1))
		mock.ExpectQuery(reDisband).WithArgs(group).WillReturnError(errors.New("db down"))
		// no write: a failed lookup must not reset the dissolved flag
		if err := s.handleJoinApprovalEvent(context.Background(), ev, botSK); err == nil || !strings.Contains(err.Error(), "disband status") {
			t.Fatalf("err = %v, want disband status failure", err)
		}
		if err := mock.ExpectationsWereMet(); err != nil {
			t.Fatalf("unexpected database use: %v", err)
		}
	})
}

// The owner of an existing group still updates its admin keys.
func TestGroupMgmtOwnerUpdatesAdminKeys(t *testing.T) {
	const group = "owner-update-test-group"
	t.Setenv("GROUP_MGMT_SCHEMA", "")
	t.Setenv("RELAY_GROUP_SCHEMA", "")
	db, mock, err := sqlmock.New()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	s, r := newTestServer(t, &fakeStore{})
	pg := &postgresql.PostgresBackend{}
	pg.DB = sqlx.NewDb(db, "sqlmock")
	r.store = pg
	botSK := nostr.GeneratePrivateKey()

	mock.ExpectBegin()
	tx, err := pg.DB.Beginx()
	if err != nil {
		t.Fatal(err)
	}
	ctx := eventstore.WithTx(context.Background(), tx)

	ev := nip04GroupEvent(t, 3046, nostr.GeneratePrivateKey(), botSK,
		`{"type":"admins","groupId":"`+group+`","roles":[["`+strings.Repeat("f", 64)+`","enc"]],"createdAt":1760000100}`)
	expectGroupLock(mock, group)
	mock.ExpectQuery(reIsOwner).WithArgs(group, ev.PubKey).WillReturnRows(sqlmock.NewRows([]string{"x"}).AddRow(1))
	mock.ExpectExec(reAdminKeysWrite).WillReturnResult(sqlmock.NewResult(0, 1)) // insert
	mock.ExpectExec(reAdminKeysWrite).WillReturnResult(sqlmock.NewResult(0, 0)) // bound future created_at
	mock.ExpectExec(reAdminKeysWrite).WillReturnResult(sqlmock.NewResult(0, 0)) // reset latest
	mock.ExpectExec(reAdminKeysWrite).WillReturnResult(sqlmock.NewResult(0, 1)) // set latest

	if err := s.handleSessionKeyRotationEvent(ctx, ev, botSK); err != nil {
		t.Fatalf("owner update: %v", err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("database use: %v", err)
	}
}

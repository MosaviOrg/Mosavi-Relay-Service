package relayer

import (
	"context"
	"errors"
	"regexp"
	"strings"
	"testing"

	"github.com/DATA-DOG/go-sqlmock"
	"github.com/MosaviOrg/Mosavi-Eventstore/postgresql"
	"github.com/jmoiron/sqlx"
	"github.com/nbd-wtf/go-nostr"
	"github.com/nbd-wtf/go-nostr/nip44"
)

// 20042 (join approval) must only be applied for a current admin or an owner
// of the group; everyone else is refused and the row is not touched.

var (
	reIsAdmin  = regexp.QuoteMeta(`SELECT 1 FROM moss_api.admin_keys WHERE group_id = $1 AND user_pubkey = $2 AND latest = true LIMIT 1`)
	reIsOwner  = regexp.QuoteMeta(`SELECT 1 FROM moss_api.admin_keys WHERE group_id = $1 AND owner_pubkey = $2 LIMIT 1`)
	reDisband  = regexp.QuoteMeta(`SELECT is_dissolved FROM moss_api.group_approval_status WHERE group_id = $1 LIMIT 1`)
	reApproval = `INSERT INTO moss_api\.group_approval_status`
)

func newJoinApprovalServer(t *testing.T) (*Server, sqlmock.Sqlmock, string) {
	t.Helper()
	t.Setenv("GROUP_MGMT_SCHEMA", "")
	t.Setenv("RELAY_GROUP_SCHEMA", "")
	db, mock, err := sqlmock.New()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	// NewServer initialises the store it is given, so the server starts on a
	// fake store and is switched to the mocked PostgreSQL backend afterwards.
	s, r := newTestServer(t, &fakeStore{})
	pg := &postgresql.PostgresBackend{}
	pg.DB = sqlx.NewDb(db, "sqlmock")
	r.store = pg
	return s, mock, nostr.GeneratePrivateKey()
}

func joinApprovalEvent(t *testing.T, senderSK, botSK, content string) *nostr.Event {
	t.Helper()
	botPK, err := nostr.GetPublicKey(botSK)
	if err != nil {
		t.Fatal(err)
	}
	key, err := nip44.GenerateConversationKey(botPK, senderSK)
	if err != nil {
		t.Fatal(err)
	}
	enc, err := nip44.Encrypt(content, key)
	if err != nil {
		t.Fatal(err)
	}
	ev := &nostr.Event{Kind: 20042, CreatedAt: 1760000000, Content: enc, Tags: nostr.Tags{{"p", botPK}}}
	if err := ev.Sign(senderSK); err != nil {
		t.Fatal(err)
	}
	return ev
}

func TestJoinApprovalRequiresAdminOrOwner(t *testing.T) {
	const group = "join-approval-test-group"
	content := `{"groupId":"` + group + `","review":false}`

	cases := []struct {
		name       string
		admin      bool
		owner      bool
		wantApply  bool
		wantForbid bool
	}{
		{name: "non-admin non-owner refused", wantForbid: true},
		{name: "admin applied", admin: true, wantApply: true},
		{name: "owner applied", owner: true, wantApply: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s, mock, botSK := newJoinApprovalServer(t)
			senderSK := nostr.GeneratePrivateKey()
			ev := joinApprovalEvent(t, senderSK, botSK, content)

			adminRows := sqlmock.NewRows([]string{"x"})
			if tc.admin {
				adminRows.AddRow(1)
			}
			mock.ExpectQuery(reIsAdmin).WithArgs(group, ev.PubKey).WillReturnRows(adminRows)
			if !tc.admin {
				ownerRows := sqlmock.NewRows([]string{"x"})
				if tc.owner {
					ownerRows.AddRow(1)
				}
				mock.ExpectQuery(reIsOwner).WithArgs(group, ev.PubKey).WillReturnRows(ownerRows)
			}
			if tc.wantApply {
				mock.ExpectQuery(reDisband).WithArgs(group).WillReturnRows(sqlmock.NewRows([]string{"is_dissolved"}))
				mock.ExpectExec(reApproval).WillReturnResult(sqlmock.NewResult(0, 1))
			}

			err := s.handleJoinApprovalEvent(context.Background(), ev, botSK)
			if tc.wantForbid {
				if err == nil || !strings.Contains(err.Error(), "forbidden") {
					t.Fatalf("err = %v, want forbidden", err)
				}
			} else if err != nil {
				t.Fatalf("err = %v, want nil", err)
			}
			if err := mock.ExpectationsWereMet(); err != nil {
				t.Fatalf("unexpected database use: %v", err)
			}
		})
	}
}

// A group without any admin rows is not a "fresh group" anyone may set up:
// nobody can switch its join approval.
func TestJoinApprovalNoFreshGroupFallback(t *testing.T) {
	const group = "join-approval-unknown-group"
	s, mock, botSK := newJoinApprovalServer(t)
	ev := joinApprovalEvent(t, nostr.GeneratePrivateKey(), botSK, `{"groupId":"`+group+`","review":true}`)

	mock.ExpectQuery(reIsAdmin).WithArgs(group, ev.PubKey).WillReturnRows(sqlmock.NewRows([]string{"x"}))
	mock.ExpectQuery(reIsOwner).WithArgs(group, ev.PubKey).WillReturnRows(sqlmock.NewRows([]string{"x"}))

	if err := s.handleJoinApprovalEvent(context.Background(), ev, botSK); err == nil || !strings.Contains(err.Error(), "forbidden") {
		t.Fatalf("err = %v, want forbidden", err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("unexpected database use: %v", err)
	}
}

// A failed permission lookup refuses (fail closed) and writes nothing.
func TestJoinApprovalLookupErrorRefuses(t *testing.T) {
	const group = "join-approval-error-group"
	s, mock, botSK := newJoinApprovalServer(t)
	ev := joinApprovalEvent(t, nostr.GeneratePrivateKey(), botSK, `{"groupId":"`+group+`","review":false}`)

	mock.ExpectQuery(reIsAdmin).WithArgs(group, ev.PubKey).WillReturnError(errors.New("db down"))

	err := s.handleJoinApprovalEvent(context.Background(), ev, botSK)
	if err == nil || !strings.Contains(err.Error(), "permission check failed") {
		t.Fatalf("err = %v, want permission check failure", err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("unexpected database use: %v", err)
	}
}

// An event without a group id is refused before any lookup.
func TestJoinApprovalMissingGroupID(t *testing.T) {
	s, mock, botSK := newJoinApprovalServer(t)
	ev := joinApprovalEvent(t, nostr.GeneratePrivateKey(), botSK, `{"review":false}`)

	if err := s.handleJoinApprovalEvent(context.Background(), ev, botSK); err == nil || !strings.Contains(err.Error(), "forbidden") {
		t.Fatalf("err = %v, want forbidden", err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("unexpected database use: %v", err)
	}
}

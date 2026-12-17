package relayer

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/DATA-DOG/go-sqlmock"
	"github.com/nbd-wtf/go-nostr"
	"github.com/nbd-wtf/go-nostr/nip44"
)

func nip44GroupEvent(t *testing.T, kind int, senderSK, botSK, content string) *nostr.Event {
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
	ev := &nostr.Event{Kind: kind, CreatedAt: 1760000000, Content: enc, Tags: nostr.Tags{{"p", botPK}}}
	if err := ev.Sign(senderSK); err != nil {
		t.Fatal(err)
	}
	return ev
}

// Every group management handler (3046 members / admins / disband, 3047
// addition / leave, 20041, 20042) takes the per-group lock in its
// transaction before it reads anything of the group (see lockGroup and
// TestGroupWritesSerialisedOnPostgres for the race this closes).
func TestGroupHandlersLockFirst(t *testing.T) {
	const group = "lock-first-group"
	gen := strings.Repeat("8b", 32)
	member := strings.Repeat("a", 64)
	cases := []struct {
		name  string
		event func(senderSK, botSK string) *nostr.Event
		first string // the first read after the lock
	}{
		{"3046 members", func(sk, bot string) *nostr.Event {
			return nip04GroupEvent(t, 3046, sk, bot, `{"type":"members","groupId":"`+group+`","genPubkey":"`+gen+`","members":[["`+member+`","enc"]]}`)
		}, reIsAdmin},
		{"3046 admins", func(sk, bot string) *nostr.Event {
			return nip04GroupEvent(t, 3046, sk, bot, `{"type":"admins","groupId":"`+group+`","roles":[["`+member+`","enc"]]}`)
		}, reIsOwner},
		{"3046 disband", func(sk, bot string) *nostr.Event {
			return nip04GroupEvent(t, 3046, sk, bot, `{"type":"disband","groupId":"`+group+`"}`)
		}, reIsOwner},
		{"3047 addition", func(sk, bot string) *nostr.Event {
			return additionEvent(t, sk, bot, group, gen, 1760000100, member)
		}, reJoinApproval},
		{"3047 leave", func(sk, bot string) *nostr.Event {
			return nip04GroupEvent(t, 3047, sk, bot, `{"type":"leave","groupId":"`+group+`","genPubkey":"`+gen+`"}`)
		}, reIsMember},
		{"20041", func(sk, bot string) *nostr.Event {
			return nip44GroupEvent(t, 20041, sk, bot, `{"groupId":"`+group+`","shareable":true}`)
		}, reIsAdmin},
		{"20042", func(sk, bot string) *nostr.Event {
			return nip44GroupEvent(t, 20042, sk, bot, `{"groupId":"`+group+`","review":true}`)
		}, reIsAdmin},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s, mock, ctx := newGroupMockServer(t)
			botSK := nostr.GeneratePrivateKey()
			ev := tc.event(nostr.GeneratePrivateKey(), botSK)
			expectGroupLock(mock, group)
			mock.ExpectQuery(tc.first).WillReturnError(errors.New("stop after the first read"))

			var err error
			switch ev.Kind {
			case 3046:
				err = s.handleSessionKeyRotationEvent(ctx, ev, botSK)
			case 3047:
				err = s.handleMemberAdditionEvent(ctx, ev, botSK)
			case 20041:
				err = s.handleIsShareableEvent(ctx, ev, botSK)
			case 20042:
				err = s.handleJoinApprovalEvent(ctx, ev, botSK)
			}
			if err == nil || !strings.Contains(err.Error(), "stop after the first read") {
				t.Fatalf("err = %v, want the first read's error", err)
			}
			if err := mock.ExpectationsWereMet(); err != nil {
				t.Fatalf("the group lock was not taken first: %v", err)
			}
		})
	}
}

// A failed join approval lookup let a 3047 addition through ("treating as not
// required"); it refuses now (fail closed) and nothing after it runs.
func TestMemberAdditionJoinApprovalLookupErrorRefuses(t *testing.T) {
	const group = "addition-approval-error-group"
	currentGen := strings.Repeat("7a", 32)
	member := strings.Repeat("b", 64)
	s, mock, ctx := newGroupMockServer(t)
	botSK := nostr.GeneratePrivateKey()
	ev := additionEvent(t, nostr.GeneratePrivateKey(), botSK, group, currentGen, 1760000100, member)

	expectGroupLock(mock, group)
	mock.ExpectQuery(reJoinApproval).WithArgs(group).WillReturnError(errors.New("connection reset"))
	// what an accepted addition would run next (it must not)
	expectAcceptedAddition(mock, group, ev, currentGen, member)

	err := s.handleMemberAdditionEvent(ctx, ev, botSK)
	if err == nil || !strings.Contains(err.Error(), "join approval check failed") {
		t.Fatalf("err = %v, want refused", err)
	}
	if mock.ExpectationsWereMet() == nil {
		t.Fatal("the addition went on after the failed join approval lookup")
	}
}

// expectAcceptedAddition expects what a 3047 addition of member with the
// current gen key gen runs after the join approval check.
func expectAcceptedAddition(mock sqlmock.Sqlmock, group string, ev *nostr.Event, gen, member string) {
	genAt := time.Unix(1760000000, 0).UTC()
	mock.ExpectQuery(reIsMember).WithArgs(group, ev.PubKey).WillReturnRows(sqlmock.NewRows([]string{"x"}).AddRow(1))
	mock.ExpectQuery(reCurrentGenKey).WithArgs(group).
		WillReturnRows(sqlmock.NewRows([]string{"gen_pubkey", "pre_gen_pubkey", "created_at"}).AddRow(gen, nil, genAt))
	mock.ExpectQuery(reHasCurrent).WithArgs(group).WillReturnRows(sqlmock.NewRows([]string{"x"}).AddRow(1))
	mock.ExpectQuery(reIsMember).WithArgs(group, member).WillReturnRows(sqlmock.NewRows([]string{"x"}))
	mock.ExpectExec(reInsertMember).WillReturnResult(sqlmock.NewResult(0, 1))
	mock.ExpectExec(reUpsertCurrent).WillReturnResult(sqlmock.NewResult(0, 1))
}

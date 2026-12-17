package relayer

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"

	"github.com/DATA-DOG/go-sqlmock"
	"github.com/MosaviOrg/Mosavi-Eventstore"
	"github.com/MosaviOrg/Mosavi-Eventstore/postgresql"
	"github.com/jmoiron/sqlx"
	"github.com/nbd-wtf/go-nostr"
)

// permRelay is testRelay plus EventPermissionChecker: events whose content is
// in deny are rejected with deny[content].
type permRelay struct {
	testRelay
	deny  map[string]string
	calls int32
}

func (r *permRelay) CheckEventPermission(ctx context.Context, evt *nostr.Event) (bool, string) {
	atomic.AddInt32(&r.calls, 1)
	if why, ok := r.deny[evt.Content]; ok {
		return false, why
	}
	return true, ""
}

func newPermServer(t *testing.T, store *fakeStore, deny map[string]string) (*Server, *permRelay) {
	t.Helper()
	r := &permRelay{testRelay: testRelay{store: store}, deny: deny}
	s, err := NewServer(r)
	if err != nil {
		t.Fatal(err)
	}
	return s, r
}

func TestIngestEventPermissionDenied(t *testing.T) {
	store := &fakeStore{}
	s, r := newPermServer(t, store, map[string]string{"muted-msg": "blocked: muted"})
	ev := signedEvent(t, nostr.GeneratePrivateKey(), 4001, "muted-msg")

	ok, reason := s.IngestEvent(context.Background(), store, ev)
	if ok || reason != "blocked: muted" {
		t.Fatalf("IngestEvent = (%v, %q), want (false, blocked: muted)", ok, reason)
	}
	if n := atomic.LoadInt32(&store.saveCalls); n != 0 {
		t.Errorf("saves = %d, want 0", n)
	}
	if n := atomic.LoadInt32(&r.broadcasts); n != 0 {
		t.Errorf("broadcasts = %d, want 0", n)
	}
}

// The check runs after signature verification: a forged event never reaches
// the checker (no outbound call for garbage input).
func TestIngestEventPermissionAfterSignature(t *testing.T) {
	store := &fakeStore{}
	s, r := newPermServer(t, store, nil)
	ev := signedEvent(t, nostr.GeneratePrivateKey(), 4001, "x")
	ev.Content = "tampered"
	ev.ID = ev.GetID()

	if ok, _ := s.IngestEvent(context.Background(), store, ev); ok {
		t.Fatal("tampered event accepted")
	}
	if n := atomic.LoadInt32(&r.calls); n != 0 {
		t.Errorf("checker calls = %d, want 0", n)
	}
}

func TestIngestEventPermissionAllowedUnchanged(t *testing.T) {
	store := &fakeStore{}
	s, r := newPermServer(t, store, nil)
	ev := signedEvent(t, nostr.GeneratePrivateKey(), 4001, "fine")

	ok, reason := s.IngestEvent(context.Background(), store, ev)
	if !ok || reason != "" {
		t.Fatalf("IngestEvent = (%v, %q), want (true, \"\")", ok, reason)
	}
	if n := atomic.LoadInt32(&store.saveCalls); n != 1 {
		t.Errorf("saves = %d, want 1", n)
	}
	if n := atomic.LoadInt32(&r.broadcasts); n != 1 {
		t.Errorf("broadcasts = %d, want 1", n)
	}
}

// A denied event in a batch gets its own OK false; the others are stored and
// answered in submission order.
func TestIngestEventsPermissionPartial(t *testing.T) {
	store := &fakeStore{}
	s, r := newPermServer(t, store, map[string]string{"b": "blocked: not a channel member"})
	sk := nostr.GeneratePrivateKey()
	a := signedEvent(t, sk, 4001, "a")
	b := signedEvent(t, sk, 4001, "b")
	c := signedEvent(t, sk, 1, "c")

	out := s.IngestEvents(context.Background(), store, []*nostr.Event{a, b, c})
	if out.Aborted {
		t.Fatalf("want per-event results, got abort %+v", out)
	}
	want := []IngestResult{
		{EventID: a.ID, OK: true},
		{EventID: b.ID, OK: false, Reason: "blocked: not a channel member"},
		{EventID: c.ID, OK: true},
	}
	if len(out.Results) != len(want) {
		t.Fatalf("results = %+v", out.Results)
	}
	for i := range want {
		if out.Results[i] != want[i] {
			t.Errorf("result[%d] = %+v, want %+v", i, out.Results[i], want[i])
		}
	}
	if n := atomic.LoadInt32(&store.saveCalls); n != 2 {
		t.Errorf("saves = %d, want 2 (denied event not stored)", n)
	}
	if n := atomic.LoadInt32(&r.broadcasts); n != 2 {
		t.Errorf("broadcasts = %d, want 2 (denied event not broadcast)", n)
	}
}

func TestIngestEventsPermissionAllDenied(t *testing.T) {
	store := &fakeStore{}
	s, r := newPermServer(t, store, map[string]string{"a": "blocked: muted", "b": "blocked: muted"})
	sk := nostr.GeneratePrivateKey()
	a := signedEvent(t, sk, 4001, "a")
	b := signedEvent(t, sk, 4001, "b")

	out := s.IngestEvents(context.Background(), store, []*nostr.Event{a, b})
	if out.Aborted || len(out.Results) != 2 {
		t.Fatalf("outcome = %+v", out)
	}
	for i, ev := range []*nostr.Event{a, b} {
		if got := out.Results[i]; got.EventID != ev.ID || got.OK || got.Reason != "blocked: muted" {
			t.Errorf("result[%d] = %+v", i, got)
		}
	}
	if n := atomic.LoadInt32(&store.saveCalls); n != 0 {
		t.Errorf("saves = %d, want 0", n)
	}
	if n := atomic.LoadInt32(&r.broadcasts); n != 0 {
		t.Errorf("broadcasts = %d, want 0", n)
	}
}

// An invalid event anywhere in the batch still aborts the whole batch, as
// before; the permission check does not change the abort form.
func TestIngestEventsPermissionAbortFormKept(t *testing.T) {
	store := &fakeStore{}
	s, _ := newPermServer(t, store, map[string]string{"a": "blocked: muted"})
	sk := nostr.GeneratePrivateKey()
	a := signedEvent(t, sk, 4001, "a")
	bad := signedEvent(t, sk, 1, "bad")
	bad.Content = "tampered"
	bad.ID = bad.GetID()

	out := s.IngestEvents(context.Background(), store, []*nostr.Event{a, bad})
	if !out.Aborted || out.AbortEventID != bad.ID || out.AbortReason != "invalid signature" {
		t.Fatalf("outcome = %+v", out)
	}
}

// Postgres path: the allowed events are written in one transaction and the
// denied one is merged back in order.
func TestIngestEventsPermissionPartialInTx(t *testing.T) {
	db, mock, err := sqlmock.New()
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	mock.ExpectBegin()
	mock.ExpectCommit()

	pg := &postgresql.PostgresBackend{}
	pg.DB = sqlx.NewDb(db, "sqlmock")
	fake := &fakeStore{}
	s, r := newPermServer(t, fake, map[string]string{"a": "blocked: left the channel"})
	sk := nostr.GeneratePrivateKey()
	a := signedEvent(t, sk, 4001, "a")
	b := signedEvent(t, sk, 4001, "b")

	out := s.IngestEvents(context.Background(), pg, []*nostr.Event{a, b})
	if out.Aborted || len(out.Results) != 2 {
		t.Fatalf("outcome = %+v", out)
	}
	if got := out.Results[0]; got.EventID != a.ID || got.OK || got.Reason != "blocked: left the channel" {
		t.Errorf("result[0] = %+v", got)
	}
	if got := out.Results[1]; got.EventID != b.ID || !got.OK {
		t.Errorf("result[1] = %+v", got)
	}
	if n := atomic.LoadInt32(&fake.saveCalls); n != 1 {
		t.Errorf("saves = %d, want 1", n)
	}
	if n := atomic.LoadInt32(&r.broadcasts); n != 1 {
		t.Errorf("broadcasts = %d, want 1", n)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Error(err)
	}
}

// All denied on the postgres path: no transaction is opened at all.
func TestIngestEventsPermissionAllDeniedNoTx(t *testing.T) {
	db, mock, err := sqlmock.New()
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	pg := &postgresql.PostgresBackend{}
	pg.DB = sqlx.NewDb(db, "sqlmock")
	fake := &fakeStore{}
	s, _ := newPermServer(t, fake, map[string]string{"a": "blocked: muted"})
	a := signedEvent(t, nostr.GeneratePrivateKey(), 4001, "a")

	out := s.IngestEvents(context.Background(), pg, []*nostr.Event{a})
	if out.Aborted || len(out.Results) != 1 || out.Results[0].OK {
		t.Fatalf("outcome = %+v", out)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Error(err)
	}
}

// ---- events that are already stored are answered as duplicates ----

// storedStore is fakeStore plus the events QueryEvents finds by id.
type storedStore struct {
	fakeStore
	stored   map[string]*nostr.Event
	queryErr error
	lookups  int32
}

func (f *storedStore) QueryEvents(ctx context.Context, filter nostr.Filter) (chan *nostr.Event, error) {
	atomic.AddInt32(&f.lookups, 1)
	if f.queryErr != nil {
		return nil, f.queryErr
	}
	ch := make(chan *nostr.Event, len(filter.IDs))
	for _, id := range filter.IDs {
		if ev, ok := f.stored[id]; ok {
			ch <- ev
		}
	}
	close(ch)
	return ch, nil
}

// scopedPermRelay is permRelay plus EventPermissionScope.
type scopedPermRelay struct {
	permRelay
	outOfScope bool
}

func (r *scopedPermRelay) PermissionCheckApplies(*nostr.Event) bool { return !r.outOfScope }

func newScopedPermServer(t *testing.T, store eventstore.Store, deny map[string]string) (*Server, *scopedPermRelay) {
	t.Helper()
	r := &scopedPermRelay{permRelay: permRelay{testRelay: testRelay{store: store}, deny: deny}}
	s, err := NewServer(r)
	if err != nil {
		t.Fatal(err)
	}
	return s, r
}

// authedAs is a context of a connection authenticated as pubkey.
func authedAs(pubkey string) context.Context {
	return context.WithValue(context.Background(), AUTH_CONTEXT_KEY, &WebSocket{authed: pubkey})
}

// A stored event is answered OK true with the duplicate reason right away,
// whoever resends it: the checker is not asked, nothing is written and
// nothing is broadcast (a resend must not push the message out again).
func TestIngestEventStoredAnsweredAsDuplicate(t *testing.T) {
	authorSK := nostr.GeneratePrivateKey()
	otherPK, _ := nostr.GetPublicKey(nostr.GeneratePrivateKey())
	for name, c := range map[string]struct {
		ctx  context.Context
		deny bool
	}{
		"author resends, now refused":           {context.Background(), true},
		"author resends, still allowed":         {context.Background(), false},
		"someone else resends the stored event": {authedAs(otherPK), true},
	} {
		t.Run(name, func(t *testing.T) {
			ev := signedEvent(t, authorSK, 4001, "stored-"+name)
			store := &storedStore{stored: map[string]*nostr.Event{ev.ID: ev}}
			deny := map[string]string{}
			if c.deny {
				deny[ev.Content] = "blocked: muted"
			}
			s, r := newScopedPermServer(t, store, deny)

			ok, reason := s.IngestEvent(c.ctx, store, ev)
			if !ok || reason != "duplicate: event already exists" {
				t.Fatalf("IngestEvent = (%v, %q), want (true, duplicate)", ok, reason)
			}
			if n := atomic.LoadInt32(&r.calls); n != 0 {
				t.Errorf("checker calls = %d, want 0", n)
			}
			if n := atomic.LoadInt32(&store.saveCalls); n != 0 {
				t.Errorf("saves = %d, want 0", n)
			}
			if n := atomic.LoadInt32(&r.broadcasts); n != 0 {
				t.Errorf("broadcasts = %d, want 0", n)
			}
		})
	}
}

// The relay's own refusal (AcceptEvent) still wins over the duplicate
// answer, as for any write.
func TestIngestEventStoredStillRefusedByRelay(t *testing.T) {
	ev := signedEvent(t, nostr.GeneratePrivateKey(), 4001, "blocked-author")
	store := &storedStore{stored: map[string]*nostr.Event{ev.ID: ev}}
	s, r := newScopedPermServer(t, store, nil)
	r.rejectWhy = "blocked: pubkey blocked"

	if ok, reason := s.IngestEvent(context.Background(), store, ev); ok || reason != "blocked: pubkey blocked" {
		t.Fatalf("IngestEvent = (%v, %q)", ok, reason)
	}
	if n := atomic.LoadInt32(&r.broadcasts); n != 0 {
		t.Errorf("broadcasts = %d, want 0", n)
	}
}

// A new event is checked and stored as before, also when other events are
// stored.
func TestIngestEventNewEventStillChecked(t *testing.T) {
	sk := nostr.GeneratePrivateKey()
	other := signedEvent(t, sk, 4001, "other")
	store := &storedStore{stored: map[string]*nostr.Event{other.ID: other}}
	s, r := newScopedPermServer(t, store, map[string]string{"denied": "blocked: muted"})

	if ok, reason := s.IngestEvent(context.Background(), store, signedEvent(t, sk, 4001, "denied")); ok || reason != "blocked: muted" {
		t.Fatalf("denied: (%v, %q), want (false, blocked: muted)", ok, reason)
	}
	if ok, reason := s.IngestEvent(context.Background(), store, signedEvent(t, sk, 4001, "allowed")); !ok || reason != "" {
		t.Fatalf("allowed: (%v, %q), want (true, \"\")", ok, reason)
	}
	if n := atomic.LoadInt32(&r.calls); n != 2 {
		t.Errorf("checker calls = %d, want 2", n)
	}
	if n := atomic.LoadInt32(&store.saveCalls); n != 1 {
		t.Errorf("saves = %d, want 1 (the allowed event)", n)
	}
	if n := atomic.LoadInt32(&r.broadcasts); n != 1 {
		t.Errorf("broadcasts = %d, want 1 (the allowed event)", n)
	}
}

// A failed lookup counts as "not stored": the check runs as before.
func TestIngestEventLookupFailureFallsBackToCheck(t *testing.T) {
	ev := signedEvent(t, nostr.GeneratePrivateKey(), 4001, "x")
	store := &storedStore{stored: map[string]*nostr.Event{ev.ID: ev}, queryErr: errors.New("database unavailable")}
	s, r := newScopedPermServer(t, store, map[string]string{"x": "blocked: channel permission check unavailable"})

	ok, reason := s.IngestEvent(context.Background(), store, ev)
	if ok || reason != "blocked: channel permission check unavailable" {
		t.Fatalf("IngestEvent = (%v, %q)", ok, reason)
	}
	if n := atomic.LoadInt32(&r.calls); n != 1 {
		t.Errorf("checker calls = %d, want 1", n)
	}
}

// Events out of the checker's scope, and relays without
// EventPermissionScope, are not looked up and keep the old handling.
func TestIngestEventLookupOnlyInScope(t *testing.T) {
	ev := signedEvent(t, nostr.GeneratePrivateKey(), 1, "note")

	store := &storedStore{stored: map[string]*nostr.Event{ev.ID: ev}}
	s, r := newScopedPermServer(t, store, nil)
	r.outOfScope = true
	if ok, _ := s.IngestEvent(context.Background(), store, ev); !ok {
		t.Fatal("out of scope: refused")
	}
	if n := atomic.LoadInt32(&store.lookups); n != 0 {
		t.Errorf("out of scope: lookups = %d, want 0", n)
	}
	if n := atomic.LoadInt32(&r.calls); n != 1 {
		t.Errorf("out of scope: checker calls = %d, want 1", n)
	}

	plain := &storedStore{stored: map[string]*nostr.Event{ev.ID: ev}}
	s2, r2 := newPermServer(t, &plain.fakeStore, nil)
	r2.store = plain
	if ok, _ := s2.IngestEvent(context.Background(), plain, ev); !ok {
		t.Fatal("no scope: refused")
	}
	if n := atomic.LoadInt32(&plain.lookups); n != 0 {
		t.Errorf("no scope: lookups = %d, want 0", n)
	}
	if n := atomic.LoadInt32(&r2.calls); n != 1 {
		t.Errorf("no scope: checker calls = %d, want 1", n)
	}
}

// Batch: stored events (the author now refused, or resent by someone else)
// are answered OK true with the duplicate reason and left out of the write,
// a new refused event is refused, a new allowed one is stored; the checker
// is asked only for the new events, only the new allowed one is written and
// broadcast.
func TestIngestEventsStoredAnsweredAsDuplicate(t *testing.T) {
	otherPK, _ := nostr.GetPublicKey(nostr.GeneratePrivateKey())
	for name, ctx := range map[string]context.Context{
		"author resends":       context.Background(),
		"someone else resends": authedAs(otherPK),
	} {
		t.Run(name, func(t *testing.T) {
			sk := nostr.GeneratePrivateKey()
			stored := signedEvent(t, sk, 4001, "stored")
			denied := signedEvent(t, sk, 4001, "denied")
			fresh := signedEvent(t, sk, 4001, "fresh")
			store := &storedStore{stored: map[string]*nostr.Event{stored.ID: stored}}
			s, r := newScopedPermServer(t, store, map[string]string{"stored": "blocked: muted", "denied": "blocked: muted"})

			out := s.IngestEvents(ctx, store, []*nostr.Event{stored, denied, fresh})
			if out.Aborted {
				t.Fatalf("want per-event results, got abort %+v", out)
			}
			want := []IngestResult{
				{EventID: stored.ID, OK: true, Reason: "duplicate: event already exists"},
				{EventID: denied.ID, OK: false, Reason: "blocked: muted"},
				{EventID: fresh.ID, OK: true},
			}
			if len(out.Results) != len(want) {
				t.Fatalf("results = %+v", out.Results)
			}
			for i := range want {
				if out.Results[i] != want[i] {
					t.Errorf("result[%d] = %+v, want %+v", i, out.Results[i], want[i])
				}
			}
			if n := atomic.LoadInt32(&r.calls); n != 2 {
				t.Errorf("checker calls = %d, want 2 (not for the stored event)", n)
			}
			if n := atomic.LoadInt32(&store.saveCalls); n != 1 {
				t.Errorf("saves = %d, want 1 (only the new allowed event)", n)
			}
			if n := atomic.LoadInt32(&r.broadcasts); n != 1 {
				t.Errorf("broadcasts = %d, want 1 (only the new allowed event)", n)
			}
		})
	}
}

// Batch of stored events only: nothing is written, nothing broadcast.
func TestIngestEventsOnlyStored(t *testing.T) {
	sk := nostr.GeneratePrivateKey()
	a := signedEvent(t, sk, 4001, "a")
	b := signedEvent(t, sk, 4001, "b")
	store := &storedStore{stored: map[string]*nostr.Event{a.ID: a, b.ID: b}}
	s, r := newScopedPermServer(t, store, nil)

	out := s.IngestEvents(context.Background(), store, []*nostr.Event{a, b})
	if out.Aborted || len(out.Results) != 2 {
		t.Fatalf("outcome = %+v", out)
	}
	for i, ev := range []*nostr.Event{a, b} {
		if got := out.Results[i]; got.EventID != ev.ID || !got.OK || got.Reason != "duplicate: event already exists" {
			t.Errorf("result[%d] = %+v", i, got)
		}
	}
	if n := atomic.LoadInt32(&store.saveCalls); n != 0 {
		t.Errorf("saves = %d, want 0", n)
	}
	if n := atomic.LoadInt32(&r.broadcasts); n != 0 {
		t.Errorf("broadcasts = %d, want 0", n)
	}
	if n := atomic.LoadInt32(&r.calls); n != 0 {
		t.Errorf("checker calls = %d, want 0", n)
	}
}

// Postgres path: the lookup is one query by id; the stored event stays out
// of the transaction, the new one is written in it.
func TestIngestEventsStoredAnsweredAsDuplicateInTx(t *testing.T) {
	db, mock, err := sqlmock.New()
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	sk := nostr.GeneratePrivateKey()
	a := signedEvent(t, sk, 4001, "a")
	b := signedEvent(t, sk, 4001, "b")
	cols := []string{"id", "pubkey", "created_at", "kind", "tags", "content", "sig"}
	mock.ExpectQuery("SELECT .* FROM event").WithArgs(a.ID, 1).
		WillReturnRows(sqlmock.NewRows(cols).AddRow(a.ID, a.PubKey, int64(a.CreatedAt), a.Kind, []byte("[]"), a.Content, a.Sig))
	mock.ExpectQuery("SELECT .* FROM event").WithArgs(b.ID, 1).WillReturnRows(sqlmock.NewRows(cols))
	mock.ExpectBegin()
	mock.ExpectCommit()

	pg := &postgresql.PostgresBackend{}
	pg.DB = sqlx.NewDb(db, "sqlmock")
	pg.SetDefaultLimits()
	fake := &fakeStore{}
	s, r := newScopedPermServer(t, fake, map[string]string{"a": "blocked: muted"})

	out := s.IngestEvents(context.Background(), pg, []*nostr.Event{a, b})
	if out.Aborted || len(out.Results) != 2 {
		t.Fatalf("outcome = %+v", out)
	}
	if got := out.Results[0]; got.EventID != a.ID || !got.OK || got.Reason != "duplicate: event already exists" {
		t.Errorf("result[0] = %+v", got)
	}
	if got := out.Results[1]; got.EventID != b.ID || !got.OK {
		t.Errorf("result[1] = %+v", got)
	}
	if n := atomic.LoadInt32(&r.calls); n != 1 {
		t.Errorf("checker calls = %d, want 1 (only the new event)", n)
	}
	if n := atomic.LoadInt32(&fake.saveCalls); n != 1 {
		t.Errorf("saves = %d, want 1 (only the new event)", n)
	}
	if n := atomic.LoadInt32(&r.broadcasts); n != 1 {
		t.Errorf("broadcasts = %d, want 1 (only the new event)", n)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Error(err)
	}
}

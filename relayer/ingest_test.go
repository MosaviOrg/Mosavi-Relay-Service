package relayer

import (
	"context"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/DATA-DOG/go-sqlmock"
	"github.com/MosaviOrg/Mosavi-Eventstore"
	"github.com/MosaviOrg/Mosavi-Eventstore/postgresql"
	"github.com/jmoiron/sqlx"
	"github.com/nbd-wtf/go-nostr"
)

// ---- test doubles ----

type fakeStore struct {
	saveErr   error
	saveCalls int32
}

func (f *fakeStore) Init() error { return nil }
func (f *fakeStore) Close()      {}
func (f *fakeStore) QueryEvents(ctx context.Context, filter nostr.Filter) (chan *nostr.Event, error) {
	ch := make(chan *nostr.Event)
	close(ch)
	return ch, nil
}
func (f *fakeStore) DeleteEvent(ctx context.Context, evt *nostr.Event) error { return nil }
func (f *fakeStore) SaveEvent(ctx context.Context, evt *nostr.Event) error {
	atomic.AddInt32(&f.saveCalls, 1)
	return f.saveErr
}
func (f *fakeStore) SaveEvents(ctx context.Context, evts []*nostr.Event) error {
	atomic.AddInt32(&f.saveCalls, int32(len(evts)))
	return f.saveErr
}
func (f *fakeStore) ReplaceEvent(ctx context.Context, evt *nostr.Event) error { return nil }

type testRelay struct {
	store      eventstore.Store
	broadcasts int32
	rejectWhy  string
}

func (r *testRelay) Name() string { return "ingest-test" }
func (r *testRelay) Init() error  { return nil }
func (r *testRelay) AcceptEvent(ctx context.Context, evt *nostr.Event) (bool, string) {
	if r.rejectWhy != "" {
		return false, r.rejectWhy
	}
	return true, ""
}
func (r *testRelay) Storage(ctx context.Context) eventstore.Store       { return r.store }
func (r *testRelay) ReaderStorage(ctx context.Context) eventstore.Store { return nil }
func (r *testRelay) BroadcastEvent(evt *nostr.Event)                    { atomic.AddInt32(&r.broadcasts, 1) }

func newTestServer(t *testing.T, store eventstore.Store) (*Server, *testRelay) {
	t.Helper()
	r := &testRelay{store: store}
	s, err := NewServer(r)
	if err != nil {
		t.Fatal(err)
	}
	return s, r
}

func signedEvent(t *testing.T, sk string, kind int, content string) *nostr.Event {
	t.Helper()
	ev := &nostr.Event{Kind: kind, CreatedAt: 1760000000, Content: content, Tags: nostr.Tags{}}
	if err := ev.Sign(sk); err != nil {
		t.Fatal(err)
	}
	return ev
}

// ---- IngestEvent ----

func TestIngestEventNormal(t *testing.T) {
	store := &fakeStore{}
	s, r := newTestServer(t, store)
	ev := signedEvent(t, nostr.GeneratePrivateKey(), 1, "ingest-normal")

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

// Duplicates reply ok:true with the duplicate reason AND are still broadcast:
// re-broadcast is the compensation path for commit-ok + XADD-fail + client
// retry and must not be dropped.
func TestIngestEventDuplicateStillBroadcasts(t *testing.T) {
	store := &fakeStore{saveErr: eventstore.ErrDupEvent}
	s, r := newTestServer(t, store)
	ev := signedEvent(t, nostr.GeneratePrivateKey(), 1, "ingest-dup")

	ok, reason := s.IngestEvent(context.Background(), store, ev)
	if !ok {
		t.Fatalf("duplicate must stay ok:true, got (%v, %q)", ok, reason)
	}
	if reason != "duplicate: event already exists" {
		t.Errorf("reason = %q, want duplicate reason", reason)
	}
	if n := atomic.LoadInt32(&r.broadcasts); n != 1 {
		t.Errorf("broadcasts = %d, want 1 (re-broadcast kept)", n)
	}
}

func TestIngestEventBadID(t *testing.T) {
	store := &fakeStore{}
	s, _ := newTestServer(t, store)
	ev := signedEvent(t, nostr.GeneratePrivateKey(), 1, "ingest-bad-id")
	ev.ID = strings.Repeat("d", 64)

	ok, reason := s.IngestEvent(context.Background(), store, ev)
	if ok || reason != "invalid: event id is computed incorrectly" {
		t.Errorf("IngestEvent = (%v, %q)", ok, reason)
	}
	if n := atomic.LoadInt32(&store.saveCalls); n != 0 {
		t.Errorf("saves = %d, want 0", n)
	}
}

func TestIngestEventBadSignature(t *testing.T) {
	store := &fakeStore{}
	s, _ := newTestServer(t, store)
	ev := signedEvent(t, nostr.GeneratePrivateKey(), 1, "ingest-bad-sig")
	ev.Content = "tampered"
	// Recompute the id so only the signature is wrong.
	ev.ID = ev.GetID()

	ok, reason := s.IngestEvent(context.Background(), store, ev)
	if ok || reason != "invalid: signature is invalid" {
		t.Errorf("IngestEvent = (%v, %q)", ok, reason)
	}
}

// Commit failure must surface as a failure AFTER the transaction attempted to
// commit — the caller replies only after durability is decided (current ws
// doEvent sends OK true before commit; IngestEvent fixes that).
func TestIngestEventCommitFailure(t *testing.T) {
	// Only Begin/Commit hit the mock: the save itself goes through
	// relay.Storage (the fake store), so no query expectations are needed.
	db, mock, err := sqlmock.New()
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	mock.ExpectBegin()
	mock.ExpectCommit().WillReturnError(context.DeadlineExceeded)

	// The tx comes from the postgres-typed store param; the actual save goes
	// through relay.Storage (the fake), mirroring production wiring where both
	// are the same backend.
	pg := &postgresql.PostgresBackend{}
	pg.DB = sqlx.NewDb(db, "sqlmock")
	fake := &fakeStore{}
	r := &testRelay{store: fake}
	s, err := NewServer(r)
	if err != nil {
		t.Fatal(err)
	}
	ev := signedEvent(t, nostr.GeneratePrivateKey(), 1, "ingest-commit-fail")

	ok, reason := s.IngestEvent(context.Background(), pg, ev)
	if ok || reason != "error: failed to commit" {
		t.Errorf("IngestEvent = (%v, %q), want (false, error: failed to commit)", ok, reason)
	}
	if n := atomic.LoadInt32(&r.broadcasts); n != 0 {
		t.Errorf("broadcasts = %d, want 0 (failed commit must not broadcast)", n)
	}
}

// ---- IngestEvents ----

func TestIngestEventsAbortForm(t *testing.T) {
	store := &fakeStore{}
	s, _ := newTestServer(t, store)
	sk := nostr.GeneratePrivateKey()
	good := signedEvent(t, sk, 1, "batch-good")
	bad := signedEvent(t, sk, 1, "batch-bad-sig")
	bad.Content = "tampered"
	bad.ID = bad.GetID()

	out := s.IngestEvents(context.Background(), store, []*nostr.Event{good, bad})
	if !out.Aborted {
		t.Fatalf("want aborted outcome, got %+v", out)
	}
	if len(out.Results) != 0 {
		t.Errorf("abort form must carry no per-event results: %+v", out.Results)
	}
	if out.AbortEventID != bad.ID || out.AbortReason != "invalid signature" {
		t.Errorf("abort fields = (%q, %q)", out.AbortEventID, out.AbortReason)
	}
	if n := atomic.LoadInt32(&store.saveCalls); n != 0 {
		t.Errorf("saves = %d, want 0 (validation aborts before storage)", n)
	}
}

func TestIngestEventsSuccessKeepsPerEventReasons(t *testing.T) {
	store := &fakeStore{}
	s, _ := newTestServer(t, store)
	sk := nostr.GeneratePrivateKey()
	plain := signedEvent(t, sk, 1, "batch-plain")
	mgmt := signedEvent(t, sk, 3046, "batch-mgmt")

	out := s.IngestEvents(context.Background(), store, []*nostr.Event{plain, mgmt})
	if out.Aborted {
		t.Fatalf("want success outcome, got abort: %+v", out)
	}
	if len(out.Results) != 2 {
		t.Fatalf("results = %d, want 2", len(out.Results))
	}
	if out.Results[0].EventID != plain.ID || !out.Results[0].OK || out.Results[0].Reason != "" {
		t.Errorf("plain result = %+v", out.Results[0])
	}
	if out.Results[1].EventID != mgmt.ID || !out.Results[1].OK ||
		!strings.HasPrefix(out.Results[1].Reason, "group management skipped:") {
		t.Errorf("mgmt result = %+v", out.Results[1])
	}
}

func TestIngestEventsRejectedByRelay(t *testing.T) {
	store := &fakeStore{}
	r := &testRelay{store: store, rejectWhy: "blocked: spam"}
	s, err := NewServer(r)
	if err != nil {
		t.Fatal(err)
	}
	ev := signedEvent(t, nostr.GeneratePrivateKey(), 1, "batch-rejected")

	out := s.IngestEvents(context.Background(), store, []*nostr.Event{ev})
	if !out.Aborted || out.AbortEventID != ev.ID || out.AbortReason != "rejected by relay: blocked: spam" {
		t.Errorf("outcome = %+v", out)
	}
}

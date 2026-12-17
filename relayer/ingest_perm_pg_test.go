package relayer

import (
	"context"
	"os"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/MosaviOrg/Mosavi-Eventstore/postgresql"
	"github.com/nbd-wtf/go-nostr"
)

// End to end on PostgreSQL: a channel message that is already stored is
// answered OK true with the duplicate reason on a resend (single EVENT and
// EVENTS batch) although its sender is refused now, without asking the
// checker and without being written or broadcast again; a new event of the
// same sender is still refused.
//
// Needs a scratch PostgreSQL database: RELAY_TEST_POSTGRES_URL (see
// group_latest_pg_test.go). The test only deletes the events it wrote.
// Skipped when the variable is unset.
func TestIngestStoredAnsweredAsDuplicateOnPostgres(t *testing.T) {
	url := os.Getenv("RELAY_TEST_POSTGRES_URL")
	if url == "" {
		t.Skip("RELAY_TEST_POSTGRES_URL not set")
	}
	pg := &postgresql.PostgresBackend{DatabaseURL: url}
	if err := pg.Init(); err != nil {
		t.Fatalf("store init: %v", err)
	}
	t.Cleanup(pg.Close)

	s, r := newScopedPermServer(t, pg, map[string]string{})
	ctx := context.Background()
	nonce := strconv.FormatInt(time.Now().UnixNano(), 36)
	sk := nostr.GeneratePrivateKey()
	single := signedEvent(t, sk, 4001, "pg-single-"+nonce)
	batched := signedEvent(t, sk, 4001, "pg-batch-"+nonce)
	fresh := signedEvent(t, sk, 4001, "pg-fresh-"+nonce)
	t.Cleanup(func() {
		for _, ev := range []*nostr.Event{single, batched, fresh} {
			pg.DB.Exec(`DELETE FROM event WHERE id = $1`, ev.ID)
		}
	})

	// first send: allowed and stored
	if ok, reason := s.IngestEvent(ctx, pg, single); !ok {
		t.Fatalf("first send: (%v, %q)", ok, reason)
	}
	if out := s.IngestEvents(ctx, pg, []*nostr.Event{batched}); out.Aborted || len(out.Results) != 1 || !out.Results[0].OK {
		t.Fatalf("first batch: %+v", out)
	}

	// the sender is refused from now on
	for _, ev := range []*nostr.Event{single, batched, fresh} {
		r.deny[ev.Content] = "blocked: muted"
	}
	before := atomic.LoadInt32(&r.calls)
	broadcastsBefore := atomic.LoadInt32(&r.broadcasts)

	if ok, reason := s.IngestEvent(ctx, pg, single); !ok || reason != "duplicate: event already exists" {
		t.Fatalf("resend: (%v, %q), want (true, duplicate)", ok, reason)
	}
	out := s.IngestEvents(ctx, pg, []*nostr.Event{batched, fresh})
	if out.Aborted || len(out.Results) != 2 {
		t.Fatalf("resend batch: %+v", out)
	}
	if got := out.Results[0]; got.EventID != batched.ID || !got.OK || got.Reason != "duplicate: event already exists" {
		t.Errorf("stored event in batch: %+v", got)
	}
	if got := out.Results[1]; got.EventID != fresh.ID || got.OK || got.Reason != "blocked: muted" {
		t.Errorf("new event in batch: %+v", got)
	}
	if n := atomic.LoadInt32(&r.calls) - before; n != 1 {
		t.Errorf("checker calls after the refusal = %d, want 1 (only the new event)", n)
	}
	if n := atomic.LoadInt32(&r.broadcasts) - broadcastsBefore; n != 0 {
		t.Errorf("broadcasts after the refusal = %d, want 0 (resends are not pushed again)", n)
	}

	var stored int
	if err := pg.DB.Get(&stored, `SELECT count(*) FROM event WHERE id IN ($1, $2, $3)`, single.ID, batched.ID, fresh.ID); err != nil {
		t.Fatal(err)
	}
	if stored != 2 {
		t.Errorf("stored rows = %d, want 2 (one copy each, the refused event not stored)", stored)
	}
}

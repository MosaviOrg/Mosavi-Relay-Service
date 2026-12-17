package relayer

import (
	"context"
	"slices"
	"testing"

	"github.com/MosaviOrg/Mosavi-Eventstore"
	"github.com/jmoiron/sqlx"
	"github.com/nbd-wtf/go-nostr"
)

// plainRelay is a minimal Relay without ScopeInvalidator.
type plainRelay struct{}

func (plainRelay) Name() string                                             { return "scope-inval-test" }
func (plainRelay) Init() error                                              { return nil }
func (plainRelay) AcceptEvent(context.Context, *nostr.Event) (bool, string) { return true, "" }
func (plainRelay) Storage(context.Context) eventstore.Store                 { return nil }
func (plainRelay) ReaderStorage(context.Context) eventstore.Store           { return nil }

type scopeInvRelay struct {
	plainRelay
	enabled bool
	calls   [][2][]string
}

func (r *scopeInvRelay) ScopeInvalidationEnabled() bool { return r.enabled }
func (r *scopeInvRelay) InvalidateScope(_ context.Context, pubkeys, values []string) {
	r.calls = append(r.calls, [2][]string{pubkeys, values})
}

func TestScopeInvalidationFlushedOnlyAfterCommit(t *testing.T) {
	r := &scopeInvRelay{enabled: true}
	tx := &sqlx.Tx{}
	ctx := eventstore.WithTx(context.Background(), tx)
	queueScopeInvalidation(ctx, r, []string{"pk"}, []string{"g"})
	if len(r.calls) != 0 {
		t.Fatal("invalidated before commit")
	}
	flushPostCommitBroadcast(tx, r)
	if len(r.calls) != 1 || !slices.Equal(r.calls[0][0], []string{"pk"}) || !slices.Equal(r.calls[0][1], []string{"g"}) {
		t.Fatalf("calls = %v", r.calls)
	}

	// rollback: discarded
	tx2 := &sqlx.Tx{}
	queueScopeInvalidation(eventstore.WithTx(context.Background(), tx2), r, []string{"pk2"}, nil)
	discardPostCommitBroadcast(tx2)
	flushPostCommitBroadcast(tx2, r)
	if len(r.calls) != 1 {
		t.Fatalf("rolled back invalidation was applied: %v", r.calls)
	}
}

func TestScopeInvalidationOffQueuesNothing(t *testing.T) {
	r := &scopeInvRelay{enabled: false}
	tx := &sqlx.Tx{}
	queueScopeInvalidation(eventstore.WithTx(context.Background(), tx), r, []string{"pk"}, []string{"g"})
	postCommitMu.Lock()
	n := len(postCommitScope)
	postCommitMu.Unlock()
	if n != 0 {
		t.Fatal("queued with invalidation off")
	}
	flushPostCommitBroadcast(tx, r)
	if len(r.calls) != 0 {
		t.Fatal("invalidated with the switch off")
	}
	// a relay without the interface is ignored
	queueScopeInvalidation(eventstore.WithTx(context.Background(), tx), plainRelay{}, []string{"pk"}, nil)
}

func TestMemberPubkeys(t *testing.T) {
	got := memberPubkeys([][]string{{"a", "x"}, {}, {"", "y"}, {"b"}})
	if !slices.Equal(got, []string{"a", "b"}) {
		t.Fatalf("got %v", got)
	}
}

package relayer

import (
	"context"
	"sync"

	"github.com/MosaviOrg/Mosavi-Eventstore"
	"github.com/jmoiron/sqlx"
	"github.com/nbd-wtf/go-nostr"
)

func BroadcastEvent(evt *nostr.Event) {
	notifyListeners(evt)
}

// post-commit broadcast queue keyed by transaction pointer
var (
	postCommitMu     sync.Mutex
	postCommitQueues = make(map[*sqlx.Tx][]*nostr.Event)
	// scope invalidations queued by group management handlers; flushed and
	// discarded together with the broadcast queue
	postCommitScope = make(map[*sqlx.Tx][]scopeInvalidation)
)

type scopeInvalidation struct {
	pubkeys []string
	values  []string
}

// queueScopeInvalidation records that the scope of pubkeys / of the members of
// values changes when the transaction in ctx commits. It does nothing unless
// the relay implements ScopeInvalidator with invalidation enabled. Without a
// transaction the invalidation is applied at once.
func queueScopeInvalidation(ctx context.Context, relay Relay, pubkeys, values []string) {
	inv, ok := relay.(ScopeInvalidator)
	if !ok || !inv.ScopeInvalidationEnabled() || (len(pubkeys) == 0 && len(values) == 0) {
		return
	}
	tx, ok := eventstore.TxFrom(ctx)
	if !ok || tx == nil {
		inv.InvalidateScope(ctx, pubkeys, values)
		return
	}
	postCommitMu.Lock()
	postCommitScope[tx] = append(postCommitScope[tx], scopeInvalidation{pubkeys: pubkeys, values: values})
	postCommitMu.Unlock()
}

// queuePostCommitBroadcast enqueues an event for broadcasting after the current transaction commits.
// Returns true if the event was queued (i.e., a transaction exists in context), false otherwise.
func queuePostCommitBroadcast(ctx context.Context, evt *nostr.Event) bool {
	if evt == nil {
		return false
	}
	if tx, ok := eventstore.TxFrom(ctx); ok && tx != nil {
		postCommitMu.Lock()
		postCommitQueues[tx] = append(postCommitQueues[tx], evt)
		postCommitMu.Unlock()
		return true
	}
	return false
}

// flushPostCommitBroadcast flushes queued events for a committed transaction
func flushPostCommitBroadcast(tx *sqlx.Tx, relay Relay) {
	if tx == nil {
		return
	}
	postCommitMu.Lock()
	events := postCommitQueues[tx]
	delete(postCommitQueues, tx)
	scopes := postCommitScope[tx]
	delete(postCommitScope, tx)
	postCommitMu.Unlock()
	if inv, ok := relay.(ScopeInvalidator); ok {
		for _, sc := range scopes {
			inv.InvalidateScope(context.Background(), sc.pubkeys, sc.values)
		}
	}
	for _, evt := range events {
		notifyListeners(evt)
		if b, ok := relay.(EventBroadcaster); ok && evt != nil {
			b.BroadcastEvent(evt)
		}
	}
}

// discardPostCommitBroadcast drops any queued events for a transaction without broadcasting
func discardPostCommitBroadcast(tx *sqlx.Tx) {
	if tx == nil {
		return
	}
	postCommitMu.Lock()
	delete(postCommitQueues, tx)
	delete(postCommitScope, tx)
	postCommitMu.Unlock()
}

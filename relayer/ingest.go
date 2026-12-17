package relayer

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/MosaviOrg/Mosavi-Eventstore"
	"github.com/MosaviOrg/Mosavi-Eventstore/postgresql"
	"github.com/MosaviOrg/Mosavi-Relay-Service/relayer/v2/internal/logmask"
	"github.com/nbd-wtf/go-nostr"
)

// IngestResult is the per-event outcome of a successful batch ingest.
type IngestResult struct {
	EventID string
	OK      bool
	Reason  string
}

// BatchOutcome mirrors doEvents' two reply shapes. Aborted=true means the
// batch stopped at the first invalid event: Results is empty and callers
// reply a single failure for AbortEventID/AbortReason. Aborted=false means
// Results correspond one-to-one with the submitted events.
type BatchOutcome struct {
	Results      []IngestResult
	Aborted      bool
	AbortEventID string
	AbortReason  string
}

// IngestEvent is the websocket-free core of single-EVENT handling:
// validation, transaction, side effects (disappearing messages, group
// management, NIP-09 deletion) and broadcast are all preserved from doEvent,
// with one deliberate change — the result is produced only AFTER the
// transaction committed, so callers can no longer acknowledge an event that
// was never durably stored.
func (s *Server) IngestEvent(ctx context.Context, store eventstore.Store, evt *nostr.Event) (bool, string) {
	hash := sha256.Sum256(evt.Serialize())
	if id := hex.EncodeToString(hash[:]); id != evt.ID {
		return false, "invalid: event id is computed incorrectly"
	}
	if ok, err := evt.CheckSignature(); err != nil {
		return false, "error: failed to verify signature"
	} else if !ok {
		return false, "invalid: signature is invalid"
	}
	if checker, ok := s.relay.(EventPermissionChecker); ok {
		if s.storedBeforeCheck(ctx, checker, store, evt) {
			// same precedence as AddEvent: a refusal by the relay's own
			// rules (blocklist, ...) wins over the duplicate answer
			if accept, msg := s.relay.AcceptEvent(ctx, evt); !accept {
				if msg == "" {
					msg = "blocked: event blocked by relay"
				}
				return false, msg
			}
			return true, storedDuplicateReason
		}
		if allowed, reason := checker.CheckEventPermission(ctx, evt); !allowed {
			return false, reason
		}
	}

	if postgresBackend, ok := store.(*postgresql.PostgresBackend); ok {
		return s.ingestInTx(ctx, postgresBackend, store, evt)
	}
	return s.ingestFallback(ctx, store, evt)
}

// storedLookupTimeout bounds the lookup of an event id made before a
// permission check. A slower answer counts as "not stored": the permission
// check then runs as it always did.
const storedLookupTimeout = 200 * time.Millisecond

// storedLookupLimiter rate-limits the WARN line of a failed lookup (one per
// 10 s during a database outage, with the number held back).
var storedLookupLimiter = logLimiter{every: 10 * time.Second}

// storedDuplicateReason is the answer to an event that is already stored:
// the store's own duplicate message.
var storedDuplicateReason = eventstore.ErrDupEvent.Error()

// storedBeforeCheck reports whether evt is already stored and must be
// answered right away as a duplicate (OK true, storedDuplicateReason):
// without the permission check, and without being written, broadcast or
// handled again (no group management, deletion or other side effect). A
// resend of a message that others already received (for example a client
// retry after a lost OK) is then not refused because its author lost the
// permission since or the permission service is unavailable, and it does
// not ask that service again; and nobody can make the relay push a stored
// message out again by resending it. Only events the checker scopes in
// (EventPermissionScope) are looked up; without that interface nothing is
// looked up and every event is checked as before.
func (s *Server) storedBeforeCheck(ctx context.Context, checker EventPermissionChecker, store eventstore.Store, evt *nostr.Event) bool {
	scope, ok := checker.(EventPermissionScope)
	if !ok || !scope.PermissionCheckApplies(evt) {
		return false
	}
	if !s.eventAlreadyStored(ctx, store, evt.ID) {
		return false
	}
	s.logger().DebugContext(ctx, "event already stored: answered as a duplicate, not checked or written again",
		"event_id", evt.ID, "kind", evt.Kind)
	return true
}

// eventAlreadyStored reports whether store already holds an event with this
// id. A failed or slow lookup counts as not stored.
func (s *Server) eventAlreadyStored(ctx context.Context, store eventstore.Store, id string) bool {
	if store == nil || id == "" {
		return false
	}
	lctx, cancel := context.WithTimeout(ctx, storedLookupTimeout)
	defer cancel()

	ch, err := store.QueryEvents(lctx, nostr.Filter{IDs: []string{id}, Limit: 1})
	if err != nil {
		s.logStoredLookupFailure(ctx, id, err)
		return false
	}
	select {
	case got, ok := <-ch:
		return ok && got != nil && got.ID == id
	case <-lctx.Done():
		s.logStoredLookupFailure(ctx, id, lctx.Err())
		return false
	}
}

// logStoredLookupFailure logs a lookup that did not answer: the client went
// away is DEBUG; a timeout or a store error is WARN (the permission check
// runs instead, so nothing is lost), rate-limited.
func (s *Server) logStoredLookupFailure(ctx context.Context, id string, err error) {
	level := slog.LevelWarn
	if errors.Is(err, context.Canceled) || errors.Is(ctx.Err(), context.Canceled) {
		level = slog.LevelDebug
	}
	attrs := []any{"event_id", id, "error", errText(err)}
	if level == slog.LevelWarn {
		ok, suppressed := storedLookupLimiter.allow(time.Now())
		if !ok {
			return
		}
		attrs = append(attrs, "suppressed", suppressed)
	}
	s.logger().Log(ctx, level, "stored-event lookup before the permission check failed; checking permission", attrs...)
}

func (s *Server) ingestInTx(ctx context.Context, pg *postgresql.PostgresBackend, store eventstore.Store, evt *nostr.Event) (bool, string) {
	advancedDeleter, _ := store.(AdvancedDeleter)

	tx, err := pg.DB.BeginTxx(ctx, nil)
	if err != nil {
		s.logger().Log(ctx, ctxErrLevel(err, slog.LevelError), "ingest: begin transaction failed",
			"event_id", evt.ID, "kind", evt.Kind, "error", errText(err))
		return false, "failed to begin transaction"
	}
	committed := false
	defer func() {
		if !committed {
			tx.Rollback()
			discardPostCommitBroadcast(tx)
		}
	}()

	ctxWithTx := eventstore.WithTx(ctx, tx)
	okReason := ""

	ok, reason := AddEvent(ctxWithTx, s.relay, evt)
	if !ok {
		// refusals are client errors; a store fault was logged by AddEvent
		s.logger().DebugContext(ctx, "event refused", "event_id", evt.ID, "kind", evt.Kind, "reason", reason)
		return false, reason
	}
	// AddEvent may return a non-fatal informational reason (e.g. duplicate).
	okReason = reason

	if isDisappearingMessage(*evt) {
		if err := s.handleDisappearingMessage(ctxWithTx, *evt); err != nil {
			s.logger().Log(ctx, errLevel(err, slog.LevelDebug), "disappearing message not handled",
				"event_id", evt.ID, "error", errText(err))
			return false, "failed to handle disappearing message"
		}
	} else if evt.Kind == 3046 || evt.Kind == 3047 || evt.Kind == 20041 || evt.Kind == 20042 || evt.Kind == 39304 {
		if err := s.handleGroupManagementEventInline(ctxWithTx, evt); err != nil {
			if isNonFatalGroupMgmtErr(err) {
				okReason = appendReason(okReason, "group management skipped: "+err.Error())
			} else {
				s.logGroupMgmtError(ctx, evt, err)
				return false, "failed to handle group management"
			}
		}
	} else if evt.Kind == 5 {
		if ok, reason := s.deleteTargets(ctxWithTx, store, advancedDeleter, evt); !ok {
			return false, reason
		}
	}

	if commitErr := tx.Commit(); commitErr != nil {
		s.logger().Log(ctx, ctxErrLevel(commitErr, slog.LevelError), "ingest: commit failed",
			"event_id", evt.ID, "kind", evt.Kind, "error", errText(commitErr))
		discardPostCommitBroadcast(tx)
		committed = true // the defer must not rollback/discard again
		return false, "error: failed to commit"
	}
	committed = true
	flushPostCommitBroadcast(tx, s.relay)
	return true, okReason
}

func (s *Server) ingestFallback(ctx context.Context, store eventstore.Store, evt *nostr.Event) (bool, string) {
	advancedDeleter, _ := store.(AdvancedDeleter)

	if isDisappearingMessage(*evt) {
		if err := s.handleDisappearingMessage(ctx, *evt); err != nil {
			s.logger().Log(ctx, errLevel(err, slog.LevelDebug), "disappearing message not handled",
				"event_id", evt.ID, "error", errText(err))
		} else {
			s.logger().DebugContext(ctx, "disappearing message processed", "event_id", evt.ID)
		}
	} else if evt.Kind == 5 {
		if ok, reason := s.deleteTargets(ctx, store, advancedDeleter, evt); !ok {
			return false, reason
		}
	}

	ok, reason := AddEvent(ctx, s.relay, evt)
	if ok && (evt.Kind == 3046 || evt.Kind == 3047 || evt.Kind == 20041 || evt.Kind == 20042 || evt.Kind == 39304) {
		reason = appendReason(reason, "group management skipped: unsupported backend")
	}
	return ok, reason
}

// deleteTargets replicates doEvent's NIP-09 deletion block.
func (s *Server) deleteTargets(ctx context.Context, store eventstore.Store, advancedDeleter AdvancedDeleter, evt *nostr.Event) (bool, string) {
	for _, tag := range evt.Tags {
		if len(tag) < 2 || tag[0] != "e" {
			continue
		}
		timeoutCtx, cancel := context.WithTimeout(ctx, time.Millisecond*200)

		res, err := s.relay.Storage(timeoutCtx).QueryEvents(timeoutCtx, nostr.Filter{IDs: []string{tag[1]}})
		if err != nil {
			cancel()
			s.logger().Log(ctx, ctxErrLevel(err, slog.LevelError), "deletion: target lookup failed",
				"event_id", evt.ID, "error", errText(err))
			return false, "failed to query for target event"
		}

		var target *nostr.Event
		exists := false
		select {
		case target, exists = <-res:
		case <-timeoutCtx.Done():
		}
		if !exists {
			// Missing from the database, or the lookup took too long: give up
			// on this tag, same as the original handler.
			cancel()
			continue
		}

		if target.PubKey != evt.PubKey {
			cancel()
			return false, "insufficient permissions"
		}

		if advancedDeleter != nil {
			advancedDeleter.BeforeDelete(ctx, tag[1], evt.PubKey)
		}
		if err := store.DeleteEvent(ctx, target); err != nil {
			cancel()
			s.logger().Log(ctx, ctxErrLevel(err, slog.LevelError), "deletion: delete failed",
				"event_id", evt.ID, "target_id", target.ID, "error", errText(err))
			return false, fmt.Sprintf("error: %s", err.Error())
		}
		if advancedDeleter != nil {
			advancedDeleter.AfterDelete(tag[1], evt.PubKey)
		}
		cancel()
	}
	return true, ""
}

// IngestEvents is the websocket-free core of EVENTS batch handling,
// mirroring doEvents' semantics including the abort shape. Like doEvents it
// commits before producing results.
func (s *Server) IngestEvents(ctx context.Context, store eventstore.Store, evts []*nostr.Event) BatchOutcome {
	abort := func(eventID, reason string) BatchOutcome {
		return BatchOutcome{Aborted: true, AbortEventID: eventID, AbortReason: reason}
	}

	// every event of a batch is verified and written in one transaction:
	// bound the batch before any of that work
	if max := s.Limits().MaxBatchEvents; len(evts) > max {
		return abort("", reasonTooManyEvents(len(evts), max))
	}

	checker, _ := s.relay.(EventPermissionChecker)
	// answered[i] is the reply of an event that is answered without being
	// written: already stored (OK true, the duplicate reason) or refused by
	// the permission checker (OK false, its reason). Such an event is left
	// out of the batch write and its side effects. Stays nil unless one of
	// those happens, so other batches run exactly the original code path.
	var answered map[int]IngestResult

	var disappearingEvents []nostr.Event
	var groupManagementEvents []nostr.Event
	for i, evt := range evts {
		hash := sha256.Sum256(evt.Serialize())
		computedID := hex.EncodeToString(hash[:])
		if computedID != evt.ID {
			return abort("", fmt.Sprintf("invalid event id for %s, computed=%s", evt.ID, computedID))
		}
		sigOK, err := evt.CheckSignature()
		if err != nil {
			return abort(evt.ID, "failed to verify signature: "+err.Error())
		} else if !sigOK {
			return abort(evt.ID, "invalid signature")
		}
		accept, why := s.relay.AcceptEvent(ctx, evt)
		if !accept {
			return abort(evt.ID, "rejected by relay: "+why)
		}
		if checker != nil {
			var res *IngestResult
			if s.storedBeforeCheck(ctx, checker, store, evt) {
				res = &IngestResult{EventID: evt.ID, OK: true, Reason: storedDuplicateReason}
			} else if allowed, reason := checker.CheckEventPermission(ctx, evt); !allowed {
				res = &IngestResult{EventID: evt.ID, OK: false, Reason: reason}
			}
			if res != nil {
				if answered == nil {
					answered = map[int]IngestResult{}
				}
				answered[i] = *res
				continue
			}
		}
		if isDisappearingMessage(*evt) {
			disappearingEvents = append(disappearingEvents, *evt)
		}
		if evt.Kind == 3046 || evt.Kind == 3047 || evt.Kind == 20041 || evt.Kind == 20042 || evt.Kind == 39304 {
			groupManagementEvents = append(groupManagementEvents, *evt)
		}
	}

	if answered != nil {
		return s.ingestBatchWithAnswered(ctx, store, evts, answered, disappearingEvents, groupManagementEvents)
	}

	events := make([]nostr.Event, len(evts))
	for i, evt := range evts {
		events[i] = *evt
	}

	if postgresBackend, ok := store.(*postgresql.PostgresBackend); ok {
		return s.ingestBatchInTx(ctx, postgresBackend, events, disappearingEvents, groupManagementEvents)
	}
	return s.ingestBatchFallback(ctx, events, disappearingEvents, groupManagementEvents)
}

// ingestBatchWithAnswered writes the events that were not answered already
// (not stored before, allowed by the permission checker) and merges the
// answered ones back in submission order. An aborted write keeps the abort
// shape (the answered events were not written either).
func (s *Server) ingestBatchWithAnswered(ctx context.Context, store eventstore.Store, evts []*nostr.Event, answered map[int]IngestResult, disappearingEvents, groupManagementEvents []nostr.Event) BatchOutcome {
	events := make([]nostr.Event, 0, len(evts)-len(answered))
	for i, evt := range evts {
		if _, ok := answered[i]; !ok {
			events = append(events, *evt)
		}
	}

	var stored BatchOutcome
	if len(events) > 0 {
		if postgresBackend, ok := store.(*postgresql.PostgresBackend); ok {
			stored = s.ingestBatchInTx(ctx, postgresBackend, events, disappearingEvents, groupManagementEvents)
		} else {
			stored = s.ingestBatchFallback(ctx, events, disappearingEvents, groupManagementEvents)
		}
		if stored.Aborted {
			return stored
		}
	}

	results := make([]IngestResult, 0, len(evts))
	next := 0
	for i := range evts {
		if res, ok := answered[i]; ok {
			results = append(results, res)
			continue
		}
		results = append(results, stored.Results[next])
		next++
	}
	return BatchOutcome{Results: results}
}

func (s *Server) ingestBatchInTx(ctx context.Context, pg *postgresql.PostgresBackend, events, disappearingEvents, groupManagementEvents []nostr.Event) BatchOutcome {
	abort := func(eventID, reason string) BatchOutcome {
		return BatchOutcome{Aborted: true, AbortEventID: eventID, AbortReason: reason}
	}

	tx, err := pg.DB.BeginTxx(ctx, nil)
	if err != nil {
		s.logger().Log(ctx, ctxErrLevel(err, slog.LevelError), "ingest batch: begin transaction failed",
			"events", len(events), "error", errText(err))
		return abort("", "failed to begin transaction")
	}
	committed := false
	defer func() {
		if !committed {
			tx.Rollback()
			discardPostCommitBroadcast(tx)
		}
	}()

	ctxWithTx := eventstore.WithTx(ctx, tx)

	accepted, reason := AddEvents(ctxWithTx, s.relay, events)
	if !accepted {
		// the store failure was logged by AddEvents
		return abort("", fmt.Sprintf("batch failed: %s", reason))
	}

	if len(disappearingEvents) > 0 {
		if err := s.handleDisappearingMessageList(ctxWithTx, disappearingEvents); err != nil {
			s.logger().Log(ctx, ctxErrLevel(err, slog.LevelError), "ingest batch: disappearing messages not stored",
				"events", len(events), "error", errText(err))
			return abort("", "failed to handle disappearing messages")
		}
	}

	okReason := ""
	if len(groupManagementEvents) > 0 {
		// Stable priority order so admin setup (3046) precedes policy/events.
		kindOrder := []int{3046, 3047, 20041, 20042, 39304}
		for _, k := range kindOrder {
			for _, evt := range groupManagementEvents {
				if evt.Kind != k {
					continue
				}
				evt := evt
				if err := s.handleGroupManagementEventInline(ctxWithTx, &evt); err != nil {
					if isNonFatalGroupMgmtErr(err) {
						okReason = appendReason(okReason, "group management skipped: "+err.Error())
						continue
					}
					s.logGroupMgmtError(ctx, &evt, err)
					return abort(evt.ID, "failed to handle group management events")
				}
			}
		}
	}

	if commitErr := tx.Commit(); commitErr != nil {
		s.logger().Log(ctx, ctxErrLevel(commitErr, slog.LevelError), "ingest batch: commit failed",
			"events", len(events), "error", errText(commitErr))
		discardPostCommitBroadcast(tx)
		committed = true
		return abort("", "failed to commit transaction")
	}
	committed = true
	flushPostCommitBroadcast(tx, s.relay)

	results := make([]IngestResult, len(events))
	for i, evt := range events {
		results[i] = IngestResult{EventID: evt.ID, OK: true, Reason: okReason}
	}
	return BatchOutcome{Results: results}
}

func (s *Server) ingestBatchFallback(ctx context.Context, events, disappearingEvents, groupManagementEvents []nostr.Event) BatchOutcome {
	if len(disappearingEvents) > 0 {
		if err := s.handleDisappearingMessageList(ctx, disappearingEvents); err != nil {
			s.logger().Log(ctx, ctxErrLevel(err, slog.LevelError), "ingest batch: disappearing messages not stored",
				"events", len(events), "error", errText(err))
		}
	}

	accepted, reason := AddEvents(ctx, s.relay, events)

	okHint := ""
	if len(groupManagementEvents) > 0 {
		okHint = "group management skipped: unsupported backend"
		if configProvider, ok := s.relay.(interface{ GetGroupManagementConfig() string }); ok {
			if configProvider.GetGroupManagementConfig() == "" {
				okHint += "; missing bot private key"
			}
		}
	}

	if !accepted {
		// Deviation from the legacy non-postgres doEvents (which sent per-event
		// failures AND a trailer): a failed batch is a pure abort outcome, same
		// as the postgres path. Production runs postgres; this branch is
		// dev/test only. The store failure was logged by AddEvents.
		return BatchOutcome{Aborted: true, AbortEventID: "", AbortReason: fmt.Sprintf("batch failed: %s", reason)}
	}
	results := make([]IngestResult, len(events))
	for i, evt := range events {
		if (evt.Kind == 3046 || evt.Kind == 3047 || evt.Kind == 20041 || evt.Kind == 20042 || evt.Kind == 39304) && okHint != "" {
			results[i] = IngestResult{EventID: evt.ID, OK: true, Reason: okHint}
		} else {
			results[i] = IngestResult{EventID: evt.ID, OK: true}
		}
	}
	return BatchOutcome{Results: results}
}

// logGroupMgmtError logs a failed group management event once: refused or
// invalid events (client errors) at INFO, database and internal faults at
// ERROR. The handlers do not log the errors they return.
func (s *Server) logGroupMgmtError(ctx context.Context, evt *nostr.Event, err error) {
	s.logger().Log(ctx, errLevel(err, slog.LevelInfo), "group management event not applied",
		"event_id", evt.ID, "kind", evt.Kind, "pubkey", logmask.Pubkey(evt.PubKey),
		"client_error", isClientError(err), "error", errText(err))
}

// isNonFatalGroupMgmtErr reports the two skip-not-fail group management
// errors (missing bot key / unsupported backend), same set doEvent used.
func isNonFatalGroupMgmtErr(err error) bool {
	return errors.Is(err, errBotKeyNotConfigured) || errors.Is(err, errUnsupportedGroupMgmtBackend)
}

func appendReason(base, extra string) string {
	if base == "" {
		return extra
	}
	return base + "; " + extra
}

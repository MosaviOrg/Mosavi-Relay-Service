package relayer

import (
	"context"
	"errors"
	"fmt"
	"regexp"

	"github.com/MosaviOrg/Mosavi-Eventstore"
	"github.com/nbd-wtf/go-nostr"
)

var nip20prefixmatcher = regexp.MustCompile(`^\w+: `)

// AddEvent has a business rule to add an event to the relayer
func AddEvent(ctx context.Context, relay Relay, evt *nostr.Event) (accepted bool, message string) {
	if evt == nil {
		return false, ""
	}

	store := relay.Storage(ctx)
	wrapper := &eventstore.RelayWrapper{
		Store: store,
	}
	advancedSaver, _ := store.(AdvancedSaver)

	if ok, msg := relay.AcceptEvent(ctx, evt); !ok {
		if msg == "" {
			msg = "blocked: event blocked by relay"
		}
		return false, msg
	}

	// A duplicate save keeps the success path (including broadcast below):
	// re-broadcasting an already-stored event is the compensation path for a
	// client retry after a committed-but-unannounced write. The reason now
	// surfaces to the caller instead of being swallowed by the wrapper.
	dupReason := ""
	if 20000 <= evt.Kind && evt.Kind < 30000 {
		// do not store ephemeral events
	} else {
		if advancedSaver != nil {
			advancedSaver.BeforeSave(ctx, evt)
		}

		// Inlined from eventstore.RelayWrapper.Publish so ErrDupEvent is
		// visible here (the wrapper swallows it); replaceable kinds keep the
		// wrapper's ignore-error semantics.
		if nostr.IsRegularKind(evt.Kind) {
			if saveErr := store.SaveEvent(ctx, evt); saveErr != nil {
				if saveErr == eventstore.ErrDupEvent {
					dupReason = saveErr.Error()
				} else {
					errmsg := saveErr.Error()
					if nip20prefixmatcher.MatchString(errmsg) {
						return false, errmsg
					} else {
						// a store fault: logged once here, where the error is turned into the reply
						logStoreFault(ctx, "event save failed", saveErr, "event_id", evt.ID, "kind", evt.Kind)
						return false, fmt.Sprintf("error: failed to save (%s)", errmsg)
					}
				}
			}
		} else {
			wrapper.Store.ReplaceEvent(ctx, evt)
		}

		if advancedSaver != nil {
			advancedSaver.AfterSave(evt)
		}
	}

	// If within a transaction, queue for post-commit broadcast; else broadcast immediately
	if !queuePostCommitBroadcast(ctx, evt) {
		notifyListeners(evt)
		// propagate to external listeners if supported (e.g., Redis Pub/Sub)
		if b, ok := relay.(EventBroadcaster); ok && evt != nil {
			b.BroadcastEvent(evt)
		}
	}

	return true, dupReason
}

// AddEvents is a helper function to add multiple events to the relayer
// It filters out ephemeral events and calls PublishServal on the RelayWrapper
func AddEvents(ctx context.Context, relay Relay, events []nostr.Event) (accepted bool, message string) {
	if len(events) == 0 {
		return true, "AddEvents: no events to add"
	}

	store := relay.Storage(ctx)
	wrapper := &eventstore.RelayWrapper{
		Store: store,
	}

	var othersEvents []*nostr.Event
	for _, evt := range events {
		if nostr.IsEphemeralKind(evt.Kind) {
			continue
		}
		othersEvents = append(othersEvents, &evt)
	}

	if len(othersEvents) == 0 {
		return true, "AddEvents: no regular events to add"
	}

	if err := wrapper.PublishServal(ctx, othersEvents); err != nil {
		// logged once here, where the error is turned into the reply
		if errors.Is(err, eventstore.ErrDupEvent) {
			packageLogger().WarnContext(ctx, "event batch not saved: duplicate event", "events", len(othersEvents))
		} else {
			logStoreFault(ctx, "event batch save failed", err, "events", len(othersEvents))
		}
		return false, fmt.Sprintf("AddEvents: errors: failed to save events (%s)", err.Error())
	}

	for _, evt := range events {
		e := evt
		if !queuePostCommitBroadcast(ctx, &e) {
			notifyListeners(&e)
			if b, ok := relay.(EventBroadcaster); ok {
				b.BroadcastEvent(&e)
			}
		}
	}

	return true, ""
}

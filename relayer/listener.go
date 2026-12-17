package relayer

import (
	"fmt"
	"sync"
	"sync/atomic"

	"github.com/nbd-wtf/go-nostr"
)

type Listener struct {
	filters nostr.Filters
}

var (
	listeners      = make(map[*WebSocket]map[string]*Listener)
	listenersMutex = sync.Mutex{}

	// Closing gate: marks ws that are closing / closed, to prevent a concurrent REQ from re-adding subscriptions
	closingWS = make(map[*WebSocket]struct{})
)

type removalReason int

const (
	reasonDisconnect removalReason = iota
	reasonWriteFail
)

func GetListeningFilters() nostr.Filters {
	respfilters := make(nostr.Filters, 0, len(listeners)*2)

	listenersMutex.Lock()
	defer listenersMutex.Unlock()

	// here we go through all the existing listeners
	for _, connlisteners := range listeners {
		for _, listener := range connlisteners {
			for _, listenerfilter := range listener.filters {
				for _, respfilter := range respfilters {
					// check if this filter specifically is already added to respfilters
					if nostr.FilterEqual(listenerfilter, respfilter) {
						goto nextconn
					}
				}

				// field not yet present on respfilters, add it
				respfilters = append(respfilters, listenerfilter)

				// continue to the next filter
			nextconn:
				continue
			}
		}
	}

	// respfilters will be a slice with all the distinct filter we currently have active
	return respfilters
}

// canSubscribe reports whether ws may open subscription id: it is already
// open (a REQ with the same id replaces it) or ws has fewer than max open.
func canSubscribe(ws *WebSocket, id string, max int) bool {
	listenersMutex.Lock()
	defer listenersMutex.Unlock()
	subs := listeners[ws]
	if _, open := subs[id]; open {
		return true
	}
	return len(subs) < max
}

// setListener registers (or replaces) subscription id of ws. It returns
// false, registering nothing, when id is new and ws already has max open
// subscriptions.
func setListener(id string, ws *WebSocket, filters nostr.Filters, max int) bool {
	listenersMutex.Lock()

	// If the ws is already closing, drop this REQ directly to avoid concurrency problems
	if _, closing := closingWS[ws]; closing {
		listenersMutex.Unlock()
		atomic.AddInt64(&metricReqDroppedOnClosed, 1)
		if diagLogVerbose {
			logListenerTrace("listener dropped: connection closing", ws, "sub_id", id)
		}
		return true // the connection is going away: nothing to refuse
	}

	subs, ok := listeners[ws]
	_, idExisted := subs[id]
	if !idExisted && len(subs) >= max {
		listenersMutex.Unlock()
		return false
	}
	if !ok {
		subs = make(map[string]*Listener)
		listeners[ws] = subs
	}

	if diagLogVerbose {
		logListenerTrace("listener set", ws, "sub_id", id, "existed_ws", ok, "existed_id", idExisted)
	}
	subs[id] = &Listener{filters: filters}
	listenersMutex.Unlock()

	if !idExisted {
		atomic.AddInt64(&metricReqNew, 1)
		atomic.AddInt64(&activeListeners, 1)
	} else {
		atomic.AddInt64(&metricReqUpdate, 1)
	}
	return true
}

// Remove a specific subscription id from listeners for a given ws client
func removeListenerId(ws *WebSocket, id string) {
	listenersMutex.Lock()
	defer listenersMutex.Unlock()

	if subs, ok := listeners[ws]; ok {
		if _, existed := subs[id]; existed {
			delete(listeners[ws], id)
			// METRICS
			atomic.AddInt64(&metricRemovedClose, 1)

			if len(subs) == 0 {
				delete(listeners, ws)
			}
			atomic.AddInt64(&activeListeners, -1)
		}
	}
}

// Remove WebSocket conn from listeners
func removeListener(ws *WebSocket, reason removalReason) int {
	var removedCount int

	listenersMutex.Lock()

	// Count the number of removed listeners
	if subs, ok := listeners[ws]; ok {
		removedCount = len(subs)
		clear(subs)
		delete(listeners, ws)
	}
	delete(closingWS, ws)
	listenersMutex.Unlock()

	if removedCount > 0 {
		// METRICS (attributed by reason, added only once)
		switch reason {
		case reasonDisconnect:
			atomic.AddInt64(&metricRemovedDisconnect, int64(removedCount))
		case reasonWriteFail:
			atomic.AddInt64(&metricRemovedWriteFail, int64(removedCount))
		}
		atomic.AddInt64(&activeListeners, -int64(removedCount))
	}

	if diagLogVerbose {
		logListenerTrace("listeners removed", ws, "removed_subs", removedCount)
	}
	return removedCount
}

func notifyListeners(event *nostr.Event) {
	// Prepare the data outside the lock to reduce the lock hold time
	var targets []struct {
		ws *WebSocket
		id string
	}
	var brokenConnections []*WebSocket
	var listenersCount int

	// Phase 1: quickly collect the targets to notify (holding the lock briefly)
	listenersMutex.Lock()
	for ws, subs := range listeners {
		for id, listener := range subs {
			listenersCount++
			if listener.filters.Match(event) {
				targets = append(targets, struct {
					ws *WebSocket
					id string
				}{ws, id})
			}
		}
	}
	listenersMutex.Unlock()

	// Phase 2: send the notifications outside the lock (avoids holding the lock for long)
	notifyCount := 0
	errorCount := 0
	var firstErr error

	for _, target := range targets {
		// Increase the active count when an EventEnvelope is created
		atomic.AddInt64(&activeEventEnvelopes, 1)

		err := target.ws.WriteJSON(nostr.EventEnvelope{SubscriptionID: &target.id, Event: *event})
		if err != nil {
			errorCount++
			brokenConnections = append(brokenConnections, target.ws)
			if firstErr == nil {
				firstErr = err
			}
		} else {
			notifyCount++
		}
		atomic.AddInt64(&activeEventEnvelopes, -1)
	}
	atomic.StoreInt64(&allListeners, int64(listenersCount))

	// Phase 3: clean up dead connections (holding the lock briefly again)
	if len(brokenConnections) > 0 {
		atomic.AddInt64(&deadConnections, int64(len(brokenConnections)))

		removedTotal := 0
		for _, deadWS := range brokenConnections {
			listenersMutex.Lock()
			closingWS[deadWS] = struct{}{}
			listenersMutex.Unlock()
			removedTotal += removeListener(deadWS, reasonWriteFail)
		}
		// one line per event, not per subscription: the peers are gone
		packageLogger().Debug("fan-out: writes to closed connections failed; their listeners removed",
			"event_id", event.ID, "failed_writes", errorCount, "connections", len(brokenConnections),
			"removed_listeners", removedTotal, "first_error", connErrText(firstErr))
	}
}

// logListenerTrace is the diagnostic subscription trace
// (NOSTR_RESOURCE_MONITOR_LOG), at DEBUG.
func logListenerTrace(msg string, ws *WebSocket, attrs ...any) {
	conn := "nil"
	if ws != nil && ws.conn != nil {
		conn = fmt.Sprintf("%p", ws.conn)
	}
	packageLogger().Debug(msg, append([]any{"ws", fmt.Sprintf("%p", ws), "conn", conn}, attrs...)...)
}

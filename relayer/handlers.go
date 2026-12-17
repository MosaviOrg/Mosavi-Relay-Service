package relayer

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/MosaviOrg/Mosavi-Eventstore"
	"github.com/MosaviOrg/Mosavi-Relay-Service/relayer/v2/internal/logmask"
	"github.com/fasthttp/websocket"
	"github.com/nbd-wtf/go-nostr"
	"github.com/nbd-wtf/go-nostr/nip11"
	"github.com/nbd-wtf/go-nostr/nip42"
	"golang.org/x/time/rate"
)

const traceIDContextKey = "trace-id"
const rootTraceIDContextKey = "root-trace-id"
const traceIDHeader = "Trace-Id"
const rootTraceIDHeader = "Root-Trace-Id"
const legacyTraceIDHeader = "X-Amzn-Trace-Id"

// Simplified counters for monitoring key resources - focused on active resources and performance bottlenecks
var (
	// Active resource counts (+1 on creation, -1 on release) - used to detect resource leaks
	activeGoroutines           int64 // number of currently active goroutines (including handleMessage, doReq, etc.)
	activeWebSocketConnections int64 // number of currently active WebSocket connections
	activeEventChannels        int64 // number of currently active event channels
	activeEventEnvelopes       int64 // number of currently active EventEnvelopes (created - serialization finished)
	activeJSONOperations       int64 // number of currently active JSON operations (+1 when parsing starts, -1 when it finishes)
	activeListeners            int64 // number of currently active listeners
	allListeners               int64 // number of all listeners (including the listeners of every WebSocket connection)
	metricReqDroppedOnClosed   int64 // NEW: REQs dropped while closing

	metricReqNew            int64 // new subscription ids
	metricReqUpdate         int64 // reuse / overwrite of the same id
	metricRemovedClose      int64 // removals caused by CLOSE
	metricRemovedDisconnect int64 // removals caused by disconnect cleanup
	metricRemovedWriteFail  int64 // removals caused by write-failure cleanup
	samplerOnce             sync.Once

	// Memory leak detection
	deadConnections         int64 // number of dead connections detected (cumulative)
	suspiciousGrowthEvents  int64 // suspicious memory growth events (cumulative)
	memoryGrowthRate        int64 // memory growth rate (MB/min)
	lastHeapSize            int64 // heap size recorded last time
	consecutiveGrowthCycles int64 // number of consecutive growth cycles

	monitoringStarted int32 // makes sure monitoring is started only once
)

// diagLogVerbose controls diagnostic logging: periodic resource metrics and
// connection/subscription lifecycle traces. Off by default; set
// NOSTR_RESOURCE_MONITOR_LOG=verbose to enable. Alert output (LEAK_WARNING,
// orphan cleanup) is not affected by this switch.
var diagLogVerbose = func() bool {
	switch strings.ToLower(os.Getenv("NOSTR_RESOURCE_MONITOR_LOG")) {
	case "verbose", "debug", "on", "1", "true":
		return true
	}
	return false
}()

func traceIDFromContext(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	if v := ctx.Value(traceIDContextKey); v != nil {
		if s, ok := v.(string); ok {
			return s
		}
	}
	return ""
}

func rootTraceIDFromContext(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	if v := ctx.Value(rootTraceIDContextKey); v != nil {
		if s, ok := v.(string); ok {
			return s
		}
	}
	return ""
}

func parseLegacyAmznTraceID(value string) (selfTraceID string, rootTraceID string) {
	for _, part := range strings.Split(value, ";") {
		part = strings.TrimSpace(part)
		if strings.HasPrefix(part, "Root=") {
			rootTraceID = strings.TrimPrefix(part, "Root=")
		} else if strings.HasPrefix(part, "Self=") {
			selfTraceID = strings.TrimPrefix(part, "Self=")
		}
	}
	return selfTraceID, rootTraceID
}

func traceIDsFromHeaders(h http.Header) (traceID string, rootTraceID string) {
	if h == nil {
		return "", ""
	}
	if v := strings.TrimSpace(h.Get(traceIDHeader)); v != "" {
		traceID = v
	}
	if v := strings.TrimSpace(h.Get(rootTraceIDHeader)); v != "" {
		rootTraceID = v
	}
	if traceID != "" && rootTraceID != "" {
		return traceID, rootTraceID
	}

	for _, v := range h.Values(legacyTraceIDHeader) {
		selfID, rootID := parseLegacyAmznTraceID(v)
		if traceID == "" && selfID != "" {
			traceID = selfID
		}
		if rootTraceID == "" && rootID != "" {
			rootTraceID = rootID
		}
		if traceID != "" && rootTraceID != "" {
			break
		}
	}
	return traceID, rootTraceID
}

func traceSuffixFromIDs(traceID string, rootTraceID string) string {
	if traceID == "" && rootTraceID == "" {
		return ""
	}
	if traceID == "" {
		return " root_trace_id=" + rootTraceID
	}
	if rootTraceID == "" {
		return " trace_id=" + traceID
	}
	return " trace_id=" + traceID + " root_trace_id=" + rootTraceID
}

// connErrText is the log form of a websocket read/write error: network errors
// embed the peer address and close errors embed the client's close reason, so
// only the operation / close code and the underlying cause are kept.
func connErrText(err error) string {
	if err == nil {
		return ""
	}
	var ce *websocket.CloseError
	if errors.As(err, &ce) {
		return "close " + strconv.Itoa(ce.Code)
	}
	var ne *net.OpError
	if errors.As(err, &ne) && ne.Err != nil {
		return ne.Op + ": " + ne.Err.Error()
	}
	return err.Error()
}

func traceSuffix(ctx context.Context) string {
	return traceSuffixFromIDs(traceIDFromContext(ctx), rootTraceIDFromContext(ctx))
}

// clientIPFromRequest returns the client IP as seen by the edge gateway. The
// gateway rewrites X-Real-Ip on every proxied request; the TCP peer address is
// only a fallback for direct connections. X-Forwarded-For is deliberately not
// parsed here because the relay cannot tell which hop appended which entry.
func clientIPFromRequest(r *http.Request) string {
	if v := strings.TrimSpace(r.Header.Get("X-Real-Ip")); v != "" {
		return v
	}
	if host, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		return host
	}
	return r.RemoteAddr
}

// acceptReq runs the relay's request policy for a set of filters. It prefers
// ReqAccepterWithReason and falls back to the boolean ReqAccepter.
func (s *Server) acceptReq(ctx context.Context, id string, filters nostr.Filters, authedPubkey string) (bool, string) {
	if a, ok := s.relay.(ReqAccepterWithReason); ok {
		return a.AcceptReqWithReason(ctx, id, filters, authedPubkey)
	}
	if a, ok := s.relay.(ReqAccepter); ok && !a.AcceptReq(ctx, id, filters, authedPubkey) {
		return false, "blocked: REQ filters are not accepted"
	}
	return true, ""
}

// StartResourceMonitoring starts the simplified resource monitoring goroutine (exported for external callers)
func (s *Server) StartResourceMonitoring() {
	if atomic.CompareAndSwapInt32(&monitoringStarted, 0, 1) {
		verbose := diagLogVerbose
		go func() {
			ticker := time.NewTicker(1 * time.Minute)
			defer ticker.Stop()

			// -- Baseline for subscription accounting (used only to reconcile the equation) --
			var (
				baseSet                              bool
				baseSubs, baseReqNew                 int64
				baseRemClose, baseRemDisc, baseRemWF int64
			)

			for range ticker.C {
				// Read the active resource counts (these metrics help detect resource leaks)
				activeGoros := atomic.LoadInt64(&activeGoroutines)
				activeWSConns := atomic.LoadInt64(&activeWebSocketConnections)
				activeChannels := atomic.LoadInt64(&activeEventChannels)
				activeEnvelopes := atomic.LoadInt64(&activeEventEnvelopes)
				activeJSONOps := atomic.LoadInt64(&activeJSONOperations)
				activeListenersCount := atomic.LoadInt64(&activeListeners)

				// Resource leak detection metrics
				deadConns := atomic.LoadInt64(&deadConnections)
				suspiciousGrowth := atomic.LoadInt64(&suspiciousGrowthEvents)
				growthRate := atomic.LoadInt64(&memoryGrowthRate)
				consecutiveGrowth := atomic.LoadInt64(&consecutiveGrowthCycles)

				// Global listeners state monitoring
				listenersMutex.Lock()
				listenersMapSize := len(listeners)
				totalListenerSubs := 0
				perWS := make([]int, 0, listenersMapSize)
				for _, subs := range listeners {
					n := len(subs)
					totalListenerSubs += n
					perWS = append(perWS, n)
				}
				listenersMutex.Unlock()

				// Read the memory statistics
				var memStats runtime.MemStats
				runtime.ReadMemStats(&memStats)

				// Memory leak detection logic
				currentHeapMB := int64(memStats.HeapAlloc / 1024 / 1024)

				// Compute the memory growth rate and suspicious behaviour
				if lastHeapSize > 0 {
					growthMB := currentHeapMB - lastHeapSize
					atomic.StoreInt64(&memoryGrowthRate, growthMB) // MB/minute

					// Detect suspicious growth (continuous and too fast)
					if growthMB > 50 { // growth of more than 50MB per minute is considered suspicious
						atomic.AddInt64(&suspiciousGrowthEvents, 1)
						atomic.AddInt64(&consecutiveGrowthCycles, 1)
					} else if growthMB <= 0 {
						atomic.StoreInt64(&consecutiveGrowthCycles, 0)
					}
				}
				atomic.StoreInt64(&lastHeapSize, currentHeapMB)

				// Simplified resource monitoring output - focused on key metrics
				// Active resource state (used to detect resource leaks)
				lg := s.logger()
				if verbose {
					lg.Info("resource_monitor", "section", "active_resources",
						"goroutines", activeGoros, "ws_connections", activeWSConns, "event_channels", activeChannels,
						"event_envelopes", activeEnvelopes, "json_operations", activeJSONOps,
						"listeners", activeListenersCount, "all_listeners", atomic.LoadInt64(&allListeners))
				}

				// Leak detection report: always written (WARN) when the heap
				// grew fast three periods in a row
				leakWarning := consecutiveGrowth >= 3
				if verbose || leakWarning {
					level := slog.LevelInfo
					msg := "resource_monitor"
					if leakWarning {
						level, msg = slog.LevelWarn, "resource_monitor: possible memory leak"
					}
					lg.Log(context.Background(), level, msg, "section", "leak_detection",
						"dead_connections", deadConns, "suspicious_growth", suspiciousGrowth,
						"growth_rate_mb_per_min", growthRate, "consecutive_growth", consecutiveGrowth,
						"leak_warning", leakWarning)
				}

				// Memory state summary
				if verbose {
					lg.Info("resource_monitor", "section", "memory",
						"heap_alloc_mb", memStats.HeapAlloc/1024/1024, "heap_sys_mb", memStats.HeapSys/1024/1024,
						"heap_objects", memStats.HeapObjects, "gc_runs", memStats.NumGC,
						"total_goroutines", runtime.NumGoroutine(), "listeners_map_size", listenersMapSize,
						"total_subscriptions", totalListenerSubs)
				}

				// ===== Added: subscription accounting (metrics only, no change to business logic) =====
				// Percentiles (computed outside the lock)
				p50, p95, pMax := subsDistStats(perWS)

				// Read the cumulative counters
				reqNew := atomic.LoadInt64(&metricReqNew)
				reqUpd := atomic.LoadInt64(&metricReqUpdate)
				remClose := atomic.LoadInt64(&metricRemovedClose)
				remDisc := atomic.LoadInt64(&metricRemovedDisconnect)
				remWF := atomic.LoadInt64(&metricRemovedWriteFail)

				// Initialize the baseline (executed only once)
				if !baseSet {
					baseSet = true
					baseSubs = int64(totalListenerSubs)
					baseReqNew = reqNew
					baseRemClose = remClose
					baseRemDisc = remDisc
					baseRemWF = remWF
				}

				expected := baseSubs +
					(reqNew - baseReqNew) -
					((remClose - baseRemClose) + (remDisc - baseRemDisc) + (remWF - baseRemWF))
				diff := int64(totalListenerSubs) - expected

				// Reconciliation log: whether the identity balances, and whether the subscription distribution has become "subscription-heavy"
				if verbose {
					lg.Info("resource_monitor", "section", "subscription_accounting",
						"subs_total_gauge", totalListenerSubs, "listeners_map_size", listenersMapSize,
						"ws_connections", activeWSConns, "req_new", reqNew, "req_update", reqUpd,
						"rem_close", remClose, "rem_disconnect", remDisc, "rem_writefail", remWF,
						"expected_subs", expected, "diff", diff,
						"subs_per_ws_p50", p50, "subs_per_ws_p95", p95, "subs_per_ws_max", pMax)
				}
				// -- Orphan subscription detection (logging only, no logic change) --

				// 1) Build the set of currently active underlying connections (based on s.clients)
				s.clientsMu.Lock()
				wsClients := len(s.clients)
				activeConns := make(map[*websocket.Conn]struct{}, wsClients)
				for c := range s.clients {
					activeConns[c] = struct{}{}
				}
				s.clientsMu.Unlock()

				// 2) Check whether each ws.conn in listeners is still in activeConns
				listenersMutex.Lock()
				orphanWS := 0
				orphanSubs := 0
				for ws, subs := range listeners {
					if _, ok := activeConns[ws.conn]; !ok {
						orphanWS++
						orphanSubs += len(subs)
					}
				}
				lmSize := len(listeners) // the existing listeners_map_size
				subTotal := 0
				for _, subs := range listeners {
					subTotal += len(subs)
				}
				listenersMutex.Unlock()

				avgSubsPerWS := 0.0
				if lmSize > 0 {
					avgSubsPerWS = float64(subTotal) / float64(lmSize)
				}

				// 3) A separate line to locate "orphan subscriptions" (always written, at WARN, when orphans are found)
				if verbose || orphanWS > 0 {
					level := slog.LevelInfo
					msg := "resource_monitor"
					if orphanWS > 0 {
						level, msg = slog.LevelWarn, "resource_monitor: orphan subscriptions found"
					}
					lg.Log(context.Background(), level, msg, "section", "orphans",
						"listeners_map_size", lmSize, "ws_clients", wsClients,
						"ws_connections_counter", atomic.LoadInt64(&activeWebSocketConnections),
						"orphans_ws", orphanWS, "orphan_subs", orphanSubs,
						"avg_subs_per_ws", strconv.FormatFloat(avgSubsPerWS, 'f', 2, 64))
				}

				// Optional: controlled orphan cleanup (clears the historical backlog so that it is easy to see whether new races still occur)
				if orphanWS > 0 {
					// First collect the ws to clean up (holding the lock), then call removeListener for all of them outside the lock
					stales := make([]*WebSocket, 0, orphanWS)
					listenersMutex.Lock()
					for ws, subs := range listeners {
						if _, ok := activeConns[ws.conn]; !ok {
							_ = subs // used only for iteration
							stales = append(stales, ws)
						}
					}
					listenersMutex.Unlock()

					cleanedWS, cleanedSubs := 0, 0
					for _, ws := range stales {
						// removeListener does its own locking / unlocking, deletes closingWS and attributes the metric (reasonDisconnect)
						removed := removeListener(ws, reasonDisconnect)
						if removed > 0 {
							cleanedWS++
							cleanedSubs += removed
						}
					}
					if cleanedSubs > 0 {
						lg.Info("resource_monitor: orphan subscriptions removed", "removed_ws", cleanedWS, "removed_subs", cleanedSubs)
					}
				}
				if orphanWS > 0 {
					sample := 0
					listenersMutex.Lock()
					for ws := range listeners {
						if _, ok := activeConns[ws.conn]; !ok {
							lg.Debug("resource_monitor: orphan sample", "ws", fmt.Sprintf("%p", ws), "conn", fmt.Sprintf("%p", ws.conn), "subs", len(listeners[ws]))
							sample++
							if sample >= 5 {
								break
							}
						}
					}
					listenersMutex.Unlock()
				}
			}
		}()
	}
}

func subsDistStats(xs []int) (p50, p95, pMax int) {
	if len(xs) == 0 {
		return 0, 0, 0
	}
	ys := make([]int, len(xs))
	copy(ys, xs)
	sort.Ints(ys)
	idx := func(p float64) int {
		k := int(float64(len(ys)-1) * p)
		if k < 0 {
			k = 0
		}
		if k >= len(ys) {
			k = len(ys) - 1
		}
		return k
	}
	return ys[idx(0.50)], ys[idx(0.95)], ys[len(ys)-1]
}

// TODO: consider moving these to Server as config params
const (
	// Time allowed to write a message to the peer.
	writeWait = 10 * time.Second
)

// pongWait / pingPeriod are variables only so tests can shrink them; the
// values are unchanged from the former constants (60s / 30s).
var (
	// Time allowed to read the next pong message from the peer.
	pongWait = 60 * time.Second

	// Send pings to peer with this period. Must be less than pongWait.
	pingPeriod = pongWait / 2
)

// TODO: consider moving these to Server as config params
var upgrader = websocket.Upgrader{
	ReadBufferSize:  1024,
	WriteBufferSize: 1024,
	CheckOrigin:     func(r *http.Request) bool { return true },
}

func challenge(conn *websocket.Conn) *WebSocket {
	// NIP-42 challenge
	challenge := make([]byte, 8)
	rand.Read(challenge)

	return &WebSocket{
		conn:      conn,
		challenge: hex.EncodeToString(challenge),
	}
}

func (s *Server) doEvent(ctx context.Context, ws *WebSocket, request []json.RawMessage, store eventstore.Store) string {
	latestIndex := len(request) - 1

	// it's a new event
	var evt nostr.Event
	if err := json.Unmarshal(request[latestIndex], &evt); err != nil {
		return "failed to decode event: " + err.Error()
	}

	// Validation, transaction, side effects and broadcast live in IngestEvent;
	// the result arrives only after the transaction committed, so the OK below
	// can no longer acknowledge an event that was never durably stored.
	ok, reason := s.IngestEvent(ctx, store, &evt)
	ws.WriteJSON(nostr.OKEnvelope{EventID: evt.ID, OK: ok, Reason: reason})
	return ""
}

func (s *Server) doEvents(
	ctx context.Context,
	ws *WebSocket,
	request []json.RawMessage,
	store eventstore.Store,
) string {
	if len(request) < 2 {
		s.logger().DebugContext(ctx, "EVENTS refused: missing events array")
		ws.WriteJSON(nostr.OKEnvelope{
			EventID: "",
			OK:      false,
			Reason:  "invalid request: missing events array",
		})
		return ""
	}

	var events []nostr.Event
	if err := json.Unmarshal(request[1], &events); err != nil {
		s.logger().DebugContext(ctx, "EVENTS refused: events array not decodable", "error", err.Error())
		ws.WriteJSON(nostr.OKEnvelope{
			EventID: "",
			OK:      false,
			Reason:  "failed to decode events array: " + err.Error(),
		})
		return ""
	}

	evts := make([]*nostr.Event, len(events))
	for i := range events {
		evts[i] = &events[i]
	}

	outcome := s.IngestEvents(ctx, store, evts)
	if outcome.Aborted {
		// Abort form: one OK false, no per-event replies, no trailer.
		ws.WriteJSON(nostr.OKEnvelope{
			EventID: outcome.AbortEventID,
			OK:      false,
			Reason:  outcome.AbortReason,
		})
		return ""
	}

	for _, res := range outcome.Results {
		ws.WriteJSON(nostr.OKEnvelope{EventID: res.EventID, OK: res.OK, Reason: res.Reason})
	}
	ws.WriteJSON(nostr.OKEnvelope{
		EventID: "",
		OK:      true,
		Reason:  "batch processed",
	})
	return ""
}

func (s *Server) doCount(ctx context.Context, ws *WebSocket, request []json.RawMessage, store eventstore.Store) string {
	counter, ok := store.(EventCounter)
	if !ok {
		return "restricted: this relay does not support NIP-45"
	}

	var id string
	json.Unmarshal(request[1], &id)
	if id == "" {
		return "COUNT has no <id>"
	}
	if max := s.Limits().MaxSubIDLength; len(id) > max {
		ws.WriteJSON(nostr.ClosedEnvelope{SubscriptionID: id, Reason: reasonSubIDTooLong(max)})
		return ""
	}

	filters := make(nostr.Filters, len(request)-2)
	for i, filterReq := range request[2:] {
		if err := json.Unmarshal(filterReq, &filters[i]); err != nil {
			return "failed to decode filter"
		}
	}

	ctx = context.WithValue(ctx, QueryPathContextKey, "count")
	ok, reason, rw := s.admitReq(ctx, id, filters, ws.authed)
	if !ok {
		ws.WriteJSON(nostr.ClosedEnvelope{SubscriptionID: id, Reason: reason})
		return ""
	}
	defer rw.done()
	filters, _, egress := applyRewrite(filters, nil, rw)

	total := int64(0)
	for i, filter := range filters {
		count, err := s.countFilterInSlot(ctx, counter, store, filter, egressAt(egress, i))
		if err != nil {
			s.logStoreError(ctx, "count failed", err, "sub_id", id, "filter_idx", i)
			continue
		}
		total += count
	}

	ws.WriteJSON([]interface{}{"COUNT", id, map[string]int64{"count": total}})
	return ""
}

// countFilterInSlot runs countFilter under the database concurrency limit
// (RELAY_DB_MAX_CONCURRENCY), like the queries of REQ and HTTP /query. The
// filters of one COUNT are counted one after the other, so a COUNT holds at
// most one slot.
func (s *Server) countFilterInSlot(ctx context.Context, counter EventCounter, store eventstore.Store, filter nostr.Filter, egress func(*nostr.Event) bool) (int64, error) {
	release, err := s.acquireDBSlot(ctx)
	if err != nil {
		return 0, fmt.Errorf("waiting for a database slot: %w", err)
	}
	defer release()
	return countFilter(ctx, counter, store, filter, egress)
}

// countFilter counts one filter. With an egress check the events are queried
// and only those passing the check are counted (used for ids filters, whose
// result is bounded by len(ids)); otherwise the store counts.
func countFilter(ctx context.Context, counter EventCounter, store eventstore.Store, filter nostr.Filter, egress func(*nostr.Event) bool) (int64, error) {
	if egress == nil {
		return counter.CountEvents(ctx, filter)
	}
	events, err := store.QueryEvents(ctx, filter)
	if err != nil {
		return 0, err
	}
	n := int64(0)
	for ev := range events {
		if egress(ev) {
			n++
		}
	}
	return n, nil
}

func (s *Server) doReq(ctx context.Context, ws *WebSocket, request []json.RawMessage, store eventstore.Store) string {

	reqCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	filterTimeout := 8 * time.Second
	if v := os.Getenv("RELAY_DB_FILTER_TIMEOUT"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			filterTimeout = time.Duration(n) * time.Second
		}
	}

	startTime := time.Now()

	// Active goroutine count
	atomic.AddInt64(&activeGoroutines, 1)
	defer atomic.AddInt64(&activeGoroutines, -1)

	var id string
	json.Unmarshal(request[1], &id)

	// Monitor JSON operations
	atomic.AddInt64(&activeJSONOperations, 1)
	defer atomic.AddInt64(&activeJSONOperations, -1)

	if id == "" {
		return "REQ has no <id>"
	}
	lim := s.Limits()
	if len(id) > lim.MaxSubIDLength {
		ws.WriteJSON(nostr.ClosedEnvelope{SubscriptionID: id, Reason: reasonSubIDTooLong(lim.MaxSubIDLength)})
		return ""
	}
	// checked before any query runs; setListener checks again when the
	// subscription is registered (another REQ may have come in meanwhile)
	if !canSubscribe(ws, id, lim.MaxSubscriptions) {
		ws.WriteJSON(nostr.ClosedEnvelope{SubscriptionID: id, Reason: reasonTooManySubscriptions(lim.MaxSubscriptions)})
		return ""
	}

	filters := make(nostr.Filters, len(request)-2)
	limitZeroFlags := make([]bool, len(filters))

	for i, filterReq := range request[2:] {
		var raw map[string]json.RawMessage
		if err := json.Unmarshal(filterReq, &raw); err != nil {
			return "failed to decode filter"
		}
		if v, ok := raw["limit"]; ok {
			var lim int
			if err := json.Unmarshal(v, &lim); err == nil && lim == 0 {
				limitZeroFlags[i] = true
			}
		}

		if err := json.Unmarshal(filterReq, &filters[i]); err != nil {
			return "failed to decode filter"
		}
	}

	ctx = context.WithValue(ctx, QueryPathContextKey, "ws")
	ok, reason, rw := s.admitReq(ctx, id, filters, ws.authed)
	if !ok {
		ws.WriteJSON(nostr.ClosedEnvelope{SubscriptionID: id, Reason: reason})
		return ""
	}
	defer rw.done()
	// nil rw (exposure off): filters / flags unchanged, no egress. Otherwise
	// the rewritten filters drive the query AND setListener below; dropped
	// filters disappear (all dropped: EOSE + an empty subscription).
	filters, limitZeroFlags, egress := applyRewrite(filters, limitZeroFlags, rw)

	listenersMutex.Lock()
	_, closing := closingWS[ws]
	listenersMutex.Unlock()

	s.clientsMu.Lock()
	_, alive := s.clients[ws.conn]
	s.clientsMu.Unlock()

	if closing || !alive {
		atomic.AddInt64(&metricReqDroppedOnClosed, 1)
		logReqDropped(ctx, s.logger(), ws, id, closing)
		return ""
	}

	// Result structure for parallel queries
	type filterResult struct {
		idx         int
		events      <-chan *nostr.Event
		err         error
		filterTime  time.Duration
		dbQueryTime time.Duration
		eventCount  int
		cancel      context.CancelFunc
	}

	// Start the parallel queries
	var wg sync.WaitGroup
	results := make([]filterResult, len(filters))

	for idx, filter := range filters {
		if limitZeroFlags[idx] {
			results[idx] = filterResult{
				idx:         idx,
				events:      nil,
				err:         nil,
				filterTime:  0,
				dbQueryTime: 0,
				eventCount:  0,
			}
			continue
		}

		wg.Add(1)
		go func(idx int, filter nostr.Filter) {
			defer wg.Done()

			acqStart := time.Now()
			if s.dbSem != nil {
				select {
				case s.dbSem <- struct{}{}:
				case <-reqCtx.Done():
					results[idx] = filterResult{idx: idx, events: nil, err: reqCtx.Err()}
					return
				}
				defer func() { <-s.dbSem }()
			}

			qctx, qcancel := context.WithTimeout(reqCtx, filterTimeout)

			dbStart := time.Now()
			if qctx.Err() != nil {
				s.logger().DebugContext(ctx, "REQ filter context already done", "sub_id", id, "filter_idx", idx, "error", qctx.Err().Error())
			}

			if (len(filter.Authors) == 0 && len(filter.Tags) == 0 && filter.Kinds == nil && filter.Since == nil && filter.Until == nil && filter.Search == "") && filter.Limit == 0 {
				// no-op filter; ensure we release the timeout resources
				qcancel()
				results[idx] = filterResult{idx: idx, events: nil, err: nil}
				return
			}

			// Issue the query
			events, err := store.QueryEvents(qctx, filter)
			if err != nil && errors.Is(err, context.DeadlineExceeded) {
				// Single filter timeout: abort the whole REQ (no EOSE, no setListener) and let the client retry by itself
				if ok, suppressed := reqTimeoutLimiter.allow(time.Now()); ok {
					s.logger().WarnContext(ctx, "REQ filter timed out; REQ aborted", "sub_id", id, "filter_idx", idx,
						"waited_ms", time.Since(acqStart).Milliseconds(), "db_ms", time.Since(dbStart).Milliseconds(),
						"timeout_ms", filterTimeout.Milliseconds(), "suppressed", suppressed)
				}
				cancel() // cancel the whole reqCtx; the write stage below will notice
				// release the per-filter timeout context
				qcancel()
				results[idx] = filterResult{idx: idx, events: nil, err: err, dbQueryTime: time.Since(dbStart)}
				return
			}

			dbDuration := time.Since(dbStart)

			results[idx] = filterResult{
				idx:         idx,
				events:      events,
				err:         err,
				filterTime:  0, // set after the events have been processed
				dbQueryTime: dbDuration,
				eventCount:  0, // counted while the events are processed
				cancel:      qcancel,
			}
		}(idx, filter)
	}

	// Wait for all queries to finish
	wg.Wait()

	totalEvents := 0
	totalDbTime := time.Duration(0)

	// Process the results in order to keep the order in which events are sent
	for idx, result := range results {
		if limitZeroFlags[idx] {
			continue
		}

		eventProcessStart := time.Now()

		// If the whole reqCtx was already cancelled above because a filter timed out, exit right here
		select {
		case <-reqCtx.Done():
			return ""
		default:
		}

		if result.err != nil {
			s.logStoreError(ctx, "REQ query failed", result.err, "sub_id", id, "filter_idx", idx)
			results[idx].filterTime = time.Since(eventProcessStart)
			if result.cancel != nil {
				result.cancel()
			}
			continue
		}

		// Make sure the client is not flooded with events in case the Storage does not apply the limits correctly
		filter := filters[idx]
		if filter.Limit == 0 {
			filter.Limit = 9999999999
		}

		eventCount := 0
		eg := egressAt(egress, idx)
		if result.events != nil {
			for event := range result.events {
				// skipEventFunc is already handled at the database level; no need to filter again
				// if s.options.skipEventFunc != nil && s.options.skipEventFunc(event) {
				// 	continue
				// }
				if eventCount >= filter.Limit {
					break
				}
				if eg != nil && !eg(event) {
					continue // exposure egress: not sent, not counted
				}
				// Check again whether it has timed out / been cancelled
				select {
				case <-reqCtx.Done():
					return ""
				default:
				}
				// Active count +1
				atomic.AddInt64(&activeEventEnvelopes, 1)
				if err := ws.WriteJSON(nostr.EventEnvelope{SubscriptionID: &id, Event: *event}); err != nil {
					// Mark as closing
					listenersMutex.Lock()
					if _, ok := closingWS[ws]; !ok {
						closingWS[ws] = struct{}{}
						if diagLogVerbose {
							logMarkClosing(ctx, ws, "history_write_err", err)
						}
					}
					listenersMutex.Unlock()

					// **Cancel the ctx of this REQ immediately**
					cancel()

					// **Discard all remaining events of the current filter**
					go drainEvents(result.events, 3*time.Second)

					// Also cancel the per-filter contexts of the current and following filters, to stop the underlying DB reads as soon as possible
					if result.cancel != nil {
						result.cancel()
					}

					// **Discard the events of the following filters as well** (their channels are already in results)
					for j := idx + 1; j < len(results); j++ {
						if results[j].events != nil {
							go drainEvents(results[j].events, 3*time.Second)
						}
						if results[j].cancel != nil {
							results[j].cancel()
						}
					}

					// Count -1, then exit
					atomic.AddInt64(&activeEventEnvelopes, -1)
					return ""
				}
				atomic.AddInt64(&activeEventEnvelopes, -1)
				eventCount++
			}

			// Drain the channel (in case we broke out early) so that the storage layer closes it
			for range result.events {
			}
		}

		// After processing, release the timeout resources of this filter
		if result.cancel != nil {
			result.cancel()
		}

		results[idx].eventCount = eventCount
		results[idx].filterTime = time.Since(eventProcessStart) + result.dbQueryTime
		totalEvents += eventCount
		totalDbTime += result.dbQueryTime
	}

	totalTime := time.Since(startTime)

	// If the whole reqCtx ended because a filter timed out / was cancelled, do not write EOSE / do not setListener
	select {
	case <-reqCtx.Done():
		return ""
	default:
	}

	// One timing line per REQ: DEBUG, INFO when slow
	if lg := s.logger(); totalTime >= slowQueryThreshold || lg.Enabled(ctx, slog.LevelDebug) {
		filterInfo := ""
		for i, result := range results {
			if result.filterTime > 0 || result.dbQueryTime > 0 {
				if filterInfo != "" {
					filterInfo += ","
				}
				filterInfo += fmt.Sprintf("F%d:%v(db:%v,events:%d)", i, result.filterTime, result.dbQueryTime, result.eventCount)
			}
		}
		level := slog.LevelDebug
		if totalTime >= slowQueryThreshold {
			level = slog.LevelInfo
		}
		lg.Log(ctx, level, "REQ served", "sub_id", id, "total_ms", totalTime.Milliseconds(), "filters", len(filters),
			"db_ms", totalDbTime.Milliseconds(), "events", totalEvents, "slow", totalTime >= slowQueryThreshold,
			"filter_timings", filterInfo)
	}

	if err := ws.WriteJSON(nostr.EOSEEnvelope(id)); err != nil {
		// The EOSE write failed: mark and exit right away, never setListener
		listenersMutex.Lock()
		if _, ok := closingWS[ws]; !ok {
			closingWS[ws] = struct{}{}
			if diagLogVerbose {
				logMarkClosing(ctx, ws, "eose_write_err", err)
			}
		}
		listenersMutex.Unlock()
		return ""
	}

	// Double safeguard: 1) the closing gate  2) conn is still in s.clients
	listenersMutex.Lock()
	_, closing = closingWS[ws]
	listenersMutex.Unlock()

	s.clientsMu.Lock()
	_, alive = s.clients[ws.conn]
	s.clientsMu.Unlock()

	if closing || !alive {
		atomic.AddInt64(&metricReqDroppedOnClosed, 1)
		logReqDropped(ctx, s.logger(), ws, id, closing)
		return ""
	}
	if !setListener(id, ws, filters, lim.MaxSubscriptions) {
		ws.WriteJSON(nostr.ClosedEnvelope{SubscriptionID: id, Reason: reasonTooManySubscriptions(lim.MaxSubscriptions)})
	}

	return ""
}

// Discard and drain an event channel as fast as possible, waiting at most maxDur (to avoid getting stuck)
func drainEvents(ch <-chan *nostr.Event, maxDur time.Duration) {
	if ch == nil {
		return
	}
	deadline := time.NewTimer(maxDur)
	defer deadline.Stop()
	for {
		select {
		case _, ok := <-ch:
			if !ok {
				return // closed normally
			}
		case <-deadline.C:
			return // give up when the time is up
		}
	}
}

func (s *Server) doClose(ctx context.Context, ws *WebSocket, request []json.RawMessage, store eventstore.Store) string {
	var id string
	json.Unmarshal(request[1], &id)
	if id == "" {
		return "CLOSE has no <id>"
	}

	removeListenerId(ws, id)
	return ""
}

func (s *Server) doAuth(ctx context.Context, ws *WebSocket, request []json.RawMessage, store eventstore.Store) string {
	if auther, ok := s.relay.(Auther); ok {
		var evt nostr.Event
		if err := json.Unmarshal(request[1], &evt); err != nil {
			return "failed to decode auth event: " + err.Error()
		}
		expected, relayOK := authExpectedRelayURL(s.relay, auther, &evt)
		if !relayOK {
			ws.WriteJSON(nostr.OKEnvelope{EventID: evt.ID, OK: false, Reason: "error: failed to authenticate"})
			return ""
		}
		if pubkey, ok := nip42.ValidateAuthEvent(&evt, ws.challenge, expected); ok {
			if aa, ok := s.relay.(AuthAccepter); ok {
				if accepted, reason := aa.AcceptAuth(ctx, pubkey); !accepted {
					ws.WriteJSON(nostr.OKEnvelope{EventID: evt.ID, OK: false, Reason: reason})
					return ""
				}
			}
			ws.authed = pubkey
			ws.WriteJSON(nostr.OKEnvelope{EventID: evt.ID, OK: true})
		} else {
			ws.WriteJSON(nostr.OKEnvelope{EventID: evt.ID, OK: false, Reason: "error: failed to authenticate"})
		}
	}
	return ""
}

// authExpectedRelayURL returns the relay URL an AUTH event's "relay" tag must
// match, or ok=false to refuse the AUTH before nip42.ValidateAuthEvent runs:
//   - a missing relay tag is refused (ValidateAuthEvent dereferences the
//     missing tag and panics, which would take down the whole process);
//   - an empty relay tag ("" or "/") is refused (with an empty ServiceURL it
//     used to compare equal and pass);
//   - an empty expected URL is refused (nothing to bind the signature to).
func authExpectedRelayURL(relay Relay, auther Auther, evt *nostr.Event) (string, bool) {
	tag := evt.Tags.GetFirst([]string{"relay", ""})
	if tag == nil || len(*tag) < 2 {
		return "", false
	}
	if strings.TrimSuffix(strings.TrimSpace((*tag)[1]), "/") == "" {
		return "", false
	}
	expected := auther.ServiceURL()
	if r, ok := relay.(AuthRelayURLResolver); ok {
		var allowed bool
		if expected, allowed = r.ExpectedAuthRelayURL((*tag)[1]); !allowed {
			return "", false
		}
	}
	if strings.TrimSuffix(strings.TrimSpace(expected), "/") == "" {
		return "", false
	}
	return expected, true
}

type FilterRequest struct {
	Filters nostr.Filters `json:"filters"`
}

type QueryResponse struct {
	Code int            `json:"code"`
	Msg  string         `json:"msg"`
	Data []*nostr.Event `json:"data"`
	// FailedFilters is the additive partial-failure signal: the count of
	// filters whose store query errored. Historically such errors were only
	// logged and the response stayed code:0, so callers could mistake an
	// incomplete history for a short one. Zero is omitted, so pre-existing
	// consumers never see the field.
	FailedFilters int `json:"failed_filters,omitempty"`
}

const (
	httpDefaultFilterLimit   = 5000   // default limit per filter when client omits it
	httpMaxEvents            = 500000 // total events allowed in one HTTP response
	httpMaxResponseSizeBytes = 50 * 1024 * 1024
	httpMaxFiltersDefault    = DefaultHTTPMaxFilters // set 0 at runtime (/query/config) to lift the limit
	httpRequestTimeoutSecs   = 60
)

// HTTPQueryLimits is the public shape used to read/update HTTP query caps.
type HTTPQueryLimits struct {
	DefaultFilterLimit int `json:"default_filter_limit"`
	MaxEvents          int `json:"max_events"`
	MaxResponseBytes   int `json:"max_response_bytes"`
	MaxFilters         int `json:"max_filters"` // 0 or negative means unlimited
	RequestTimeoutSecs int `json:"request_timeout_secs"`
}

type httpQueryConfig struct {
	defaultFilterLimit atomic.Int64
	maxEvents          atomic.Int64
	maxResponseBytes   atomic.Int64
	maxFilters         atomic.Int64
	requestTimeoutSecs atomic.Int64
}

func newHTTPQueryConfig() *httpQueryConfig {
	cfg := &httpQueryConfig{}
	cfg.set(HTTPQueryLimits{
		DefaultFilterLimit: httpDefaultFilterLimit,
		MaxEvents:          httpMaxEvents,
		MaxResponseBytes:   httpMaxResponseSizeBytes,
		MaxFilters:         httpMaxFiltersDefault,
		RequestTimeoutSecs: httpRequestTimeoutSecs,
	})
	return cfg
}

func (c *httpQueryConfig) set(limits HTTPQueryLimits) {
	if limits.DefaultFilterLimit > 0 {
		c.defaultFilterLimit.Store(int64(limits.DefaultFilterLimit))
	}
	if limits.MaxEvents > 0 {
		c.maxEvents.Store(int64(limits.MaxEvents))
	}
	if limits.MaxResponseBytes > 0 {
		c.maxResponseBytes.Store(int64(limits.MaxResponseBytes))
	}
	// MaxFilters: allow 0 to disable the limit explicitly
	if limits.MaxFilters >= 0 {
		c.maxFilters.Store(int64(limits.MaxFilters))
	}
	if limits.RequestTimeoutSecs > 0 {
		c.requestTimeoutSecs.Store(int64(limits.RequestTimeoutSecs))
	}
}

func (c *httpQueryConfig) snapshot() HTTPQueryLimits {
	return HTTPQueryLimits{
		DefaultFilterLimit: int(c.defaultFilterLimit.Load()),
		MaxEvents:          int(c.maxEvents.Load()),
		MaxResponseBytes:   int(c.maxResponseBytes.Load()),
		MaxFilters:         int(c.maxFilters.Load()),
		RequestTimeoutSecs: int(c.requestTimeoutSecs.Load()),
	}
}

// SetHTTPQueryLimits updates the dynamic HTTP query limits at runtime.
func (s *Server) SetHTTPQueryLimits(limits HTTPQueryLimits) {
	if s.httpQueryConfig == nil {
		return
	}
	s.httpQueryConfig.set(limits)
}

// HTTPQueryLimits returns a snapshot of the current HTTP query limits.
func (s *Server) HTTPQueryLimits() HTTPQueryLimits {
	if s.httpQueryConfig == nil {
		return HTTPQueryLimits{
			DefaultFilterLimit: httpDefaultFilterLimit,
			MaxEvents:          httpMaxEvents,
			MaxResponseBytes:   httpMaxResponseSizeBytes,
			MaxFilters:         httpMaxFiltersDefault,
			RequestTimeoutSecs: httpRequestTimeoutSecs,
		}
	}
	return s.httpQueryConfig.snapshot()
}

// httpQueryConfigMaxBody caps the POST body of HandleHTTPQueryConfig (the
// JSON object is a handful of integers).
const httpQueryConfigMaxBody = 4 << 10

// HandleHTTPQueryConfig exposes GET/POST to inspect or adjust HTTP query limits dynamically.
// It has no authentication of its own: the caller must wrap it with one
// (the relay mounts it behind the internal secret).
func (s *Server) HandleHTTPQueryConfig(w http.ResponseWriter, req *http.Request) {
	switch req.Method {
	case http.MethodGet:
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		json.NewEncoder(w).Encode(s.HTTPQueryLimits())
	case http.MethodPost:
		var incoming HTTPQueryLimits
		if err := json.NewDecoder(http.MaxBytesReader(w, req.Body, httpQueryConfigMaxBody)).Decode(&incoming); err != nil {
			http.Error(w, "invalid JSON body", http.StatusBadRequest)
			return
		}
		s.SetHTTPQueryLimits(incoming)
		w.WriteHeader(http.StatusNoContent)
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

func (s *Server) HandleHttpReq(w http.ResponseWriter, req *http.Request, store eventstore.Store) {
	limits := s.HTTPQueryLimits()
	// Fallback: prevents a non-positive setting from breaking the logic below
	if limits.DefaultFilterLimit <= 0 {
		limits.DefaultFilterLimit = httpDefaultFilterLimit
	}
	if limits.MaxEvents <= 0 {
		limits.MaxEvents = httpMaxEvents
	}
	if limits.MaxResponseBytes <= 0 {
		limits.MaxResponseBytes = httpMaxResponseSizeBytes
	}
	if limits.MaxFilters < 0 {
		limits.MaxFilters = httpMaxFiltersDefault
	}
	if limits.RequestTimeoutSecs <= 0 {
		limits.RequestTimeoutSecs = httpRequestTimeoutSecs
	}

	// Set the request timeout
	ctx, cancel := context.WithTimeout(req.Context(), time.Duration(limits.RequestTimeoutSecs)*time.Second)
	defer cancel()
	if traceID, rootTraceID := traceIDsFromHeaders(req.Header); traceID != "" || rootTraceID != "" {
		ctx = context.WithValue(ctx, traceIDContextKey, traceID)
		ctx = context.WithValue(ctx, rootTraceIDContextKey, rootTraceID)
	}

	// Client App / version / Build / OS (only these 4 items are taken; the full UA is not kept),
	// output as structured fields (client_app etc.) by the context-aware logger.
	ctx = WithClientInfo(ctx, ParseClientUserAgent(req.Header.Get("User-Agent")))

	// Try to get the user pubkey from the request header and add it to the context
	userPubkey := req.Header.Get("pubkey")
	if userPubkey != "" {
		ctx = context.WithValue(ctx, "userPubkey", userPubkey)
	}
	ctx = context.WithValue(ctx, ClientIPContextKey, clientIPFromRequest(req))
	ctx = context.WithValue(ctx, QueryPathContextKey, "http")
	lg := s.logger()

	queryCtx, cancelQueries := context.WithCancel(ctx)
	defer cancelQueries()

	// Common error response function. The answer is logged once here, at
	// the level of its cause: client errors and policy refusals DEBUG,
	// server faults ERROR.
	sendErrorResponse := func(errorMsg string, httpStatus int, level slog.Level) {
		response := QueryResponse{
			Code: -1, // error status code
			Msg:  errorMsg,
			Data: make([]*nostr.Event, 0), // make sure it is an empty array instead of nil
		}

		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Header().Set("Cache-Control", "no-cache")
		w.WriteHeader(httpStatus)

		if err := json.NewEncoder(w).Encode(response); err != nil {
			// only a failed write (the client is gone) makes Encode fail here
			lg.DebugContext(ctx, "HTTP query: error response not written", "error", errText(err))
			// Last resort: write a simple error JSON directly
			w.Write([]byte(`{"code":-1,"msg":"internal error: failed to serialize error response","data":[]}`))
		}
		lg.Log(ctx, level, "HTTP query answered with an error", "reason", errorMsg, "pubkey", logmask.Pubkey(userPubkey))
	}

	if store == nil {
		sendErrorResponse("no store available", http.StatusOK, slog.LevelError)
		return
	}

	var reqBody struct {
		Filters []json.RawMessage `json:"filters"`
	}
	maxBody := s.Limits().HTTPMaxBodyBytes
	if err := json.NewDecoder(http.MaxBytesReader(w, req.Body, maxBody)).Decode(&reqBody); err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			sendErrorResponse(fmt.Sprintf("request body too large (max %d bytes)", maxBody), http.StatusOK, slog.LevelDebug)
			return
		}
		sendErrorResponse("invalid request body: "+err.Error(), http.StatusOK, ctxErrLevel(err, slog.LevelDebug))
		return
	}

	// Parse the filters and check the limit logic (see doReq)
	filters := make(nostr.Filters, len(reqBody.Filters))
	limitZeroFlags := make([]bool, len(filters))

	if limits.MaxFilters > 0 && len(reqBody.Filters) > limits.MaxFilters {
		sendErrorResponse(fmt.Sprintf("too many filters: %d > %d", len(reqBody.Filters), limits.MaxFilters), http.StatusOK, slog.LevelDebug)
		return
	}

	for i, filterReq := range reqBody.Filters {
		var raw map[string]json.RawMessage
		if err := json.Unmarshal(filterReq, &raw); err != nil {
			sendErrorResponse("failed to decode filter: "+err.Error(), http.StatusOK, slog.LevelDebug)
			return
		}
		if v, ok := raw["limit"]; ok {
			var lim int
			if err := json.Unmarshal(v, &lim); err == nil && lim == 0 {
				limitZeroFlags[i] = true
			}
		}

		if err := json.Unmarshal(filterReq, &filters[i]); err != nil {
			sendErrorResponse("failed to decode filter: "+err.Error(), http.StatusOK, slog.LevelDebug)
			return
		}
	}

	ok, reason, rw := s.admitReq(ctx, "", filters, "")
	if !ok {
		// the relay's policy logs (or counts) its own refusals
		sendErrorResponse(reason, http.StatusOK, reasonLevel(reason, slog.LevelInfo))
		return
	}
	defer rw.done()
	filters, limitZeroFlags, egress := applyRewrite(filters, limitZeroFlags, rw)

	// Collect all events in memory (not streamed)
	var allEvents []*nostr.Event = make([]*nostr.Event, 0) // make sure it is initialized as an empty slice instead of nil
	filterResults := make([][]*nostr.Event, len(filters))
	filterElapsed := make([]time.Duration, len(filters))
	filterDbElapsed := make([]time.Duration, len(filters))
	filterEventCounts := make([]int, len(filters))
	filterErrors := make([]error, len(filters))
	var totalEventCount int64
	// maxEventsHit distinguishes our own MaxEvents cancellation (intended
	// truncation, not a failure) from a request timeout: only the latter must
	// surface in failed_filters (the gateway would treat an incomplete
	// history as complete and send EOSE).
	var maxEventsHit atomic.Bool
	requestStart := time.Now()
	filterSlots := make(chan struct{}, s.Limits().HTTPFilterConcurrency)

	// endReason tells why queryCtx ended: our own MaxEvents cut, the client
	// leaving, or the request timeout. Per-filter lines are DEBUG; the
	// request is summarised in one line at the end.
	endReason := func() string {
		switch {
		case maxEventsHit.Load():
			return "max_events"
		case req.Context().Err() != nil:
			return "client_gone"
		}
		return "timeout"
	}
	filterEnded := func(idx int, stage string) {
		lg.DebugContext(queryCtx, "HTTP query filter ended early", "filter_idx", idx, "stage", stage, "reason", endReason())
	}

	var wg sync.WaitGroup
	for idx, filter := range filters {
		idx := idx
		filter := filter
		if limitZeroFlags[idx] {
			continue // limit:0 asks for no stored events
		}
		if filter.Limit == 0 {
			filter.Limit = limits.DefaultFilterLimit
		}
		eg := egressAt(egress, idx)

		wg.Add(1)
		go func() {
			defer wg.Done()
			filterStart := time.Now()

			select {
			case <-queryCtx.Done():
				filterEnded(idx, "start")
				if !maxEventsHit.Load() {
					filterErrors[idx] = queryCtx.Err()
				}
				return
			default:
			}

			// at most filterConcurrency filters of this request at a time,
			// each under the same database concurrency limit as REQ and
			// COUNT (RELAY_DB_MAX_CONCURRENCY), held while this filter's
			// events are read: one request never holds more than
			// filterConcurrency of those slots
			select {
			case filterSlots <- struct{}{}:
				defer func() { <-filterSlots }()
			case <-queryCtx.Done():
				filterEnded(idx, "waiting_for_turn")
				if !maxEventsHit.Load() {
					filterErrors[idx] = queryCtx.Err()
				}
				return
			}
			release, slotErr := s.acquireDBSlot(queryCtx)
			if slotErr != nil {
				filterEnded(idx, "waiting_for_db_slot")
				if !maxEventsHit.Load() {
					filterErrors[idx] = slotErr
				}
				return
			}
			defer release()

			dbStart := time.Now()
			events, err := store.QueryEvents(queryCtx, filter)
			dbDuration := time.Since(dbStart)
			if err != nil {
				s.logStoreError(queryCtx, "HTTP query filter failed", err, "filter_idx", idx)
				filterDbElapsed[idx] = dbDuration
				filterErrors[idx] = err
				return
			}

			var filterEvents []*nostr.Event
			filterEventCount := 0
			for ev := range events {
				select {
				case <-queryCtx.Done():
					filterEnded(idx, "reading_events")
					if !maxEventsHit.Load() {
						filterErrors[idx] = queryCtx.Err()
					}
					for range events {
					}
					return
				default:
				}

				if filterEventCount >= filter.Limit {
					for range events {
					}
					break
				}

				if eg != nil && !eg(ev) {
					continue // exposure egress: not returned, not counted
				}

				if atomic.LoadInt64(&totalEventCount) >= int64(limits.MaxEvents) {
					maxEventsHit.Store(true)
					cancelQueries()
					for range events {
					}
					break
				}

				newTotal := atomic.AddInt64(&totalEventCount, 1)
				if newTotal > int64(limits.MaxEvents) {
					atomic.AddInt64(&totalEventCount, -1)
					maxEventsHit.Store(true)
					cancelQueries()
					for range events {
					}
					break
				}

				filterEvents = append(filterEvents, ev)
				filterEventCount++
			}

			for range events {
			}

			// The result channel may have been closed early BY the timeout
			// (the store aborting on queryCtx): a normal-looking loop exit
			// with an expired context is still an incomplete answer.
			if queryCtx.Err() != nil && !maxEventsHit.Load() && filterEventCount < filter.Limit {
				lg.DebugContext(queryCtx, "HTTP query filter ended early", "filter_idx", idx, "stage", "after_events",
					"events", filterEventCount, "reason", endReason())
				filterErrors[idx] = queryCtx.Err()
				return
			}

			filterResults[idx] = filterEvents
			filterDbElapsed[idx] = dbDuration
			filterEventCounts[idx] = filterEventCount
			filterElapsed[idx] = time.Since(filterStart)
		}()
	}

	wg.Wait()

	for _, events := range filterResults {
		for _, ev := range events {
			if len(allEvents) >= limits.MaxEvents {
				break
			}
			allEvents = append(allEvents, ev)
		}
		if len(allEvents) >= limits.MaxEvents {
			break
		}
	}

	filterInfo := ""
	totalDbTime := time.Duration(0)
	for i, elapsed := range filterElapsed {
		if elapsed == 0 && filterDbElapsed[i] == 0 {
			continue
		}
		if filterInfo != "" {
			filterInfo += ","
		}
		filterInfo += fmt.Sprintf("F%d:%v(db:%v,events:%d)", i, elapsed, filterDbElapsed[i], filterEventCounts[i])
		totalDbTime += filterDbElapsed[i]
	}

	// Set the appropriate headers
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache")

	// Serialize the response in advance to check its size and validity
	// Make sure allEvents is not nil; even when empty it must be an empty slice
	if allEvents == nil {
		allEvents = make([]*nostr.Event, 0)
	}

	failedFilters := 0
	for _, ferr := range filterErrors {
		if ferr != nil {
			failedFilters++
		}
	}

	response := QueryResponse{
		Code:          0,
		Msg:           fmt.Sprintf("getEventsSuccess (%d events)", len(allEvents)),
		Data:          allEvents,
		FailedFilters: failedFilters,
	}

	responseBytes, err := json.Marshal(response)
	if err != nil {
		sendErrorResponse("failed to serialize response: "+err.Error(), http.StatusOK, slog.LevelError)
		return
	}

	// Check the response size; if it is too large, return it in batches (the limit applies to the uncompressed data)
	untruncatedBytes := 0
	if len(responseBytes) > limits.MaxResponseBytes {
		untruncatedBytes = len(responseBytes)

		// If the response is too large, reduce the number of events step by step until the response size fits
		maxEvents := len(allEvents) / 2
		for maxEvents > 100 && len(responseBytes) > limits.MaxResponseBytes {
			truncatedResponse := QueryResponse{
				Code:          0,
				Msg:           fmt.Sprintf("getEventsSuccess (%d events, truncated from %d)", maxEvents, len(allEvents)),
				Data:          allEvents[:maxEvents],
				FailedFilters: failedFilters,
			}
			responseBytes, err = json.Marshal(truncatedResponse)
			if err != nil {
				sendErrorResponse("failed to serialize truncated response: "+err.Error(), http.StatusOK, slog.LevelError)
				return
			}
			maxEvents = maxEvents / 2
		}

		if len(responseBytes) > limits.MaxResponseBytes {
			sendErrorResponse("response too large, unable to reduce size", http.StatusOK, slog.LevelWarn)
			return
		}
	}

	useGzip := strings.Contains(strings.ToLower(req.Header.Get("Accept-Encoding")), "gzip")
	body := responseBytes
	originalSize := len(responseBytes)

	if useGzip {
		var buf bytes.Buffer
		gz := gzip.NewWriter(&buf)
		if _, err := gz.Write(responseBytes); err != nil {
			sendErrorResponse("failed to compress response: "+err.Error(), http.StatusOK, slog.LevelError)
			return
		}
		if err := gz.Close(); err != nil {
			sendErrorResponse("failed to finalize compressed response: "+err.Error(), http.StatusOK, slog.LevelError)
			return
		}
		body = buf.Bytes()
		w.Header().Set("Content-Encoding", "gzip")
	}

	// Set the Content-Length header
	w.Header().Set("Content-Length", fmt.Sprintf("%d", len(body)))

	// Write large responses in chunks to avoid I/O timeouts
	const CHUNK_SIZE = 32 * 1024 // slightly larger chunks, to suit the size after gzip
	totalWritten := 0

	// Set a longer write timeout (if supported)
	if conn, ok := w.(interface{ SetWriteDeadline(time.Time) error }); ok {
		conn.SetWriteDeadline(time.Now().Add(30 * time.Second))
	}

	clientGone := ""
writeLoop:
	for totalWritten < len(body) {
		// Abort only when the CLIENT is gone (req.Context). Our own request
		// timeout (ctx) must not discard the response: the partial results
		// carry failed_filters, and an empty body would leave the caller
		// unable to tell a timeout from a transport failure.
		select {
		case <-req.Context().Done():
			clientGone = "disconnected"
			break writeLoop
		default:
		}

		end := totalWritten + CHUNK_SIZE
		if end > len(body) {
			end = len(body)
		}

		chunkSize := end - totalWritten

		written, err := w.Write(body[totalWritten:end])
		if err != nil {
			// When a write fails the response has already started, so an error response can no longer be sent;
			// the client receives an incomplete response (it is gone or too slow)
			lg.DebugContext(ctx, "HTTP query: response write failed", "offset", totalWritten, "chunk_bytes", chunkSize, "error", errText(err))
			clientGone = "write_failed"
			break
		}

		totalWritten += written

		// Force a flush to make sure the data is sent
		if flusher, ok := w.(http.Flusher); ok {
			flusher.Flush()
		}

		// A longer pause, to give the network time to process
		if totalWritten < len(body) {
			time.Sleep(5 * time.Millisecond)
		}
	}

	// One summary line per request: DEBUG normally; INFO when slow or cut
	// at MaxEvents; WARN when filters failed or the response was truncated;
	// DEBUG again when the client left (its own doing).
	total := time.Since(requestStart)
	level := slog.LevelDebug
	switch {
	case clientGone != "":
	case failedFilters > 0 || untruncatedBytes > 0:
		level = slog.LevelWarn
	case total >= slowQueryThreshold || maxEventsHit.Load():
		level = slog.LevelInfo
	}
	lg.Log(ctx, level, "HTTP query served",
		"pubkey", logmask.Pubkey(userPubkey), "filters", len(filters), "events", len(allEvents),
		"bytes", len(body), "raw_bytes", originalSize, "written_bytes", totalWritten,
		"db_ms", totalDbTime.Milliseconds(), "total_ms", total.Milliseconds(),
		"failed_filters", failedFilters, "max_events_hit", maxEventsHit.Load(),
		"untruncated_bytes", untruncatedBytes, "client_gone", clientGone,
		"filter_timings", filterInfo)
}
func (s *Server) handleMessage(ctx context.Context, ws *WebSocket, message []byte, defaultStore eventstore.Store) {
	var notice string
	defer func() {
		if notice != "" {
			ws.WriteJSON(nostr.NoticeEnvelope(notice))
		}
	}()

	// JSON operation monitoring - handleMessage start
	atomic.AddInt64(&activeGoroutines, 1)
	defer atomic.AddInt64(&activeGoroutines, -1)

	atomic.AddInt64(&activeJSONOperations, 1)
	defer atomic.AddInt64(&activeJSONOperations, -1)

	var request []json.RawMessage
	if err := json.Unmarshal(message, &request); err != nil {
		// stop silently
		return
	}

	if len(request) < 2 {
		notice = "request has less than 2 parameters"
		return
	}

	var typ string
	json.Unmarshal(request[0], &typ)

	ctx = context.WithValue(ctx, AUTH_CONTEXT_KEY, ws)

	var store = defaultStore
	if typ == "REQ" || typ == "COUNT" {
		if reader := s.relay.ReaderStorage(ctx); reader != nil {
			store = reader
		}
	}

	switch typ {
	case "EVENT":
		notice = s.doEvent(ctx, ws, request, store)
	case "EVENTS":
		notice = s.doEvents(ctx, ws, request, store)
	case "COUNT":
		notice = s.doCount(ctx, ws, request, store)
	case "REQ":
		notice = s.doReq(ctx, ws, request, store)
	case "CLOSE":
		notice = s.doClose(ctx, ws, request, store)
	case "AUTH":
		notice = s.doAuth(ctx, ws, request, store)
	default:
		if cwh, ok := s.relay.(CustomWebSocketHandler); ok {
			cwh.HandleUnknownType(ws, typ, request)
		} else {
			notice = "unknown message type " + typ
		}
	}
}

func (s *Server) HandleWebsocket(w http.ResponseWriter, r *http.Request) {
	// Only set by GracefulShutdown (NOSTR_RELAY_GRACEFUL_SHUTDOWN=on) and
	// DrainWebsockets (NOSTR_RELAY_DRAIN_ON_ECS_STOP=on).
	if s.isDraining() {
		http.Error(w, "relay is shutting down", http.StatusServiceUnavailable)
		return
	}

	atomic.AddInt64(&activeWebSocketConnections, 1)

	traceID, rootTraceID := traceIDsFromHeaders(r.Header)
	// Create the base context
	ctx, cancel := context.WithCancel(context.Background())
	if traceID != "" || rootTraceID != "" {
		ctx = context.WithValue(ctx, traceIDContextKey, traceID)
		ctx = context.WithValue(ctx, rootTraceIDContextKey, rootTraceID)
	}
	lg := s.logger()

	conn, err := upgrader.Upgrade(w, r, nil)
	if err != nil {
		// a client handshake error; the upgrader has already answered it
		lg.DebugContext(ctx, "websocket upgrade failed", "error", errText(err))
		cancel()
		return
	}
	connectedAt := time.Now()

	s.clientsMu.Lock()
	s.clients[conn] = struct{}{}
	clientCount := len(s.clients)
	s.clientsMu.Unlock()
	ticker := time.NewTicker(pingPeriod)

	ws := challenge(conn)
	if diagLogVerbose {
		lg.DebugContext(ctx, "ws open", "ws", fmt.Sprintf("%p", ws), "conn", fmt.Sprintf("%p", conn))
	}

	if s.options.perConnectionLimiter != nil {
		ws.limiter = rate.NewLimiter(
			s.options.perConnectionLimiter.Limit(),
			s.options.perConnectionLimiter.Burst(),
		)
	}

	// Try to get the user pubkey from the request header and add it to the context
	userPubkey := r.Header.Get("pubkey")
	if userPubkey != "" {
		ctx = context.WithValue(ctx, "userPubkey", userPubkey)
	}
	ctx = context.WithValue(ctx, ClientIPContextKey, clientIPFromRequest(r))

	// One line per connection and one per disconnection. Client IPs are
	// deliberately not logged: the lines of one connection share the ws
	// pointer and the trace ids.
	lg.InfoContext(ctx, "ws connected", "ws", fmt.Sprintf("%p", ws), "clients", clientCount,
		"pubkey", logmask.Pubkey(userPubkey))
	var removedByWriter atomic.Int64

	// Get the User-Agent and add it to the context
	if userAgent := r.Header.Get("User-Agent"); userAgent != "" {
		ctx = context.WithValue(ctx, "userAgent", userAgent)
	}

	store := s.relay.Storage(ctx)

	// reader
	go func() {
		atomic.AddInt64(&activeGoroutines, 1)
		defer func() {
			atomic.AddInt64(&activeGoroutines, -1)

			listenersMutex.Lock()
			closingWS[ws] = struct{}{}
			listenersMutex.Unlock()

			cancel()
			ticker.Stop()
			s.clientsMu.Lock()
			if _, ok := s.clients[conn]; ok {
				conn.Close()
				delete(s.clients, conn)
				atomic.AddInt64(&activeWebSocketConnections, -1)
			}
			s.clientsMu.Unlock()
			removed := removeListener(ws, reasonDisconnect)
			lg.InfoContext(ctx, "ws disconnected", "ws", fmt.Sprintf("%p", ws),
				"pubkey", logmask.Pubkey(GetConnPubkey(ctx, ws)),
				"removed_subs", int64(removed)+removedByWriter.Load(),
				"duration_s", int64(time.Since(connectedAt)/time.Second))
		}()

		// a larger message closes the connection with 1009 (message too big)
		conn.SetReadLimit(s.Limits().MaxMessageBytes)
		conn.SetReadDeadline(time.Now().Add(pongWait))
		conn.SetPongHandler(func(string) error {
			conn.SetReadDeadline(time.Now().Add(pongWait))
			return nil
		})

		// NOSTR_RELAY_WS_READ_DECOUPLE=on: read continuously, rate-limit in a
		// separate consumer. Off (default) keeps the original loop below.
		if s.options.wsReadDecouple.Enabled {
			s.readLoopDecoupled(ctx, ws, conn, r, store)
			return
		}

		for {
			typ, message, err := conn.ReadMessage()
			if err != nil {
				listenersMutex.Lock()
				if _, ok := closingWS[ws]; !ok {
					closingWS[ws] = struct{}{}
					if diagLogVerbose {
						logMarkClosing(ctx, ws, "read_err", err)
					}
				}
				listenersMutex.Unlock()
				logUnexpectedClose(ctx, lg, ws, err)
				break
			}

			if ws.limiter != nil {
				// NOTE: Wait will throttle the requests.
				// To reject requests exceeding the limit, use if !ws.limiter.Allow()
				if err := ws.limiter.Wait(context.TODO()); err != nil {
					lg.WarnContext(ctx, "unexpected limiter error", "ws", fmt.Sprintf("%p", ws), "error", err.Error())
					continue
				}
			}

			if typ == websocket.PingMessage {
				ws.WriteMessage(websocket.PongMessage, nil)
				continue
			}

			go func(msg []byte) {
				atomic.AddInt64(&activeGoroutines, 1)
				defer atomic.AddInt64(&activeGoroutines, -1)
				defer s.recoverMessagePanic(ctx, ws)
				s.handleMessage(ctx, ws, msg, store)
			}(message)
		}
	}()

	// writer
	go func() {
		atomic.AddInt64(&activeGoroutines, 1)
		defer func() {
			atomic.AddInt64(&activeGoroutines, -1)
			listenersMutex.Lock()
			closingWS[ws] = struct{}{}
			listenersMutex.Unlock()
			cancel()
			ticker.Stop()
			conn.Close()
			removedByWriter.Add(int64(removeListener(ws, reasonDisconnect)))
		}()

		for {
			select {
			case <-ticker.C:
				err := conn.WriteControl(websocket.PingMessage, nil, time.Now().Add(writeWait))
				if err != nil {
					listenersMutex.Lock()
					if _, ok := closingWS[ws]; !ok {
						closingWS[ws] = struct{}{}
						if diagLogVerbose {
							logMarkClosing(ctx, ws, "ping_write_err", err)
						}
					}
					listenersMutex.Unlock()
					// the peer is gone (or too slow): an ordinary end of a connection
					lg.DebugContext(ctx, "ws ping failed; closing", "ws", fmt.Sprintf("%p", ws), "error", connErrText(err))
					return
				}
			case <-ctx.Done():
				return
			}
		}
	}()
}

func (s *Server) HandleNIP11(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")

	var info nip11.RelayInformationDocument
	if ifmer, ok := s.relay.(Informationer); ok {
		info = ifmer.GetNIP11InformationDocument()
	} else {
		supportedNIPs := []any{9, 11, 12, 15, 16, 20, 33}
		if _, ok := s.relay.(Auther); ok {
			supportedNIPs = append(supportedNIPs, 42)
		}
		if storage, ok := s.relay.(eventstore.Store); ok && storage != nil {
			if _, ok = storage.(EventCounter); ok {
				supportedNIPs = append(supportedNIPs, 45)
			}
		}

		info = nip11.RelayInformationDocument{
			Name:          s.relay.Name(),
			Description:   "relay powered by the relayer framework",
			PubKey:        "~",
			Contact:       "~",
			SupportedNIPs: supportedNIPs,
			Software:      "https://github.com/fiatjaf/relayer",
			Version:       "~",
		}
	}

	json.NewEncoder(w).Encode(info)
}

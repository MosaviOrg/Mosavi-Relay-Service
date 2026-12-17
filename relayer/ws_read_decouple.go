package relayer

// WebSocket read/rate-limit decoupling (NOSTR_RELAY_WS_READ_DECOUPLE=on).
//
// The original reader calls limiter.Wait between ReadMessage calls. Control
// frames (pong / close) are only processed inside ReadMessage, so a client
// that pipelines a few hundred REQs gets its pong stuck behind them and the
// read deadline (pongWait) expires: the relay drops a healthy client, which
// then reconnects and re-sends everything (OPS-1116-RECONN).
//
// With decoupling on, the reader only reads frames (so pong / ping / close and
// the read deadline are handled on time) and appends text messages to a
// bounded per-connection inbox. A consumer goroutine pops the inbox, applies
// the same per-connection limiter and dispatches handleMessage exactly like
// the original loop.
//
// Inbox rules:
//   - A REQ whose subscription id is already pending in the inbox replaces the
//     pending one (removed, new one appended at the tail so it still runs after
//     any CLOSE queued in between). NIP-01: a REQ with an existing id replaces
//     the subscription, so the older pending REQ would only be overwritten.
//   - The inbox is bounded by message count (QueueMax) and by total bytes
//     (QueueMaxBytes). A single message larger than QueueMaxBytes is still
//     accepted when the inbox is empty, so per-connection memory stays below
//     QueueMaxBytes + one message (MaxMessageBytes, enforced by SetReadLimit).
//   - When the inbox is full the message is rejected without closing the
//     connection: REQ/COUNT -> CLOSED "rate-limited: slow down", EVENT -> OK
//     false "rate-limited: slow down", others -> NOTICE.
//   - Rejected and replaced messages both count as pressure; once
//     OverflowDisconnectPerMin of them happen within one minute the connection
//     is closed with 1008 (policy violation), so endlessly replacing the same
//     id cannot bypass the limit either.
//   - The reader never blocks on a full inbox: blocking would stop
//     ReadMessage again, which is exactly what starves pong / close.

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/MosaviOrg/Mosavi-Eventstore"
	"github.com/MosaviOrg/Mosavi-Relay-Service/relayer/v2/internal/logmask"
	"github.com/fasthttp/websocket"
	"github.com/nbd-wtf/go-nostr"
)

const (
	DefaultWSQueueMax                 = 64
	DefaultWSQueueMaxBytes            = 4 << 20 // 4 MiB
	DefaultWSOverflowDisconnectPerMin = 600

	rateLimitedReason = "rate-limited: slow down"
)

// WSReadDecoupleConfig configures the decoupled reader. Zero value = off.
type WSReadDecoupleConfig struct {
	Enabled bool
	// QueueMax is the number of pending messages per connection.
	QueueMax int
	// QueueMaxBytes caps the total size of pending messages per connection.
	QueueMaxBytes int
	// MaxMessageBytes is the websocket read limit while decoupling is on
	// (0 keeps the server's Limits.MaxMessageBytes).
	MaxMessageBytes int64
	// OverflowDisconnectPerMin closes the connection (1008) once this many
	// messages were rejected or replaced within one minute. 0 never disconnects.
	OverflowDisconnectPerMin int
}

func WithWSReadDecouple(cfg WSReadDecoupleConfig) Option {
	return func(o *Options) {
		if cfg.QueueMax <= 0 {
			cfg.QueueMax = DefaultWSQueueMax
		}
		if cfg.QueueMaxBytes <= 0 {
			cfg.QueueMaxBytes = DefaultWSQueueMaxBytes
		}
		if cfg.MaxMessageBytes < 0 {
			cfg.MaxMessageBytes = 0
		}
		if cfg.OverflowDisconnectPerMin < 0 {
			cfg.OverflowDisconnectPerMin = 0
		}
		o.wsReadDecouple = cfg
	}
}

type inboxItem struct {
	msg   []byte
	typ   string
	subID string
}

type pushResult int

const (
	pushQueued pushResult = iota
	pushReplaced
	pushOverflow
)

type wsInbox struct {
	mu       sync.Mutex
	items    []inboxItem
	bytes    int
	max      int
	maxBytes int
	notify   chan struct{}
}

func newWSInbox(max, maxBytes int) *wsInbox {
	if max <= 0 {
		max = DefaultWSQueueMax
	}
	if maxBytes <= 0 {
		maxBytes = DefaultWSQueueMaxBytes
	}
	return &wsInbox{max: max, maxBytes: maxBytes, notify: make(chan struct{}, 1)}
}

func (q *wsInbox) push(it inboxItem) pushResult {
	q.mu.Lock()
	// at most one pending REQ per id is kept, so one match is enough
	old := -1
	if it.typ == "REQ" && it.subID != "" {
		for i := range q.items {
			if q.items[i].typ == "REQ" && q.items[i].subID == it.subID {
				old = i
				break
			}
		}
	}
	count, size := len(q.items)+1, q.bytes+len(it.msg)
	if old >= 0 {
		count--
		size -= len(q.items[old].msg)
	}
	// an oversized single message is let through only into an empty inbox
	if count > q.max || (size > q.maxBytes && count > 1) {
		q.mu.Unlock()
		return pushOverflow
	}
	res := pushQueued
	if old >= 0 {
		q.items = append(q.items[:old], q.items[old+1:]...)
		res = pushReplaced
	}
	q.items = append(q.items, it)
	q.bytes = size
	depth := int64(len(q.items))
	q.mu.Unlock()

	for {
		cur := inboxStats.maxDepth.Load()
		if depth <= cur || inboxStats.maxDepth.CompareAndSwap(cur, depth) {
			break
		}
	}
	select {
	case q.notify <- struct{}{}:
	default:
	}
	return res
}

func (q *wsInbox) pop(ctx context.Context) (inboxItem, bool) {
	for {
		q.mu.Lock()
		if len(q.items) > 0 {
			it := q.items[0]
			q.items[0] = inboxItem{}
			q.items = q.items[1:]
			q.bytes -= len(it.msg)
			q.mu.Unlock()
			return it, true
		}
		q.mu.Unlock()
		select {
		case <-q.notify:
		case <-ctx.Done():
			return inboxItem{}, false
		}
	}
}

func (q *wsInbox) len() int {
	q.mu.Lock()
	defer q.mu.Unlock()
	return len(q.items)
}

// parseEnvelopeHead reads only the envelope type and, for REQ/COUNT/CLOSE,
// the subscription id. Anything unparsable yields "" and is queued as-is
// (handleMessage drops it silently, as before).
func parseEnvelopeHead(msg []byte) (typ, subID string) {
	dec := json.NewDecoder(bytes.NewReader(msg))
	tok, err := dec.Token()
	if err != nil || tok != json.Delim('[') {
		return "", ""
	}
	tok, err = dec.Token()
	s, ok := tok.(string)
	if err != nil || !ok {
		return "", ""
	}
	typ = s
	switch typ {
	case "REQ", "COUNT", "CLOSE":
		tok, err = dec.Token()
		if id, ok := tok.(string); err == nil && ok {
			subID = id
		}
	}
	return typ, subID
}

// ---- per-minute aggregated stats (one log line per minute at most) ----

var inboxStats struct {
	enqueued            atomic.Int64
	mergedReq           atomic.Int64
	overflowReq         atomic.Int64
	overflowEvent       atomic.Int64
	overflowOther       atomic.Int64
	overflowDisconnects atomic.Int64
	maxDepth            atomic.Int64
}

var inboxStatsOnce sync.Once

func startInboxStatsLogger() {
	inboxStatsOnce.Do(func() {
		go func() {
			t := time.NewTicker(time.Minute)
			defer t.Stop()
			for range t.C {
				logInboxStats()
			}
		}()
	})
}

// logInboxStats resets the counters and logs them if anything was merged,
// rejected or disconnected in the window. Returns the line (for tests).
func logInboxStats() string {
	enq := inboxStats.enqueued.Swap(0)
	merged := inboxStats.mergedReq.Swap(0)
	ovReq := inboxStats.overflowReq.Swap(0)
	ovEv := inboxStats.overflowEvent.Swap(0)
	ovOther := inboxStats.overflowOther.Swap(0)
	disc := inboxStats.overflowDisconnects.Swap(0)
	depth := inboxStats.maxDepth.Swap(0)
	if merged == 0 && ovReq == 0 && ovEv == 0 && ovOther == 0 && disc == 0 {
		return ""
	}
	line := "ws_inbox_stats window=1m enqueued=" + itoa(enq) +
		" merged_req=" + itoa(merged) +
		" overflow_req=" + itoa(ovReq) +
		" overflow_event=" + itoa(ovEv) +
		" overflow_other=" + itoa(ovOther) +
		" overflow_disconnects=" + itoa(disc) +
		" max_depth=" + itoa(depth)
	// merges alone are the inbox doing its job (INFO); rejected messages and
	// disconnects mean clients were refused (WARN)
	level := slog.LevelInfo
	if ovReq > 0 || ovEv > 0 || ovOther > 0 || disc > 0 {
		level = slog.LevelWarn
	}
	packageLogger().Log(context.Background(), level, "ws_inbox_stats", "window", "1m",
		"enqueued", enq, "merged_req", merged, "overflow_req", ovReq, "overflow_event", ovEv,
		"overflow_other", ovOther, "overflow_disconnects", disc, "max_depth", depth)
	return line
}

func itoa(v int64) string { return strconv.FormatInt(v, 10) }

// ---- reader / consumer ----

func (s *Server) readLoopDecoupled(ctx context.Context, ws *WebSocket, conn *websocket.Conn, r *http.Request, store eventstore.Store) {
	cfg := s.options.wsReadDecouple
	startInboxStatsLogger()

	if cfg.MaxMessageBytes > 0 {
		conn.SetReadLimit(cfg.MaxMessageBytes)
	}
	q := newWSInbox(cfg.QueueMax, cfg.QueueMaxBytes)
	go s.consumeInbox(ctx, ws, q, store)

	// pressure = rejected + replaced messages in the current one-minute window
	windowStart := time.Now()
	pressure := 0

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
			logUnexpectedClose(ctx, s.logger(), ws, err)
			return
		}

		if typ == websocket.PingMessage {
			ws.WriteMessage(websocket.PongMessage, nil)
			continue
		}

		head, subID := parseEnvelopeHead(message)
		switch q.push(inboxItem{msg: message, typ: head, subID: subID}) {
		case pushQueued:
			inboxStats.enqueued.Add(1)
			continue
		case pushReplaced:
			inboxStats.enqueued.Add(1)
			inboxStats.mergedReq.Add(1)
		case pushOverflow:
			s.rejectOverflow(ws, message, head, subID)
		}

		now := time.Now()
		if now.Sub(windowStart) > time.Minute {
			windowStart = now
			pressure = 0
		}
		pressure++
		if cfg.OverflowDisconnectPerMin > 0 && pressure >= cfg.OverflowDisconnectPerMin {
			inboxStats.overflowDisconnects.Add(1)
			s.logger().WarnContext(ctx, "ws inbox overflow: disconnecting client", "ws", fmt.Sprintf("%p", ws),
				"rejected_or_replaced", pressure, "window", "1m", "pubkey", logmask.Pubkey(GetConnPubkey(ctx, ws)))
			conn.WriteControl(websocket.CloseMessage,
				websocket.FormatCloseMessage(websocket.ClosePolicyViolation, "rate-limited: too many messages"),
				time.Now().Add(writeWait))
			listenersMutex.Lock()
			closingWS[ws] = struct{}{}
			listenersMutex.Unlock()
			return
		}
	}
}

// rejectOverflow answers a message that did not fit in the inbox. The write
// runs in its own goroutine so a slow client cannot stall the reader (the
// original loop also writes from per-message goroutines).
func (s *Server) rejectOverflow(ws *WebSocket, message []byte, typ, subID string) {
	var reply any
	switch {
	case (typ == "REQ" || typ == "COUNT") && subID != "":
		inboxStats.overflowReq.Add(1)
		reply = nostr.ClosedEnvelope{SubscriptionID: subID, Reason: rateLimitedReason}
	case typ == "EVENT":
		inboxStats.overflowEvent.Add(1)
		var req []json.RawMessage
		var evt struct {
			ID string `json:"id"`
		}
		if json.Unmarshal(message, &req) == nil && len(req) >= 2 {
			json.Unmarshal(req[len(req)-1], &evt)
		}
		reply = nostr.OKEnvelope{EventID: evt.ID, OK: false, Reason: rateLimitedReason}
	default:
		inboxStats.overflowOther.Add(1)
		reply = nostr.NoticeEnvelope(rateLimitedReason)
	}
	go ws.WriteJSON(reply)
}

func (s *Server) consumeInbox(ctx context.Context, ws *WebSocket, q *wsInbox, store eventstore.Store) {
	atomic.AddInt64(&activeGoroutines, 1)
	defer atomic.AddInt64(&activeGoroutines, -1)
	for {
		it, ok := q.pop(ctx)
		if !ok {
			return
		}
		if ws.limiter != nil {
			if err := ws.limiter.Wait(ctx); err != nil {
				return // connection gone
			}
		}
		go func(msg []byte) {
			atomic.AddInt64(&activeGoroutines, 1)
			defer atomic.AddInt64(&activeGoroutines, -1)
			defer s.recoverMessagePanic(ctx, ws)
			s.handleMessage(ctx, ws, msg, store)
		}(it.msg)
	}
}

package relayer

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/fasthttp/websocket"
	"github.com/nbd-wtf/go-nostr"
)

// ---- helpers ----

// shrinkPongWait makes the read deadline small so the pong starvation of the
// original reader shows up within a test run.
func shrinkPongWait(t *testing.T, d time.Duration) {
	t.Helper()
	oldWait, oldPing := pongWait, pingPeriod
	pongWait, pingPeriod = d, d/2
	t.Cleanup(func() { pongWait, pingPeriod = oldWait, oldPing })
}

func startWSServer(t *testing.T, opts ...Option) *Server {
	t.Helper()
	s, err := NewServer(&testRelay{store: &fakeStore{}}, opts...)
	if err != nil {
		t.Fatal(err)
	}
	started := make(chan bool)
	errCh := make(chan error, 1)
	go func() { errCh <- s.Start("127.0.0.1", 0, started) }()
	select {
	case <-started:
	case err := <-errCh:
		t.Fatalf("start: %v", err)
	}
	t.Cleanup(func() {
		if s.httpServer != nil {
			s.httpServer.Close()
		}
		s.clientsMu.Lock()
		for c := range s.clients {
			c.Close()
		}
		s.clientsMu.Unlock()
	})
	return s
}

// wsClient reads continuously (so the default ping handler answers pings)
// and records every text frame and the terminating error.
type wsClient struct {
	conn *websocket.Conn

	mu       sync.Mutex
	frames   [][]json.RawMessage
	err      error
	errAt    time.Time
	finished chan struct{}
}

func dialWS(t *testing.T, s *Server, read bool) *wsClient {
	t.Helper()
	conn, _, err := websocket.DefaultDialer.Dial("ws://"+s.Addr, nil)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	c := &wsClient{conn: conn, finished: make(chan struct{})}
	t.Cleanup(func() { conn.Close() })
	if read {
		go c.readLoop()
	}
	return c
}

func (c *wsClient) readLoop() {
	defer close(c.finished)
	for {
		_, msg, err := c.conn.ReadMessage()
		if err != nil {
			c.mu.Lock()
			c.err, c.errAt = err, time.Now()
			c.mu.Unlock()
			return
		}
		var env []json.RawMessage
		if json.Unmarshal(msg, &env) == nil {
			c.mu.Lock()
			c.frames = append(c.frames, env)
			c.mu.Unlock()
		}
	}
}

func (c *wsClient) send(t *testing.T, v any) {
	t.Helper()
	b, _ := json.Marshal(v)
	if err := c.conn.WriteMessage(websocket.TextMessage, b); err != nil {
		t.Fatalf("write: %v", err)
	}
}

func (c *wsClient) alive() bool {
	select {
	case <-c.finished:
		return false
	default:
		return true
	}
}

// count returns how many frames of the given type (and reason prefix) arrived.
func (c *wsClient) count(typ, reasonPrefix string) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	n := 0
	for _, f := range c.frames {
		var ft string
		json.Unmarshal(f[0], &ft)
		if ft != typ {
			continue
		}
		if reasonPrefix == "" {
			n++
			continue
		}
		var reason string
		json.Unmarshal(f[len(f)-1], &reason)
		if strings.HasPrefix(reason, reasonPrefix) {
			n++
		}
	}
	return n
}

func reqMsg(id string) []any {
	return []any{"REQ", id, map[string]any{"kinds": []int{1}, "limit": 1}}
}

// floodLikeAndroid180 sends 300 REQs the way the 1.8.0 client does: two
// subscription ids repeated 150 times each, back to back.
func floodLikeAndroid180(t *testing.T, c *wsClient) {
	for i := 0; i < 150; i++ {
		c.send(t, reqMsg("batch-sub"))
		c.send(t, reqMsg("giftwrap-sub"))
	}
}

// ---- off: unchanged behaviour (pong starved, connection dropped) ----

func TestWSDecoupleOff_FloodStillTimesOut(t *testing.T) {
	shrinkPongWait(t, 600*time.Millisecond)
	s := startWSServer(t, WithPerConnectionLimiter(5, 1))
	if s.options.wsReadDecouple.Enabled {
		t.Fatal("decouple must default to off")
	}
	c := dialWS(t, s, true)
	floodLikeAndroid180(t, c)

	select {
	case <-c.finished:
	case <-time.After(5 * time.Second):
		t.Fatal("off mode: expected the original reader to hit the read deadline and disconnect")
	}
}

func TestWSDecoupleOff_NormalREQ(t *testing.T) {
	s := startWSServer(t, WithPerConnectionLimiter(5, 1))
	c := dialWS(t, s, true)
	c.send(t, reqMsg("one"))
	waitFor(t, 3*time.Second, func() bool { return c.count("EOSE", "") == 1 })
}

// ---- on: pong handled during a flood, duplicates merged ----

func TestWSDecoupleOn_FloodKeepsConnectionAndMerges(t *testing.T) {
	shrinkPongWait(t, 600*time.Millisecond)
	s := startWSServer(t, WithPerConnectionLimiter(5, 1),
		WithWSReadDecouple(WSReadDecoupleConfig{Enabled: true, QueueMax: 64,
			OverflowDisconnectPerMin: DefaultWSOverflowDisconnectPerMin}))
	logInboxStats() // reset counters
	c := dialWS(t, s, true)
	floodLikeAndroid180(t, c)

	// 5 x pongWait: the original reader would have been dropped long ago.
	time.Sleep(3 * time.Second)
	if !c.alive() {
		c.mu.Lock()
		defer c.mu.Unlock()
		t.Fatalf("on mode: connection dropped during flood: %v", c.err)
	}
	if n := s.clientCount(); n != 1 {
		t.Fatalf("server clients = %d, want 1", n)
	}
	// Each id was executed only a handful of times instead of 150 times.
	eose := c.count("EOSE", "")
	if eose < 2 || eose > 10 {
		t.Fatalf("EOSE count = %d, want 2..10 (duplicates merged)", eose)
	}
	if line := logInboxStats(); !strings.Contains(line, "merged_req=") {
		t.Fatalf("expected merged stats line, got %q", line)
	}
}

func TestWSDecoupleOn_QueueFullRejectsWithoutDisconnect(t *testing.T) {
	shrinkPongWait(t, 600*time.Millisecond)
	s := startWSServer(t, WithPerConnectionLimiter(5, 1),
		WithWSReadDecouple(WSReadDecoupleConfig{Enabled: true, QueueMax: 4, OverflowDisconnectPerMin: 0}))
	c := dialWS(t, s, true)
	for i := 0; i < 300; i++ {
		c.send(t, reqMsg(fmt.Sprintf("distinct-%d", i)))
	}
	ev := &nostr.Event{Kind: 1, CreatedAt: 1760000000, Content: "x", Tags: nostr.Tags{}}
	ev.Sign("0000000000000000000000000000000000000000000000000000000000000001")
	c.send(t, []any{"EVENT", ev})

	time.Sleep(3 * time.Second)
	if !c.alive() {
		t.Fatalf("connection must stay open while rejecting: %v", c.err)
	}
	if n := c.count("CLOSED", "rate-limited:"); n < 200 {
		t.Fatalf("rate-limited CLOSED = %d, want most of the 300 REQs rejected", n)
	}
	if n := c.count("OK", "rate-limited:"); n != 1 {
		t.Fatalf("rate-limited OK for EVENT = %d, want 1", n)
	}
}

func TestWSDecoupleOn_PersistentOverflowDisconnects(t *testing.T) {
	s := startWSServer(t, WithPerConnectionLimiter(5, 1),
		WithWSReadDecouple(WSReadDecoupleConfig{Enabled: true, QueueMax: 2, OverflowDisconnectPerMin: 20}))
	c := dialWS(t, s, true)
	for i := 0; i < 100; i++ {
		if err := c.conn.WriteMessage(websocket.TextMessage, mustJSON(reqMsg(fmt.Sprintf("x-%d", i)))); err != nil {
			break // server already closed
		}
	}
	select {
	case <-c.finished:
	case <-time.After(5 * time.Second):
		t.Fatal("expected disconnect after persistent overflow")
	}
	var ce *websocket.CloseError
	if !errors.As(c.err, &ce) || ce.Code != websocket.ClosePolicyViolation {
		t.Fatalf("close error = %v, want 1008", c.err)
	}
}

// ---- inbox unit tests ----

func TestInboxSameSubIDReplacesPending(t *testing.T) {
	q := newWSInbox(8, 1<<20)
	push := func(typ, id, body string) pushResult {
		return q.push(inboxItem{msg: []byte(body), typ: typ, subID: id})
	}
	if push("REQ", "a", "a1") != pushQueued || push("REQ", "b", "b1") != pushQueued {
		t.Fatal("first pushes must queue")
	}
	if push("CLOSE", "a", "close-a") != pushQueued {
		t.Fatal("CLOSE must queue")
	}
	if push("REQ", "a", "a2") != pushReplaced {
		t.Fatal("second REQ a must replace the pending one")
	}
	var got []string
	for q.len() > 0 {
		it, _ := q.pop(t.Context())
		got = append(got, string(it.msg))
	}
	// a1 dropped; a2 still runs after the CLOSE that preceded it.
	if want := "b1,close-a,a2"; strings.Join(got, ",") != want {
		t.Fatalf("order = %v, want %s", got, want)
	}
}

func TestInboxOverflowAndReplaceWhenFull(t *testing.T) {
	q := newWSInbox(2, 1<<20)
	q.push(inboxItem{typ: "REQ", subID: "a"})
	q.push(inboxItem{typ: "REQ", subID: "b"})
	if q.push(inboxItem{typ: "REQ", subID: "c"}) != pushOverflow {
		t.Fatal("new id on a full inbox must overflow")
	}
	if q.push(inboxItem{typ: "REQ", subID: "a"}) != pushReplaced {
		t.Fatal("replacing a pending id must succeed even when full")
	}
	if q.len() != 2 {
		t.Fatalf("len = %d, want 2", q.len())
	}
}

func TestInboxByteBudget(t *testing.T) {
	q := newWSInbox(64, 100)
	msg := func(n int) []byte { return make([]byte, n) }
	if q.push(inboxItem{msg: msg(500), typ: "EVENT"}) != pushQueued {
		t.Fatal("a single oversized message must pass into an empty inbox")
	}
	if q.push(inboxItem{msg: msg(1), typ: "EVENT"}) != pushOverflow {
		t.Fatal("nothing else fits while the oversized message is pending")
	}
	q.pop(t.Context())
	if q.bytes != 0 {
		t.Fatalf("bytes after pop = %d, want 0", q.bytes)
	}
	if q.push(inboxItem{msg: msg(60), typ: "REQ", subID: "a"}) != pushQueued {
		t.Fatal("60 bytes must fit")
	}
	if q.push(inboxItem{msg: msg(60), typ: "REQ", subID: "b"}) != pushOverflow {
		t.Fatal("120 bytes must exceed the 100 byte budget")
	}
	// replacing a pending id frees its bytes first
	if q.push(inboxItem{msg: msg(90), typ: "REQ", subID: "a"}) != pushReplaced || q.bytes != 90 {
		t.Fatalf("replace within budget failed, bytes=%d", q.bytes)
	}
	// a replacement that would not fit is rejected and the old one is kept
	q.push(inboxItem{msg: msg(5), typ: "REQ", subID: "c"})
	if q.push(inboxItem{msg: msg(99), typ: "REQ", subID: "a"}) != pushOverflow || q.len() != 2 || q.bytes != 95 {
		t.Fatalf("oversized replacement: len=%d bytes=%d", q.len(), q.bytes)
	}
}

func bigReq(id string, pad int) []any {
	return []any{"REQ", id, map[string]any{"kinds": []int{1}, "limit": 1, "search": strings.Repeat("x", pad)}}
}

func TestWSDecoupleOn_LargeMessagesHitByteBudget(t *testing.T) {
	shrinkPongWait(t, 600*time.Millisecond)
	s := startWSServer(t, WithPerConnectionLimiter(5, 1),
		WithWSReadDecouple(WSReadDecoupleConfig{Enabled: true, QueueMax: 64, QueueMaxBytes: 64 << 10}))
	c := dialWS(t, s, true)
	// 50 x 32 KiB: the count limit (64) is never reached, the byte budget
	// (64 KiB) is.
	for i := 0; i < 50; i++ {
		c.send(t, bigReq(fmt.Sprintf("big-%d", i), 32<<10))
	}
	time.Sleep(3 * time.Second)
	if !c.alive() {
		t.Fatalf("connection must stay open: %v", c.err)
	}
	if n := c.count("CLOSED", "rate-limited:"); n < 40 {
		t.Fatalf("rate-limited CLOSED = %d, want >= 40 of 50 rejected by the byte budget", n)
	}
}

func TestWSDecoupleOn_ReplacementCountsTowardDisconnect(t *testing.T) {
	s := startWSServer(t, WithPerConnectionLimiter(5, 1),
		WithWSReadDecouple(WSReadDecoupleConfig{Enabled: true, QueueMax: 64, OverflowDisconnectPerMin: 50}))
	c := dialWS(t, s, true)
	for i := 0; i < 200; i++ {
		if err := c.conn.WriteMessage(websocket.TextMessage, mustJSON(reqMsg("same"))); err != nil {
			break
		}
	}
	select {
	case <-c.finished:
	case <-time.After(5 * time.Second):
		t.Fatal("endless replacement of one id must count toward the disconnect threshold")
	}
	var ce *websocket.CloseError
	if !errors.As(c.err, &ce) || ce.Code != websocket.ClosePolicyViolation {
		t.Fatalf("close error = %v, want 1008", c.err)
	}
}

func TestWSReadLimit_OnLowered_OffUnchanged(t *testing.T) {
	big := bigReq("big", 4<<10) // ~4 KiB message

	off := startWSServer(t, WithPerConnectionLimiter(5, 1))
	c := dialWS(t, off, true)
	c.send(t, big)
	waitFor(t, 3*time.Second, func() bool { return c.count("EOSE", "") == 1 })

	on := startWSServer(t, WithPerConnectionLimiter(5, 1),
		WithWSReadDecouple(WSReadDecoupleConfig{Enabled: true, MaxMessageBytes: 1024}))
	c2 := dialWS(t, on, true)
	c2.send(t, big)
	select {
	case <-c2.finished:
	case <-time.After(3 * time.Second):
		t.Fatal("on: message above MaxMessageBytes must close the connection")
	}
	var ce *websocket.CloseError
	if !errors.As(c2.err, &ce) || ce.Code != websocket.CloseMessageTooBig {
		t.Fatalf("close error = %v, want 1009", c2.err)
	}
}

func TestParseEnvelopeHead(t *testing.T) {
	cases := []struct{ in, typ, id string }{
		{`["REQ","s1",{"kinds":[1]}]`, "REQ", "s1"},
		{`["CLOSE","s1"]`, "CLOSE", "s1"},
		{`["COUNT","c",{}]`, "COUNT", "c"},
		{`["EVENT",{"id":"x"}]`, "EVENT", ""},
		{`not json`, "", ""},
		{`{"a":1}`, "", ""},
	}
	for _, c := range cases {
		typ, id := parseEnvelopeHead([]byte(c.in))
		if typ != c.typ || id != c.id {
			t.Errorf("%s -> (%q,%q), want (%q,%q)", c.in, typ, id, c.typ, c.id)
		}
	}
}

// ---- graceful shutdown ----

func TestGracefulShutdown_BatchedDropWithinWindow(t *testing.T) {
	s := startWSServer(t)
	const n = 6
	clients := make([]*wsClient, n)
	for i := range clients {
		clients[i] = dialWS(t, s, true)
	}
	waitFor(t, 2*time.Second, func() bool { return s.clientCount() == n })

	window := 1500 * time.Millisecond
	start := time.Now()
	res := s.GracefulShutdown(t.Context(), GracefulShutdownConfig{Window: window, Batches: 3})
	if res.Conns != n || res.Closed != n || res.Forced != 0 {
		t.Fatalf("result = %+v", res)
	}
	if res.Elapsed > window+500*time.Millisecond {
		t.Fatalf("elapsed %s exceeds window %s", res.Elapsed, window)
	}
	var first, last time.Time
	for i, c := range clients {
		<-c.finished
		requireDropped(t, i, c.err) // TCP close, no Close 1001 frame
		if d := c.errAt.Sub(start); d > window {
			t.Fatalf("client %d disconnected after %s, window %s", i, d, window)
		}
		if first.IsZero() || c.errAt.Before(first) {
			first = c.errAt
		}
		if c.errAt.After(last) {
			last = c.errAt
		}
	}
	// 3 batches over 60% of 1.5s: slots of 300ms, batch 0 ends before 300ms,
	// batch 2 starts at 600ms, so the spread is at least 300ms.
	if spread := last.Sub(first); spread < 250*time.Millisecond {
		t.Fatalf("disconnects not spread: %s", spread)
	}
	// listener closed: new connections are refused
	if _, _, err := websocket.DefaultDialer.Dial("ws://"+s.Addr, nil); err == nil {
		t.Fatal("new connection accepted after shutdown")
	}
}

// A peer that never reads (and would never answer a Close frame) is dropped
// in its batch like any other; nothing waits for the window to end.
func TestGracefulShutdown_DropsUnresponsivePeers(t *testing.T) {
	s := startWSServer(t)
	dialWS(t, s, false) // never reads
	ok := dialWS(t, s, true)
	waitFor(t, 2*time.Second, func() bool { return s.clientCount() == 2 })

	window := 800 * time.Millisecond
	res := s.GracefulShutdown(t.Context(), GracefulShutdownConfig{Window: window, Batches: 2})
	if res.Conns != 2 || res.Closed != 2 || res.Forced != 0 {
		t.Fatalf("result = %+v", res)
	}
	if res.Elapsed > window {
		t.Fatalf("elapsed %s exceeds window %s", res.Elapsed, window)
	}
	<-ok.finished
	requireDropped(t, 1, ok.err)
	waitFor(t, 2*time.Second, func() bool { return s.clientCount() == 0 })
}

func TestDrainingRefusesUpgrade(t *testing.T) {
	s, err := NewServer(&testRelay{store: &fakeStore{}})
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("Upgrade", "websocket")

	s.draining.Store(true)
	rec := httptest.NewRecorder()
	s.ServeHTTP(rec, req)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("draining: status = %d, want 503", rec.Code)
	}
}

// ---- small utils ----

func waitFor(t *testing.T, d time.Duration, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("condition not met in time")
}

func mustJSON(v any) []byte {
	b, _ := json.Marshal(v)
	return b
}

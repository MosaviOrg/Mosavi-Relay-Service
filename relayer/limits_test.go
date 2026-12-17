package relayer

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/fasthttp/websocket"
	"github.com/nbd-wtf/go-nostr"
)

// One client could exhaust the relay: a 500 MB WebSocket read limit, EVENTS
// batches of any size, any number of subscriptions per connection, and HTTP
// /query requests with an unbounded body and filter count that did not wait
// for the database concurrency limit. Each is bounded now (relayer.Limits,
// HTTP query limits), with a clear refusal.

// waitClose reads until the connection ends and returns the close error.
func waitClose(t *testing.T, conn *websocket.Conn) error {
	t.Helper()
	conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	for {
		if _, _, err := conn.ReadMessage(); err != nil {
			return err
		}
	}
}

func TestWSMessageLimitDefault(t *testing.T) {
	s := startWSServer(t)
	c := dialWS(t, s, false)
	big := bytes.Repeat([]byte("x"), DefaultMaxMessageBytes+1)
	if err := c.conn.WriteMessage(websocket.TextMessage, big); err != nil {
		t.Fatalf("write: %v", err)
	}
	err := waitClose(t, c.conn)
	var ce *websocket.CloseError
	if !errors.As(err, &ce) || ce.Code != websocket.CloseMessageTooBig {
		t.Fatalf("a message over %d bytes: err = %v, want close 1009", DefaultMaxMessageBytes, err)
	}
}

func TestWSMessageLimitConfigured(t *testing.T) {
	s := startWSServer(t, WithLimits(Limits{MaxMessageBytes: 2048}))
	c := dialWS(t, s, true)
	c.send(t, reqMsg("small")) // well under the limit: served
	deadline := time.Now().Add(3 * time.Second)
	for c.count("EOSE", "") == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if c.count("EOSE", "") != 1 {
		t.Fatal("a small REQ was not served")
	}
	if err := c.conn.WriteMessage(websocket.TextMessage, bytes.Repeat([]byte("y"), 4096)); err != nil {
		t.Fatalf("write: %v", err)
	}
	select {
	case <-c.finished:
	case <-time.After(5 * time.Second):
		t.Fatal("connection not closed after an oversized message")
	}
	var ce *websocket.CloseError
	if !errors.As(c.err, &ce) || ce.Code != websocket.CloseMessageTooBig {
		t.Fatalf("err = %v, want close 1009", c.err)
	}
}

func TestEventsBatchLimit(t *testing.T) {
	sk := nostr.GeneratePrivateKey()
	batch := func(n int) []*nostr.Event {
		evs := make([]*nostr.Event, n)
		for i := range evs {
			evs[i] = signedEvent(t, sk, 1, "batch-limit-"+itoa(int64(i)))
		}
		return evs
	}

	t.Run("default", func(t *testing.T) {
		store := &fakeStore{}
		s, _ := newTestServer(t, store)
		out := s.IngestEvents(context.Background(), store, batch(DefaultMaxBatchEvents+1))
		if !out.Aborted || !strings.HasPrefix(out.AbortReason, "invalid: too many events in one batch") {
			t.Fatalf("a batch over the default: aborted=%v reason=%q results=%d", out.Aborted, out.AbortReason, len(out.Results))
		}
		if n := atomic.LoadInt32(&store.saveCalls); n != 0 {
			t.Fatalf("saves = %d, want 0", n)
		}
		if out := s.IngestEvents(context.Background(), store, batch(2)); out.Aborted {
			t.Fatalf("a client batch of 2 was refused: %+v", out)
		}
	})

	t.Run("configured, over the WebSocket", func(t *testing.T) {
		s := startWSServer(t, WithLimits(Limits{MaxBatchEvents: 3}))
		c := dialWS(t, s, true)
		c.send(t, []any{"EVENTS", batch(4)})
		c.send(t, []any{"EVENTS", batch(3)})
		deadline := time.Now().Add(3 * time.Second)
		for c.count("OK", "") < 5 && time.Now().Before(deadline) {
			time.Sleep(10 * time.Millisecond)
		}
		if n := c.count("OK", "invalid: too many events in one batch (4, max 3)"); n != 1 {
			t.Fatalf("refusals = %d, want 1 (frames %d)", n, len(c.frames))
		}
		if n := c.count("OK", "batch processed"); n != 1 {
			t.Fatalf("a batch at the limit was not processed (%d)", n)
		}
	})
}

func TestSubscriptionLimits(t *testing.T) {
	s := startWSServer(t, WithLimits(Limits{MaxSubscriptions: 2}))
	c := dialWS(t, s, true)
	waitFor := func(typ, prefix string, n int) {
		t.Helper()
		deadline := time.Now().Add(3 * time.Second)
		for c.count(typ, prefix) < n && time.Now().Before(deadline) {
			time.Sleep(10 * time.Millisecond)
		}
		if got := c.count(typ, prefix); got != n {
			t.Fatalf("%s %q: %d frames, want %d", typ, prefix, got, n)
		}
	}
	c.send(t, reqMsg("a"))
	c.send(t, reqMsg("b"))
	waitFor("EOSE", "", 2)
	c.send(t, reqMsg("c")) // a third subscription
	waitFor("CLOSED", "blocked: too many subscriptions on this connection (max 2)", 1)
	c.send(t, reqMsg("a")) // replacing an open one is fine
	waitFor("EOSE", "", 3)
	c.send(t, []any{"CLOSE", "b"})
	// messages of one connection are handled concurrently: let the CLOSE
	// land before the next REQ
	time.Sleep(200 * time.Millisecond)
	c.send(t, reqMsg("c")) // a slot is free again
	waitFor("EOSE", "", 4)
	if !c.alive() {
		t.Fatal("refusing a subscription must not close the connection")
	}

	c.send(t, reqMsg(strings.Repeat("i", DefaultMaxSubIDLength+1)))
	waitFor("CLOSED", "invalid: subscription id too long (max 100 characters)", 1)

	// COUNT (needs a store that counts)
	cs := dialWS(t, startRewriteWS(t, &testRelay{store: &memStore{}}), true)
	cs.send(t, []any{"COUNT", strings.Repeat("j", DefaultMaxSubIDLength+1), map[string]any{"kinds": []int{1}}})
	cs.send(t, []any{"COUNT", strings.Repeat("k", DefaultMaxSubIDLength), map[string]any{"kinds": []int{1}}})
	if !waitFrames(cs, "COUNT", 1) || !waitFrames(cs, "CLOSED", 1) || cs.count("CLOSED", "invalid: subscription id too long") != 1 {
		t.Fatalf("COUNT ids: %d CLOSED, %d COUNT", cs.count("CLOSED", ""), cs.count("COUNT", ""))
	}
}

// countingStore counts QueryEvents calls.
type countingStore struct {
	fakeStore
	queries atomic.Int32
}

func (c *countingStore) QueryEvents(ctx context.Context, f nostr.Filter) (chan *nostr.Event, error) {
	c.queries.Add(1)
	return c.fakeStore.QueryEvents(ctx, f)
}

func TestHTTPQueryLimits(t *testing.T) {
	filters := func(n int) string {
		parts := make([]string, n)
		for i := range parts {
			parts[i] = `{"kinds":[1],"limit":1}`
		}
		return `{"filters":[` + strings.Join(parts, ",") + `]}`
	}

	t.Run("filter count: default limit", func(t *testing.T) {
		store := &countingStore{}
		s, _ := newTestServer(t, store)
		if resp := httpQuery(t, s, store, filters(40)); resp.Code != 0 {
			t.Fatalf("40 filters (a client batch of 13 chats): %+v", resp)
		}
		resp := httpQuery(t, s, store, filters(DefaultHTTPMaxFilters+1))
		if resp.Code != -1 || resp.Msg != "too many filters: 101 > 100" {
			t.Fatalf("101 filters: %+v", resp)
		}
	})

	t.Run("body size", func(t *testing.T) {
		store := &countingStore{}
		s, err := NewServer(&testRelay{store: store}, WithLimits(Limits{HTTPMaxBodyBytes: 1024}))
		if err != nil {
			t.Fatal(err)
		}
		body := `{"filters":[{"kinds":[1],"#p":["` + strings.Repeat("a", 2000) + `"]}]}`
		resp := httpQuery(t, s, store, body)
		if resp.Code != -1 || resp.Msg != "request body too large (max 1024 bytes)" {
			t.Fatalf("oversized body: %+v", resp)
		}
		if store.queries.Load() != 0 {
			t.Fatal("an oversized request reached the store")
		}
		if resp := httpQuery(t, s, store, filters(3)); resp.Code != 0 {
			t.Fatalf("a small request: %+v", resp)
		}
	})

	t.Run("database concurrency limit", func(t *testing.T) {
		store := &countingStore{}
		s, _ := newTestServer(t, store)
		s.SetHTTPQueryLimits(HTTPQueryLimits{RequestTimeoutSecs: 1})
		s.dbSem = make(chan struct{}, 1)
		s.dbSem <- struct{}{} // every slot taken
		resp := httpQuery(t, s, store, filters(2))
		if store.queries.Load() != 0 {
			t.Fatalf("%d queries ran while every database slot was taken", store.queries.Load())
		}
		if resp.Code != 0 || resp.FailedFilters != 2 {
			t.Fatalf("waiting filters must be reported as failed: %+v", resp)
		}
		<-s.dbSem // a slot is free again
		if resp := httpQuery(t, s, store, filters(2)); resp.Code != 0 || resp.FailedFilters != 0 || store.queries.Load() != 2 {
			t.Fatalf("with a free slot: %+v (queries %d)", resp, store.queries.Load())
		}
		if len(s.dbSem) != 0 {
			t.Fatal("the HTTP query did not give its database slot back")
		}
	})
}

// gateStore holds every query until gate is closed (or the query context
// ends) and records the database slots taken when a query starts.
type gateStore struct {
	fakeStore
	s        *Server
	gate     chan struct{}
	started  atomic.Int32
	maxSlots atomic.Int32
}

func (g *gateStore) QueryEvents(ctx context.Context, f nostr.Filter) (chan *nostr.Event, error) {
	g.started.Add(1)
	n := int32(len(g.s.dbSem))
	for m := g.maxSlots.Load(); n > m && !g.maxSlots.CompareAndSwap(m, n); m = g.maxSlots.Load() {
	}
	select {
	case <-g.gate:
	case <-ctx.Done():
	}
	return g.fakeStore.QueryEvents(ctx, f)
}

// Each HTTP /query filter takes a database slot while it is read. One request
// with many filters could hold every slot until its timeout and keep REQ and
// COUNT waiting; now a request reads at most HTTPFilterConcurrency filters at
// a time, so it never holds more slots than that.
func TestHTTPQueryFilterConcurrency(t *testing.T) {
	body := func(n int) string {
		parts := make([]string, n)
		for i := range parts {
			parts[i] = `{"kinds":[1],"limit":1}`
		}
		return `{"filters":[` + strings.Join(parts, ",") + `]}`
	}
	cases := []struct {
		name string
		opts []Option
		want int
	}{
		{name: "default", want: DefaultHTTPFilterConcurrency},
		{name: "configured", opts: []Option{WithLimits(Limits{HTTPFilterConcurrency: 2})}, want: 2},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			store := &gateStore{gate: make(chan struct{})}
			s, err := NewServer(&testRelay{store: store}, tc.opts...)
			if err != nil {
				t.Fatal(err)
			}
			store.s = s
			s.dbSem = make(chan struct{}, tc.want+1) // one slot more than a request may hold

			const filters = 20
			done := make(chan *httptest.ResponseRecorder, 1)
			go func() {
				rec := httptest.NewRecorder()
				s.HandleHttpReq(rec, httptest.NewRequest(http.MethodPost, "/query", strings.NewReader(body(filters))), store)
				done <- rec
			}()
			deadline := time.Now().Add(3 * time.Second)
			for store.started.Load() < int32(tc.want) && time.Now().Before(deadline) {
				time.Sleep(5 * time.Millisecond)
			}
			time.Sleep(100 * time.Millisecond) // room for more queries if the request could start them
			if got := store.started.Load(); got != int32(tc.want) {
				t.Fatalf("%d filters of one request read at the same time, want %d", got, tc.want)
			}

			// another query (a REQ or a COUNT) still gets a slot
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			release, err := s.acquireDBSlot(ctx)
			cancel()
			if err != nil {
				t.Fatalf("no database slot left while one HTTP request runs: %v", err)
			}
			release()

			close(store.gate)
			var rec *httptest.ResponseRecorder
			select {
			case rec = <-done:
			case <-time.After(5 * time.Second):
				t.Fatal("the HTTP request did not finish")
			}
			var resp QueryResponse
			if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
				t.Fatalf("unmarshal: %v (%s)", err, rec.Body.String())
			}
			if resp.Code != 0 || resp.FailedFilters != 0 || store.started.Load() != filters {
				t.Fatalf("every filter must still be read: %+v (queries %d)", resp, store.started.Load())
			}
			if m := store.maxSlots.Load(); m > int32(tc.want) {
				t.Fatalf("one request held %d database slots, want at most %d", m, tc.want)
			}
			if len(s.dbSem) != 0 {
				t.Fatal("the HTTP request did not give its database slots back")
			}
		})
	}
}

// countingCounter counts CountEvents calls.
type countingCounter struct {
	memStore
	counts atomic.Int32
}

func (c *countingCounter) CountEvents(ctx context.Context, f nostr.Filter) (int64, error) {
	c.counts.Add(1)
	return c.memStore.CountEvents(ctx, f)
}

// COUNT (WebSocket and the internal API) bypassed the database concurrency
// limit; it waits for a slot now, like REQ and HTTP /query.
func TestCountUnderDBConcurrencyLimit(t *testing.T) {
	newStore := func() *countingCounter {
		return &countingCounter{memStore: memStore{events: []*nostr.Event{
			{ID: "count-limit-event", Kind: 1, CreatedAt: 1000, PubKey: rwThird},
		}}}
	}
	filters := nostr.Filters{{Kinds: []int{1}}}

	t.Run("internal API", func(t *testing.T) {
		store := newStore()
		s, _ := newTestServer(t, store)
		s.dbSem = make(chan struct{}, 1)
		s.dbSem <- struct{}{} // every slot taken
		ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
		defer cancel()
		s.CountEventsRPC(ctx, filters)
		if n := store.counts.Load(); n != 0 {
			t.Fatalf("%d counts ran while every database slot was taken", n)
		}
		<-s.dbSem // a slot is free again
		count, closed, notice := s.CountEventsRPC(context.Background(), filters)
		if count != 1 || closed != "" || notice != "" || store.counts.Load() != 1 {
			t.Fatalf("with a free slot: count=%d closed=%q notice=%q (counts %d)", count, closed, notice, store.counts.Load())
		}
		if len(s.dbSem) != 0 {
			t.Fatal("COUNT did not give its database slot back")
		}
	})

	t.Run("WebSocket", func(t *testing.T) {
		t.Setenv("RELAY_DB_MAX_CONCURRENCY", "1")
		store := newStore()
		s := startRewriteWS(t, &testRelay{store: store})
		s.dbSem <- struct{}{} // every slot taken
		c := dialWS(t, s, true)
		c.send(t, []any{"COUNT", "count-wait", map[string]any{"kinds": []int{1}}})
		time.Sleep(300 * time.Millisecond)
		if n := store.counts.Load(); n != 0 || c.count("COUNT", "") != 0 {
			t.Fatalf("a COUNT ran while every database slot was taken (%d counts)", n)
		}
		<-s.dbSem // a slot is free again
		if !waitFrames(c, "COUNT", 1) || store.counts.Load() != 1 {
			t.Fatalf("COUNT not answered after a slot became free (%d counts)", store.counts.Load())
		}
		c.mu.Lock()
		last := c.frames[len(c.frames)-1]
		c.mu.Unlock()
		var got struct {
			Count int64 `json:"count"`
		}
		if json.Unmarshal(last[len(last)-1], &got) != nil || got.Count != 1 {
			t.Fatalf("COUNT frame %s", last[len(last)-1])
		}
	})
}

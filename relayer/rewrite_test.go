package relayer

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sort"
	"testing"
	"time"

	"github.com/MosaviOrg/Mosavi-Eventstore"
	"github.com/nbd-wtf/go-nostr"
)

const (
	rwMe    = "1111111111111111111111111111111111111111111111111111111111111111"
	rwOther = "2222222222222222222222222222222222222222222222222222222222222222"
	rwThird = "3333333333333333333333333333333333333333333333333333333333333333"
)

// memStore serves events matching the filter, newest first, honouring limit
// (like the SQL store), and counts the same way.
type memStore struct {
	fakeStore
	events []*nostr.Event
}

func (m *memStore) match(f nostr.Filter) []*nostr.Event {
	var out []*nostr.Event
	for _, e := range m.events {
		if f.Matches(e) {
			out = append(out, e)
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].CreatedAt > out[j].CreatedAt })
	if f.Limit > 0 && len(out) > f.Limit {
		out = out[:f.Limit]
	}
	return out
}

func (m *memStore) QueryEvents(ctx context.Context, f nostr.Filter) (chan *nostr.Event, error) {
	evs := m.match(f)
	ch := make(chan *nostr.Event, len(evs))
	for _, e := range evs {
		ch <- e
	}
	close(ch)
	return ch, nil
}

func (m *memStore) CountEvents(ctx context.Context, f nostr.Filter) (int64, error) {
	f.Limit = 0
	return int64(len(m.match(f))), nil
}

// rewriteRelay admits everything and hands back rewrite(filters).
type rewriteRelay struct {
	testRelay
	rewrite func(filters nostr.Filters) *ReqRewrite
}

func (r *rewriteRelay) AcceptReqRewrite(ctx context.Context, id string, filters nostr.Filters, authed string) (bool, string, *ReqRewrite) {
	if r.rewrite == nil {
		return true, "", nil
	}
	return true, "", r.rewrite(filters)
}

// interleaved: 9 events to rwOther and 3 to rwMe, newest first alternating so
// that an egress-only filter with limit 3 would return mostly holes.
func interleaved() []*nostr.Event {
	var evs []*nostr.Event
	for i := 0; i < 12; i++ {
		p := rwOther
		if i%4 == 3 {
			p = rwMe
		}
		evs = append(evs, &nostr.Event{ID: string(rune('a' + i)), Kind: 5, CreatedAt: nostr.Timestamp(1000 - i), PubKey: rwThird, Tags: nostr.Tags{{"p", p}}})
	}
	return evs
}

func httpQuery(t *testing.T, s *Server, store eventstore.Store, body string) QueryResponse {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/query", bytes.NewReader([]byte(body)))
	rec := httptest.NewRecorder()
	s.HandleHttpReq(rec, req, store)
	var resp QueryResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal: %v (%s)", err, rec.Body.String())
	}
	return resp
}

func ids(evs []*nostr.Event) []string {
	out := make([]string, len(evs))
	for i, e := range evs {
		out[i] = e.ID
	}
	return out
}

func narrowTo(p string) func(nostr.Filters) *ReqRewrite {
	return func(fs nostr.Filters) *ReqRewrite {
		out := make(nostr.Filters, len(fs))
		for i, f := range fs {
			f.Tags = nostr.TagMap{"p": {p}}
			out[i] = f
		}
		return &ReqRewrite{Filters: out, Changed: true}
	}
}

// A nil rewrite serves byte-for-byte what a relay without the hook serves.
func TestHTTPNilRewriteIdenticalToNoHook(t *testing.T) {
	store := &memStore{events: interleaved()}
	plain, _ := NewServer(&testRelay{store: store})
	hooked, _ := NewServer(&rewriteRelay{testRelay: testRelay{store: store}})
	for _, body := range []string{
		`{"filters":[{"kinds":[5],"#p":["` + rwOther + `"],"limit":4}]}`,
		`{"filters":[{"kinds":[5],"limit":0},{"kinds":[5],"limit":2}]}`,
		`{"filters":[{"ids":["a","d"]}]}`,
	} {
		req := func(s *Server) []byte {
			rec := httptest.NewRecorder()
			s.HandleHttpReq(rec, httptest.NewRequest(http.MethodPost, "/query", bytes.NewReader([]byte(body))), store)
			return rec.Body.Bytes()
		}
		if a, b := req(plain), req(hooked); !bytes.Equal(a, b) {
			t.Errorf("%s:\n plain %s\nhooked %s", body, a, b)
		}
	}
}

// The rewritten filter is what the store is asked: a full page of related
// events, no holes (an egress-only approach would return 1 of 3 here).
func TestHTTPRewriteFillsPage(t *testing.T) {
	store := &memStore{events: interleaved()}
	s, _ := NewServer(&rewriteRelay{testRelay: testRelay{store: store}, rewrite: narrowTo(rwMe)})
	resp := httpQuery(t, s, store, `{"filters":[{"kinds":[5],"#p":["`+rwMe+`","`+rwOther+`"],"limit":3}]}`)
	if len(resp.Data) != 3 {
		t.Fatalf("got %v, want 3 events to me", ids(resp.Data))
	}
	for _, e := range resp.Data {
		if e.Tags.GetFirst([]string{"p"}).Value() != rwMe {
			t.Fatalf("event %s not addressed to me", e.ID)
		}
	}
}

func TestHTTPAllDroppedIsEmptySuccess(t *testing.T) {
	store := &memStore{events: interleaved()}
	s, _ := NewServer(&rewriteRelay{testRelay: testRelay{store: store}, rewrite: func(fs nostr.Filters) *ReqRewrite {
		return &ReqRewrite{Filters: fs, Drop: []bool{true, true}, Changed: true}
	}})
	resp := httpQuery(t, s, store, `{"filters":[{"kinds":[5],"#p":["`+rwOther+`"]},{"kinds":[5],"#p":["`+rwThird+`"]}]}`)
	if resp.Code != 0 || len(resp.Data) != 0 || resp.FailedFilters != 0 {
		t.Fatalf("want code 0 with no events, got %+v", resp)
	}
}

// Egress-rejected events are skipped; a dropped filter keeps the limit:0
// flags of the remaining filters aligned.
func TestHTTPEgressSkipsWithoutCountingAndKeepsFlags(t *testing.T) {
	store := &memStore{events: interleaved()}
	s, _ := NewServer(&rewriteRelay{testRelay: testRelay{store: store}, rewrite: func(fs nostr.Filters) *ReqRewrite {
		return &ReqRewrite{Filters: fs, Drop: []bool{true, false, false}, Egress: []func(*nostr.Event) bool{nil, nil, func(e *nostr.Event) bool {
			return e.Tags.GetFirst([]string{"p"}).Value() == rwMe
		}}, Changed: true}
	}})
	// filter 0 dropped, filter 1 limit:0 (skipped), filter 2 ids with egress
	resp := httpQuery(t, s, store, `{"filters":[{"kinds":[5],"#p":["`+rwOther+`"]},{"kinds":[5],"limit":0},{"ids":["a","b","c","d"]}]}`)
	got := ids(resp.Data)
	if len(got) != 1 || got[0] != "d" {
		t.Fatalf("got %v, want [d] (a,b,c rejected by egress; limit:0 filter still skipped)", got)
	}
}

func TestCountRPCEgressCountsByQuery(t *testing.T) {
	store := &memStore{events: interleaved()}
	s, _ := NewServer(&rewriteRelay{testRelay: testRelay{store: store}, rewrite: func(fs nostr.Filters) *ReqRewrite {
		return &ReqRewrite{Filters: fs, Egress: []func(*nostr.Event) bool{func(e *nostr.Event) bool {
			return e.Tags.GetFirst([]string{"p"}).Value() == rwMe
		}, nil}}
	}})
	n, closed, notice := s.CountEventsRPC(context.Background(), nostr.Filters{{IDs: []string{"a", "d", "h"}}, {Kinds: []int{5}, Tags: nostr.TagMap{"p": {rwMe}}}})
	if closed != "" || notice != "" || n != 2+3 {
		t.Fatalf("count = %d (%q %q), want 2 (ids passing egress) + 3", n, closed, notice)
	}
}

func TestAdmitReqRewrite(t *testing.T) {
	store := &memStore{}
	s, _ := NewServer(&rewriteRelay{testRelay: testRelay{store: store}, rewrite: narrowTo(rwMe)})
	ok, _, out, changed := s.AdmitReqRewrite(context.Background(), nostr.Filters{{Kinds: []int{5}, Tags: nostr.TagMap{"p": {rwOther}}}})
	if !ok || !changed || len(out) != 1 || out[0].Tags["p"][0] != rwMe {
		t.Fatalf("ok=%v changed=%v out=%v", ok, changed, out)
	}
	s2, _ := NewServer(&rewriteRelay{testRelay: testRelay{store: store}})
	ok, _, out, changed = s2.AdmitReqRewrite(context.Background(), nostr.Filters{{Kinds: []int{5}}})
	if !ok || changed || out != nil {
		t.Fatalf("nil rewrite must report unchanged: ok=%v changed=%v out=%v", ok, changed, out)
	}
	// every filter dropped: changed with no filters
	s3, _ := NewServer(&rewriteRelay{testRelay: testRelay{store: store}, rewrite: func(fs nostr.Filters) *ReqRewrite {
		return &ReqRewrite{Filters: fs, Drop: []bool{true}, Changed: true}
	}})
	ok, _, out, changed = s3.AdmitReqRewrite(context.Background(), nostr.Filters{{Kinds: []int{5}}})
	if !ok || !changed || len(out) != 0 {
		t.Fatalf("all dropped: ok=%v changed=%v out=%v", ok, changed, out)
	}
}

func startRewriteWS(t *testing.T, relay Relay) *Server {
	t.Helper()
	s, err := NewServer(relay)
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

func waitFrames(c *wsClient, typ string, n int) bool {
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if c.count(typ, "") >= n {
			return true
		}
		time.Sleep(10 * time.Millisecond)
	}
	return false
}

// WS: the rewritten filters drive both history and the live subscription; a
// fully dropped REQ still gets EOSE (never CLOSED) and receives nothing live.
func TestWSRewriteHistoryAndLive(t *testing.T) {
	store := &memStore{events: interleaved()}
	s := startRewriteWS(t, &rewriteRelay{testRelay: testRelay{store: store}, rewrite: func(fs nostr.Filters) *ReqRewrite {
		if len(fs[0].Tags["p"]) > 0 && fs[0].Tags["p"][0] == rwThird {
			return &ReqRewrite{Filters: fs, Drop: []bool{true}, Changed: true}
		}
		return narrowTo(rwMe)(fs)
	}})
	c := dialWS(t, s, true)
	c.send(t, []any{"REQ", "narrowed", map[string]any{"kinds": []int{5}, "#p": []string{rwOther, rwMe}, "limit": 2}})
	c.send(t, []any{"REQ", "dropped", map[string]any{"kinds": []int{5}, "#p": []string{rwThird}}})
	if !waitFrames(c, "EOSE", 2) {
		t.Fatalf("want 2 EOSE, frames=%d", len(c.frames))
	}
	if c.count("CLOSED", "") != 0 {
		t.Fatal("a rewritten REQ must not be CLOSED")
	}
	if got := c.count("EVENT", ""); got != 2 {
		t.Fatalf("history events = %d, want 2 (both to me)", got)
	}

	notifyListeners(&nostr.Event{ID: "live-other", Kind: 5, PubKey: rwThird, Tags: nostr.Tags{{"p", rwOther}}})
	notifyListeners(&nostr.Event{ID: "live-third", Kind: 5, PubKey: rwOther, Tags: nostr.Tags{{"p", rwThird}}})
	notifyListeners(&nostr.Event{ID: "live-me", Kind: 5, PubKey: rwThird, Tags: nostr.Tags{{"p", rwMe}}})
	if !waitFrames(c, "EVENT", 3) {
		t.Fatal("live event to me not delivered")
	}
	time.Sleep(100 * time.Millisecond)
	c.mu.Lock()
	defer c.mu.Unlock()
	var live []string
	for _, f := range c.frames {
		var typ string
		json.Unmarshal(f[0], &typ)
		if typ != "EVENT" {
			continue
		}
		var ev nostr.Event
		json.Unmarshal(f[2], &ev)
		if len(ev.ID) > 5 && ev.ID[:5] == "live-" {
			live = append(live, ev.ID)
		}
	}
	if len(live) != 1 || live[0] != "live-me" {
		t.Fatalf("live deliveries %v, want only live-me", live)
	}
}

func TestApplyRewriteNil(t *testing.T) {
	fs := nostr.Filters{{Kinds: []int{1}}}
	flags := []bool{true}
	out, outFlags, eg := applyRewrite(fs, flags, nil)
	if &out[0] != &fs[0] || &outFlags[0] != &flags[0] || eg != nil {
		t.Fatal("nil rewrite must return the inputs untouched")
	}
}

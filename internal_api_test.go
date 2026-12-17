package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/MosaviOrg/Mosavi-Eventstore"
	"github.com/MosaviOrg/Mosavi-Relay-Service/relayer/v2"
	"github.com/nbd-wtf/go-nostr"
)

// Behavior-level contract tests: fixture requests hit the REAL handlers and
// the responses are asserted against the shared golden fixtures. The same
// fixture files live in the go-common relayrpc package; changing one side
// without the other breaks that repo's CI.

const (
	tSecret = "test-secret"
	tPubkey = "1111111111111111111111111111111111111111111111111111111111111111"
)

func fx(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", "relayrpc-fixtures", name))
	if err != nil {
		t.Fatalf("read fixture %s: %v", name, err)
	}
	return b
}

// jsonEqual compares two JSON documents semantically.
func jsonEqual(t *testing.T, want, got []byte) bool {
	t.Helper()
	var w, g any
	if err := json.Unmarshal(want, &w); err != nil {
		t.Fatalf("want is not JSON: %v", err)
	}
	if err := json.Unmarshal(got, &g); err != nil {
		t.Fatalf("got is not JSON: %v (%s)", err, got)
	}
	return reflect.DeepEqual(w, g)
}

// ---- local struct ↔ fixture isomorphism (the contract lock) ----

func TestLocalStructsMatchFixtures(t *testing.T) {
	cases := []struct {
		file string
		v    any
	}{
		{"ok_result_success.json", &okResult{}},
		{"ok_result_duplicate.json", &okResult{}},
		{"ok_result_rejected.json", &okResult{}},
		{"batch_response_success.json", &batchResponse{}},
		{"batch_response_abort.json", &batchResponse{}},
		{"count_request.json", &filtersRequest{}},
		{"count_response_count.json", &countResponse{}},
		{"count_response_closed.json", &countResponse{}},
		{"count_response_notice.json", &countResponse{}},
		{"req_accept_request.json", &filtersRequest{}},
		{"req_accept_response_accept.json", &reqAcceptResponse{}},
		{"req_accept_response_reject.json", &reqAcceptResponse{}},
		{"req_accept_response_rewritten.json", &reqAcceptResponse{}},
		{"req_accept_response_rewritten_all_dropped.json", &reqAcceptResponse{}},
	}
	for _, c := range cases {
		raw := fx(t, c.file)
		if err := json.Unmarshal(raw, c.v); err != nil {
			t.Errorf("%s: unmarshal into %T: %v", c.file, c.v, err)
			continue
		}
		out, err := json.Marshal(c.v)
		if err != nil {
			t.Errorf("%s: re-marshal: %v", c.file, err)
			continue
		}
		if !jsonEqual(t, raw, out) {
			t.Errorf("%s: round trip mismatch: %s", c.file, out)
		}
	}
}

// ---- test doubles ----

type apiFakeStore struct {
	saveErr  error
	countVal int64
	counter  bool
}

func (f *apiFakeStore) Init() error { return nil }
func (f *apiFakeStore) Close()      {}
func (f *apiFakeStore) QueryEvents(ctx context.Context, filter nostr.Filter) (chan *nostr.Event, error) {
	ch := make(chan *nostr.Event)
	close(ch)
	return ch, nil
}
func (f *apiFakeStore) DeleteEvent(ctx context.Context, evt *nostr.Event) error { return nil }
func (f *apiFakeStore) SaveEvent(ctx context.Context, evt *nostr.Event) error   { return f.saveErr }
func (f *apiFakeStore) SaveEvents(ctx context.Context, evts []*nostr.Event) error {
	return f.saveErr
}
func (f *apiFakeStore) ReplaceEvent(ctx context.Context, evt *nostr.Event) error { return nil }

// countingStore adds the EventCounter capability.
type countingStore struct{ apiFakeStore }

func (f *countingStore) CountEvents(ctx context.Context, filter nostr.Filter) (int64, error) {
	return f.countVal, nil
}

type apiFakeRelay struct {
	store        eventstore.Store
	reader       eventstore.Store
	acceptReq    bool
	rejectReason string
	seenPubkey   string
	seenPath     string
}

func (r *apiFakeRelay) Name() string { return "internal-api-test" }
func (r *apiFakeRelay) Init() error  { return nil }
func (r *apiFakeRelay) AcceptEvent(ctx context.Context, evt *nostr.Event) (bool, string) {
	return true, ""
}
func (r *apiFakeRelay) Storage(ctx context.Context) eventstore.Store { return r.store }
func (r *apiFakeRelay) ReaderStorage(ctx context.Context) eventstore.Store {
	return r.reader
}
func (r *apiFakeRelay) AcceptReqWithReason(ctx context.Context, id string, filters nostr.Filters, authed string) (bool, string) {
	r.seenPubkey, _ = ctx.Value("userPubkey").(string)
	r.seenPath, _ = ctx.Value(relayer.QueryPathContextKey).(string)
	if r.acceptReq {
		return true, ""
	}
	return false, r.rejectReason
}

func newAPIMux(t *testing.T, relay *apiFakeRelay, secret string) *http.ServeMux {
	t.Helper()
	server, err := relayer.NewServer(relay)
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	mountInternalAPI(mux, server, relay.Storage, secret)
	return mux
}

func post(t *testing.T, mux *http.ServeMux, path string, body []byte, hdr map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(body))
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	return rec
}

func authedHeaders() map[string]string {
	return map[string]string{"X-Internal-Secret": tSecret, "Pubkey": tPubkey}
}

// ---- gate behavior ----

func TestUnsetSecretDisablesEndpoints(t *testing.T) {
	relay := &apiFakeRelay{store: &apiFakeStore{}, acceptReq: true}
	mux := newAPIMux(t, relay, "")
	rec := post(t, mux, "/internal/v1/events", fx(t, "events_request.json"), authedHeaders())
	if rec.Code != http.StatusNotFound {
		t.Errorf("unset secret: status = %d, want 404", rec.Code)
	}
}

func TestWrongSecret403(t *testing.T) {
	relay := &apiFakeRelay{store: &apiFakeStore{}, acceptReq: true}
	mux := newAPIMux(t, relay, tSecret)
	for _, path := range []string{"/internal/v1/events", "/internal/v1/events/batch", "/internal/v1/count", "/internal/v1/req-accept"} {
		rec := post(t, mux, path, []byte("{}"), map[string]string{"X-Internal-Secret": "wrong", "Pubkey": tPubkey})
		if rec.Code != http.StatusForbidden {
			t.Errorf("%s: status = %d, want 403", path, rec.Code)
		}
	}
}

func TestMissingPubkey400(t *testing.T) {
	relay := &apiFakeRelay{store: &apiFakeStore{}, acceptReq: true}
	mux := newAPIMux(t, relay, tSecret)
	rec := post(t, mux, "/internal/v1/events", fx(t, "events_request.json"), map[string]string{"X-Internal-Secret": tSecret})
	if rec.Code != http.StatusBadRequest {
		t.Errorf("status = %d, want 400", rec.Code)
	}
}

// ---- /internal/v1/events ----

func TestEventsEndpointSuccess(t *testing.T) {
	relay := &apiFakeRelay{store: &apiFakeStore{}, acceptReq: true}
	mux := newAPIMux(t, relay, tSecret)

	sk := nostr.GeneratePrivateKey()
	ev := nostr.Event{Kind: 1, CreatedAt: 1760000000, Content: "api-success", Tags: nostr.Tags{}}
	if err := ev.Sign(sk); err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(ev)

	rec := post(t, mux, "/internal/v1/events", raw, authedHeaders())
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d body=%s", rec.Code, rec.Body.String())
	}
	var res okResult
	if err := json.Unmarshal(rec.Body.Bytes(), &res); err != nil {
		t.Fatal(err)
	}
	if !res.OK || res.EventID != ev.ID || res.Reason != "" {
		t.Errorf("result = %+v", res)
	}
}

// The fixture event carries an all-zero signature: the REAL handler must
// reject it exactly like the ws path does.
func TestEventsEndpointFixtureBadSignature(t *testing.T) {
	relay := &apiFakeRelay{store: &apiFakeStore{}, acceptReq: true}
	mux := newAPIMux(t, relay, tSecret)

	rec := post(t, mux, "/internal/v1/events", fx(t, "events_request.json"), authedHeaders())
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d", rec.Code)
	}
	var res okResult
	if err := json.Unmarshal(rec.Body.Bytes(), &res); err != nil {
		t.Fatal(err)
	}
	if res.OK || res.Reason != "error: failed to verify signature" {
		t.Errorf("result = %+v", res)
	}
}

func TestEventsEndpointBadBody400(t *testing.T) {
	relay := &apiFakeRelay{store: &apiFakeStore{}, acceptReq: true}
	mux := newAPIMux(t, relay, tSecret)
	rec := post(t, mux, "/internal/v1/events", []byte("not-json"), authedHeaders())
	if rec.Code != http.StatusBadRequest {
		t.Errorf("status = %d, want 400", rec.Code)
	}
}

// ---- /internal/v1/events/batch ----

func TestBatchEndpointAbortForm(t *testing.T) {
	relay := &apiFakeRelay{store: &apiFakeStore{}, acceptReq: true}
	mux := newAPIMux(t, relay, tSecret)

	rec := post(t, mux, "/internal/v1/events/batch", fx(t, "batch_request.json"), authedHeaders())
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d", rec.Code)
	}
	var res batchResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &res); err != nil {
		t.Fatal(err)
	}
	if !res.Aborted || len(res.Results) != 0 {
		t.Errorf("want abort form with empty results, got %+v", res)
	}
	if !strings.HasPrefix(res.AbortReason, "failed to verify signature:") && res.AbortReason != "invalid signature" {
		t.Errorf("abort reason = %q", res.AbortReason)
	}
	// The wire shape must serialize results as [], not null (fixture parity).
	if !bytes.Contains(rec.Body.Bytes(), []byte(`"results":[]`)) {
		t.Errorf("abort form must carry empty results array: %s", rec.Body.String())
	}
}

func TestBatchEndpointSuccess(t *testing.T) {
	relay := &apiFakeRelay{store: &apiFakeStore{}, acceptReq: true}
	mux := newAPIMux(t, relay, tSecret)

	sk := nostr.GeneratePrivateKey()
	var evts []nostr.Event
	for _, c := range []string{"batch-1", "batch-2"} {
		ev := nostr.Event{Kind: 1, CreatedAt: 1760000000, Content: c, Tags: nostr.Tags{}}
		if err := ev.Sign(sk); err != nil {
			t.Fatal(err)
		}
		evts = append(evts, ev)
	}
	raw, _ := json.Marshal(evts)

	rec := post(t, mux, "/internal/v1/events/batch", raw, authedHeaders())
	var res batchResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &res); err != nil {
		t.Fatal(err)
	}
	if res.Aborted || len(res.Results) != 2 {
		t.Fatalf("want 2 results, got %+v", res)
	}
	for i, r := range res.Results {
		if !r.OK || r.EventID != evts[i].ID {
			t.Errorf("result %d = %+v", i, r)
		}
	}
}

// ---- /internal/v1/count ----

func TestCountEndpointThreeShapes(t *testing.T) {
	// COUNT shape: counting store + accepting policy.
	cs := &countingStore{}
	cs.countVal = 0
	relay := &apiFakeRelay{store: cs, reader: cs, acceptReq: true}
	mux := newAPIMux(t, relay, tSecret)
	rec := post(t, mux, "/internal/v1/count", fx(t, "count_request.json"), authedHeaders())
	if !jsonEqual(t, fx(t, "count_response_count.json"), rec.Body.Bytes()) {
		t.Errorf("count shape: %s", rec.Body.String())
	}
	if relay.seenPath != "count" {
		t.Errorf("admission ran with path %q, want count", relay.seenPath)
	}
	if relay.seenPubkey != tPubkey {
		t.Errorf("policy saw pubkey %q", relay.seenPubkey)
	}

	// CLOSED shape: policy rejection.
	relay2 := &apiFakeRelay{store: cs, reader: cs, acceptReq: false, rejectReason: "blocked: filter not accepted"}
	rec = post(t, newAPIMux(t, relay2, tSecret), "/internal/v1/count", fx(t, "count_request.json"), authedHeaders())
	if !jsonEqual(t, fx(t, "count_response_closed.json"), rec.Body.Bytes()) {
		t.Errorf("closed shape: %s", rec.Body.String())
	}

	// NOTICE shape: store without EventCounter.
	plain := &apiFakeStore{}
	relay3 := &apiFakeRelay{store: plain, reader: plain, acceptReq: true}
	rec = post(t, newAPIMux(t, relay3, tSecret), "/internal/v1/count", fx(t, "count_request.json"), authedHeaders())
	if !jsonEqual(t, fx(t, "count_response_notice.json"), rec.Body.Bytes()) {
		t.Errorf("notice shape: %s", rec.Body.String())
	}
}

func TestCountEndpointBadFilterNotice(t *testing.T) {
	cs := &countingStore{}
	relay := &apiFakeRelay{store: cs, reader: cs, acceptReq: true}
	mux := newAPIMux(t, relay, tSecret)
	rec := post(t, mux, "/internal/v1/count", []byte(`{"filters":["x"]}`), authedHeaders())
	var res countResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &res); err != nil {
		t.Fatal(err)
	}
	// Mirrors the ws reply text so the gateway maps it straight to a NOTICE.
	if res.Notice != "failed to decode filter" {
		t.Errorf("notice = %q", res.Notice)
	}
}

// ---- /internal/v1/req-accept ----

func TestReqAcceptEndpoint(t *testing.T) {
	relay := &apiFakeRelay{store: &apiFakeStore{}, acceptReq: true}
	mux := newAPIMux(t, relay, tSecret)
	rec := post(t, mux, "/internal/v1/req-accept", fx(t, "req_accept_request.json"), authedHeaders())
	if !jsonEqual(t, fx(t, "req_accept_response_accept.json"), rec.Body.Bytes()) {
		t.Errorf("accept shape: %s", rec.Body.String())
	}
	if relay.seenPath != "ws" {
		t.Errorf("admission ran with path %q, want ws", relay.seenPath)
	}

	relay2 := &apiFakeRelay{store: &apiFakeStore{}, acceptReq: false, rejectReason: "blocked: filter not accepted"}
	rec = post(t, newAPIMux(t, relay2, tSecret), "/internal/v1/req-accept", fx(t, "req_accept_request.json"), authedHeaders())
	if !jsonEqual(t, fx(t, "req_accept_response_reject.json"), rec.Body.Bytes()) {
		t.Errorf("reject shape: %s", rec.Body.String())
	}
}

// rewriteAPIRelay returns a fixed rewrite from admission (exposure enforce).
type rewriteAPIRelay struct {
	apiFakeRelay
	rw *relayer.ReqRewrite
}

func (r *rewriteAPIRelay) AcceptReqRewrite(ctx context.Context, id string, filters nostr.Filters, authed string) (bool, string, *relayer.ReqRewrite) {
	return true, "", r.rw
}

func TestReqAcceptEndpointRewritten(t *testing.T) {
	var req filtersRequest
	if err := json.Unmarshal(fx(t, "req_accept_request.json"), &req); err != nil {
		t.Fatal(err)
	}
	var f nostr.Filter
	if err := json.Unmarshal(req.Filters[0], &f); err != nil {
		t.Fatal(err)
	}
	f.Kinds = []int{1059}
	cases := []struct {
		fixture string
		rw      *relayer.ReqRewrite
	}{
		{"req_accept_response_rewritten.json", &relayer.ReqRewrite{Filters: nostr.Filters{f}, Changed: true}},
		{"req_accept_response_rewritten_all_dropped.json", &relayer.ReqRewrite{Filters: nostr.Filters{f}, Drop: []bool{true}, Changed: true}},
		// shadow (unchanged): the response keeps the old shape
		{"req_accept_response_accept.json", &relayer.ReqRewrite{Filters: nostr.Filters{f}}},
	}
	for _, c := range cases {
		relay := &rewriteAPIRelay{apiFakeRelay: apiFakeRelay{store: &apiFakeStore{}, acceptReq: true}, rw: c.rw}
		server, err := relayer.NewServer(relay)
		if err != nil {
			t.Fatal(err)
		}
		mux := http.NewServeMux()
		mountInternalAPI(mux, server, relay.Storage, tSecret)
		rec := post(t, mux, "/internal/v1/req-accept", fx(t, "req_accept_request.json"), authedHeaders())
		if !jsonEqual(t, fx(t, c.fixture), rec.Body.Bytes()) {
			t.Errorf("%s: got %s", c.fixture, rec.Body.String())
		}
	}
}

// ---- /query failed_filters (additive extension) ----

func TestQueryFailedFiltersSerialization(t *testing.T) {
	// Zero value must be omitted (old consumers unaffected).
	out, _ := json.Marshal(relayer.QueryResponse{Code: 0, Msg: "x", Data: []*nostr.Event{}})
	if bytes.Contains(out, []byte("failed_filters")) {
		t.Errorf("failed_filters must be omitted when zero: %s", out)
	}
	out, _ = json.Marshal(relayer.QueryResponse{Code: 0, Msg: "x", Data: []*nostr.Event{}, FailedFilters: 2})
	if !bytes.Contains(out, []byte(`"failed_filters":2`)) {
		t.Errorf("failed_filters missing: %s", out)
	}
}

// ---- /query: a server-side timeout must surface in failed_filters ----
// A timeout during result reading — or a result channel closed early BY the
// timeout — used to return code:0/failed_filters:0, and the gateway would
// treat the incomplete history as complete and send EOSE.

// stallingStore sends one event, then stalls until the query context dies,
// then closes the channel — modelling a store that aborts on server timeout.
type stallingStore struct{ apiFakeStore }

func (f *stallingStore) QueryEvents(ctx context.Context, filter nostr.Filter) (chan *nostr.Event, error) {
	ch := make(chan *nostr.Event)
	go func() {
		defer close(ch)
		ev := &nostr.Event{ID: "e1", Kind: 1}
		select {
		case ch <- ev:
		case <-ctx.Done():
			return
		}
		<-ctx.Done() // further results never arrive before the timeout
	}()
	return ch, nil
}

func TestQueryTimeoutCountsFailedFilters(t *testing.T) {
	store := &stallingStore{}
	relay := &apiFakeRelay{store: store, reader: store, acceptReq: true}
	server, err := relayer.NewServer(relay)
	if err != nil {
		t.Fatal(err)
	}
	server.SetHTTPQueryLimits(relayer.HTTPQueryLimits{RequestTimeoutSecs: 1})

	body := []byte(`{"filters":[{"kinds":[1],"limit":10}]}`)
	req := httptest.NewRequest(http.MethodPost, "/query", bytes.NewReader(body))
	rec := httptest.NewRecorder()
	server.HandleHttpReq(rec, req, store)

	var resp relayer.QueryResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal: %v (status=%d body=%q)", err, rec.Code, rec.Body.String())
	}
	if resp.Code != 0 {
		t.Fatalf("code = %d, want 0 (partial results still answer, flagged as failed): %s", resp.Code, resp.Msg)
	}
	if resp.FailedFilters != 1 {
		t.Fatalf("failed_filters = %d, want 1 — a timed-out filter must not pass as complete", resp.FailedFilters)
	}
}

func TestSecretMatcher(t *testing.T) {
	m := newSecretMatcher(tSecret)
	tests := []struct {
		name, presented string
		want            bool
	}{
		{"exact", tSecret, true},
		{"same length, different", "test-secreT", false},
		{"shorter prefix", "test-secre", false},
		{"longer with prefix", tSecret + "x", false},
		{"empty", "", false},
		{"much longer", strings.Repeat("a", 4096), false},
	}
	for _, tc := range tests {
		if got := m.match(tc.presented); got != tc.want {
			t.Errorf("%s: match(%q) = %v, want %v", tc.name, tc.presented, got, tc.want)
		}
	}
}

func TestSecretLengthMismatch403(t *testing.T) {
	relay := &apiFakeRelay{store: &apiFakeStore{}, acceptReq: true}
	mux := newAPIMux(t, relay, tSecret)
	for _, s := range []string{"", "t", tSecret[:len(tSecret)-1], tSecret + "-extra", strings.ToUpper(tSecret)} {
		rec := post(t, mux, "/internal/v1/req-accept", fx(t, "req_accept_request.json"),
			map[string]string{"X-Internal-Secret": s, "Pubkey": tPubkey})
		if rec.Code != http.StatusForbidden {
			t.Errorf("secret %q: status = %d, want 403", s, rec.Code)
		}
	}
	rec := post(t, mux, "/internal/v1/req-accept", fx(t, "req_accept_request.json"), authedHeaders())
	if rec.Code != http.StatusOK {
		t.Errorf("correct secret: status = %d, want 200", rec.Code)
	}
}

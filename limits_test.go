package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/MosaviOrg/Mosavi-Relay-Service/relayer/v2"
)

var limitEnv = []string{
	"NOSTR_RELAY_WS_MAX_MESSAGE_BYTES", "NOSTR_RELAY_MAX_BATCH_EVENTS", "NOSTR_RELAY_MAX_SUBSCRIPTIONS",
	"NOSTR_RELAY_MAX_SUBID_LENGTH", "NOSTR_RELAY_HTTP_MAX_BODY_BYTES", "NOSTR_RELAY_HTTP_MAX_FILTERS",
	"NOSTR_RELAY_HTTP_FILTER_CONCURRENCY",
}

func TestRelayLimitsFromEnv(t *testing.T) {
	saved := *relayLimitationDocument
	t.Cleanup(func() { *relayLimitationDocument = saved })
	for _, k := range limitEnv {
		t.Setenv(k, "")
	}
	want := relayer.Limits{
		MaxMessageBytes:       relayer.DefaultMaxMessageBytes,
		MaxBatchEvents:        relayer.DefaultMaxBatchEvents,
		MaxSubscriptions:      relayer.DefaultMaxSubscriptions,
		MaxSubIDLength:        relayer.DefaultMaxSubIDLength,
		HTTPMaxBodyBytes:      relayer.DefaultHTTPMaxBodyBytes,
		HTTPFilterConcurrency: relayer.DefaultHTTPFilterConcurrency,
	}
	if got := loadRelayLimits(); got != want || loadHTTPMaxFilters() != relayer.DefaultHTTPMaxFilters {
		t.Fatalf("defaults: %+v (filters %d)", got, loadHTTPMaxFilters())
	}
	if want.MaxMessageBytes > 16<<20 {
		t.Fatalf("the default message limit must stay small, got %d", want.MaxMessageBytes)
	}

	t.Setenv("NOSTR_RELAY_WS_MAX_MESSAGE_BYTES", "1048576")
	t.Setenv("NOSTR_RELAY_MAX_BATCH_EVENTS", "10")
	t.Setenv("NOSTR_RELAY_MAX_SUBSCRIPTIONS", "8")
	t.Setenv("NOSTR_RELAY_MAX_SUBID_LENGTH", "64")
	t.Setenv("NOSTR_RELAY_HTTP_MAX_BODY_BYTES", "65536")
	t.Setenv("NOSTR_RELAY_HTTP_MAX_FILTERS", "50")
	t.Setenv("NOSTR_RELAY_HTTP_FILTER_CONCURRENCY", "2")
	got := loadRelayLimits()
	if got != (relayer.Limits{MaxMessageBytes: 1 << 20, MaxBatchEvents: 10, MaxSubscriptions: 8, MaxSubIDLength: 64, HTTPMaxBodyBytes: 65536, HTTPFilterConcurrency: 2}) || loadHTTPMaxFilters() != 50 {
		t.Fatalf("from env: %+v (filters %d)", got, loadHTTPMaxFilters())
	}
	// the decoupled reader reads the same setting
	if c := loadWSRuntimeConfig(); c.decouple.MaxMessageBytes != 1<<20 {
		t.Fatalf("decoupled read limit %d, want the same 1 MiB", c.decouple.MaxMessageBytes)
	}

	// NIP-11 advertises what is enforced
	applyRelayLimits(got)
	d := relayLimitationDocument
	if d.MaxMessageLength != 1<<20 || d.MaxSubscriptions != 8 || d.MaxSubidLength != 64 || d.MaxContentLength != 1<<20 {
		t.Fatalf("NIP-11 limitation: %+v", d)
	}

	// invalid values (zero, negative, garbage) keep the defaults: no way to
	// switch a limit off from the environment
	for _, v := range []string{"0", "-1", "lots"} {
		for _, k := range limitEnv {
			t.Setenv(k, v)
		}
		if got := loadRelayLimits(); got != want || loadHTTPMaxFilters() != relayer.DefaultHTTPMaxFilters {
			t.Fatalf("%q: %+v", v, got)
		}
	}
}

// The internal API carries client messages and filters forwarded by the
// gateway: the same body and batch limits apply there.
func TestInternalAPILimits(t *testing.T) {
	relay := &apiFakeRelay{store: &apiFakeStore{}, acceptReq: true}
	mux := newAPIMux(t, relay, tSecret)

	big := []byte(`{"filters":[{"kinds":[1],"#p":["` + strings.Repeat("a", relayer.DefaultHTTPMaxBodyBytes) + `"]}]}`)
	for _, path := range []string{"/internal/v1/req-accept", "/internal/v1/count"} {
		rec := post(t, mux, path, big, authedHeaders())
		if rec.Code != http.StatusRequestEntityTooLarge || !strings.Contains(rec.Body.String(), "request body too large") {
			t.Errorf("%s: status %d body %q, want 413", path, rec.Code, rec.Body.String())
		}
	}

	events := make([]json.RawMessage, relayer.DefaultMaxBatchEvents+1)
	for i := range events {
		events[i] = json.RawMessage(`{}`)
	}
	body, _ := json.Marshal(events)
	rec := post(t, mux, "/internal/v1/events/batch", body, authedHeaders())
	var resp batchResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil || !resp.Aborted ||
		!strings.HasPrefix(resp.AbortReason, "invalid: too many events in one batch") {
		t.Fatalf("batch over the limit: status %d body %q", rec.Code, rec.Body.String())
	}

	huge := bytes.Repeat([]byte(" "), relayer.DefaultMaxMessageBytes+1)
	if rec := post(t, mux, "/internal/v1/events", huge, authedHeaders()); rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized event body: status %d, want 413", rec.Code)
	}
}

package main

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"

	"github.com/MosaviOrg/Mosavi-Eventstore"
	"github.com/MosaviOrg/Mosavi-Relay-Service/relayer/v2"
	"github.com/nbd-wtf/go-nostr"
)

// Internal HTTP API for the ws-gateway uplink. The wire contract is shared
// with the gateway through golden fixtures (testdata/relayrpc-fixtures),
// NOT through an imported package: this repo defines its own structs with
// identical JSON shapes, and both repos assert their types against the same
// fixture files.
//
// All endpoints require the shared-secret header; an unset secret leaves the
// routes unregistered entirely, so deployments without it (e.g. the query
// service role) never expose them.

type okResult struct {
	EventID string `json:"event_id"`
	OK      bool   `json:"ok"`
	Reason  string `json:"reason"`
}

type batchResponse struct {
	Results      []okResult `json:"results"`
	Aborted      bool       `json:"aborted"`
	AbortEventID string     `json:"abort_event_id"`
	AbortReason  string     `json:"abort_reason"`
}

type countResponse struct {
	Count        int64  `json:"count"`
	ClosedReason string `json:"closed_reason"`
	Notice       string `json:"notice"`
}

type filtersRequest struct {
	Filters []json.RawMessage `json:"filters"`
}

type reqAcceptResponse struct {
	Accepted bool   `json:"accepted"`
	Reason   string `json:"reason"`
	// Rewritten / Filters (additive, omitted unless the scope rule or the
	// exposure rewrite runs in enforce mode and narrowed the request): the
	// filters the gateway must index and query instead of the ones it sent
	// (a gateway that ignores them serves wider live results than the relay
	// allows). rewritten=true
	// without filters means every filter was dropped (reply EOSE, register
	// nothing). Older gateways ignore both fields; the gateway side is gated
	// by GW_HONOR_REWRITTEN_FILTERS.
	Rewritten bool          `json:"rewritten,omitempty"`
	Filters   nostr.Filters `json:"filters,omitempty"`
}

const internalSecretHeader = "X-Internal-Secret"

// secretMatcher compares a presented secret with the configured one in
// constant time. Both sides are hashed to a fixed 32 bytes first, so neither
// the content nor the length of the configured secret shows in the timing
// (subtle.ConstantTimeCompare alone returns early on a length mismatch).
type secretMatcher [sha256.Size]byte

func newSecretMatcher(secret string) secretMatcher { return sha256.Sum256([]byte(secret)) }

func (m secretMatcher) match(presented string) bool {
	got := sha256.Sum256([]byte(presented))
	return subtle.ConstantTimeCompare(got[:], m[:]) == 1
}

// requireInternalSecret guards an operator endpoint with the same
// X-Internal-Secret as /internal/v1/*. A missing or wrong secret gets 403
// without detail; with no secret configured the endpoint refuses every
// request.
func requireInternalSecret(secret string, h http.HandlerFunc) http.HandlerFunc {
	want := newSecretMatcher(secret)
	return func(w http.ResponseWriter, r *http.Request) {
		if secret == "" || !want.match(r.Header.Get(internalSecretHeader)) {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		h(w, r)
	}
}

// reloadHandler guards GET /reload (re-read the DB blocklist / allowlist)
// with the internal secret (it used to be callable without any credential).
func reloadHandler(secret string, reload func()) http.HandlerFunc {
	return requireInternalSecret(secret, func(http.ResponseWriter, *http.Request) { reload() })
}

// queryConfigHandler guards GET/POST /query/config (read / change the HTTP
// query limits at runtime) with the internal secret. It used to be mounted
// without any credential, so anyone who could reach the relay port could
// loosen or tighten the global limits.
func queryConfigHandler(secret string, h http.HandlerFunc) http.HandlerFunc {
	return requireInternalSecret(secret, h)
}

// mountInternalAPI registers the four /internal/v1 endpoints on mux. With an
// empty secret it registers nothing.
func mountInternalAPI(mux *http.ServeMux, server *relayer.Server, storage func(context.Context) eventstore.Store, secret string) {
	if secret == "" {
		return
	}

	want := newSecretMatcher(secret)
	guard := func(h func(w http.ResponseWriter, r *http.Request, ctx context.Context)) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if !want.match(r.Header.Get(internalSecretHeader)) {
				http.Error(w, "forbidden", http.StatusForbidden)
				return
			}
			if r.Header.Get("Pubkey") == "" {
				// Without the identity header the scope policy silently
				// disables itself; refuse instead of degrading.
				http.Error(w, "missing Pubkey header", http.StatusBadRequest)
				return
			}
			h(w, r, relayer.RequestContext(r))
		}
	}

	writeJSON := func(w http.ResponseWriter, v any) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(v)
	}

	// The gateway forwards client messages and filters here, so the bodies
	// get the client limits: an event (batch) is at most one WebSocket
	// message, a filter request at most an HTTP /query body.
	lim := server.Limits()
	readBody := func(w http.ResponseWriter, r *http.Request, max int64) ([]byte, bool) {
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, max))
		if err != nil {
			bodyError(w, err)
			return nil, false
		}
		return body, true
	}

	mux.HandleFunc("/internal/v1/events", guard(func(w http.ResponseWriter, r *http.Request, ctx context.Context) {
		body, ok := readBody(w, r, lim.MaxMessageBytes)
		if !ok {
			return
		}
		var evt nostr.Event
		if err := json.Unmarshal(body, &evt); err != nil {
			// The gateway pre-validates event JSON (the decode-failure NOTICE
			// is produced gateway-side against the baseline), so this is a
			// caller bug, not a wire shape.
			http.Error(w, "failed to decode event: "+err.Error(), http.StatusBadRequest)
			return
		}
		ok, reason := server.IngestEvent(ctx, storage(ctx), &evt)
		writeJSON(w, okResult{EventID: evt.ID, OK: ok, Reason: reason})
	}))

	mux.HandleFunc("/internal/v1/events/batch", guard(func(w http.ResponseWriter, r *http.Request, ctx context.Context) {
		body, ok := readBody(w, r, lim.MaxMessageBytes)
		if !ok {
			return
		}
		var events []nostr.Event
		if err := json.Unmarshal(body, &events); err != nil {
			http.Error(w, "failed to decode events array: "+err.Error(), http.StatusBadRequest)
			return
		}
		evts := make([]*nostr.Event, len(events))
		for i := range events {
			evts[i] = &events[i]
		}
		outcome := server.IngestEvents(ctx, storage(ctx), evts)
		resp := batchResponse{
			// Results must serialize as [] (never null) — fixture parity.
			Results:      make([]okResult, 0, len(outcome.Results)),
			Aborted:      outcome.Aborted,
			AbortEventID: outcome.AbortEventID,
			AbortReason:  outcome.AbortReason,
		}
		for _, res := range outcome.Results {
			resp.Results = append(resp.Results, okResult{EventID: res.EventID, OK: res.OK, Reason: res.Reason})
		}
		writeJSON(w, resp)
	}))

	mux.HandleFunc("/internal/v1/count", guard(func(w http.ResponseWriter, r *http.Request, ctx context.Context) {
		var req filtersRequest
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, lim.HTTPMaxBodyBytes)).Decode(&req); err != nil {
			bodyError(w, err)
			return
		}
		filters := make(nostr.Filters, len(req.Filters))
		for i, raw := range req.Filters {
			if err := json.Unmarshal(raw, &filters[i]); err != nil {
				// Same text the ws handler replies, so the gateway maps it
				// straight to the baseline NOTICE.
				writeJSON(w, countResponse{Notice: "failed to decode filter"})
				return
			}
		}
		count, closedReason, notice := server.CountEventsRPC(ctx, filters)
		writeJSON(w, countResponse{Count: count, ClosedReason: closedReason, Notice: notice})
	}))

	mux.HandleFunc("/internal/v1/req-accept", guard(func(w http.ResponseWriter, r *http.Request, ctx context.Context) {
		var req filtersRequest
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, lim.HTTPMaxBodyBytes)).Decode(&req); err != nil {
			bodyError(w, err)
			return
		}
		filters := make(nostr.Filters, len(req.Filters))
		for i, raw := range req.Filters {
			if err := json.Unmarshal(raw, &filters[i]); err != nil {
				// The gateway parses filters before asking admission (it needs
				// them for its index), so an undecodable filter here is a
				// caller bug.
				http.Error(w, "failed to decode filter", http.StatusBadRequest)
				return
			}
		}
		accepted, reason, rewritten, changed := server.AdmitReqRewrite(ctx, filters)
		resp := reqAcceptResponse{Accepted: accepted, Reason: reason}
		if changed {
			resp.Rewritten = true
			resp.Filters = rewritten
		}
		writeJSON(w, resp)
	}))
}

// bodyError answers a request whose body could not be read or decoded: 413
// when it exceeded its limit, 400 otherwise.
func bodyError(w http.ResponseWriter, err error) {
	var tooLarge *http.MaxBytesError
	if errors.As(err, &tooLarge) {
		http.Error(w, fmt.Sprintf("request body too large (max %d bytes)", tooLarge.Limit), http.StatusRequestEntityTooLarge)
		return
	}
	http.Error(w, "failed to decode request: "+err.Error(), http.StatusBadRequest)
}

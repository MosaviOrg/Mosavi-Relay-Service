package relayer

import (
	"context"
	"net/http"

	"github.com/nbd-wtf/go-nostr"
)

// This file is the exported surface the internal HTTP API (package main's
// internal_api.go) builds on: request-context construction and the admission
// and count cores, mirroring the ws handlers' semantics exactly.

// RequestContext builds the request-scoped context for internal RPC
// handlers: identity pubkey, client IP and trace ids, using the same context
// keys as the ws and /query paths. It deliberately does NOT inject
// AUTH_CONTEXT_KEY — the Pubkey header is an edge-authenticated identity for
// scope policy, not a NIP-42 authentication, so NIP-70 protected events keep
// their current always-rejected semantics on this path.
func RequestContext(r *http.Request) context.Context {
	ctx := r.Context()
	if pk := r.Header.Get("pubkey"); pk != "" {
		ctx = context.WithValue(ctx, "userPubkey", pk)
	}
	ctx = context.WithValue(ctx, ClientIPContextKey, clientIPFromRequest(r))
	traceID, rootTraceID := traceIDsFromHeaders(r.Header)
	if traceID != "" {
		ctx = context.WithValue(ctx, traceIDContextKey, traceID)
	}
	if rootTraceID != "" {
		ctx = context.WithValue(ctx, rootTraceIDContextKey, rootTraceID)
	}
	return ctx
}

// AdmitReq runs the full REQ admission chain (scope, blocklist, MaxFilters,
// anchor — whatever the relay's AcceptReqWithReason implements) with the ws
// query-path semantics. The empty authedPubkey mirrors the HTTP paths: the
// policy falls back to the userPubkey context value for scope checks.
func (s *Server) AdmitReq(ctx context.Context, filters nostr.Filters) (bool, string) {
	ok, reason, _, _ := s.AdmitReqRewrite(ctx, filters)
	return ok, reason
}

// CountEventsRPC mirrors doCount for the internal HTTP API: reader store,
// NIP-45 capability check, admission with the count query path, and
// silently-skipped per-filter count errors. The three return values are
// mutually exclusive in the same order the ws handler replies: closedReason
// → CLOSED, notice → NOTICE, otherwise the count (0 is a valid count).
func (s *Server) CountEventsRPC(ctx context.Context, filters nostr.Filters) (count int64, closedReason string, notice string) {
	store := s.relay.Storage(ctx)
	if reader := s.relay.ReaderStorage(ctx); reader != nil {
		store = reader
	}
	counter, ok := store.(EventCounter)
	if !ok {
		return 0, "", "restricted: this relay does not support NIP-45"
	}

	ctx = context.WithValue(ctx, QueryPathContextKey, "count")
	ok, reason, rw := s.admitReq(ctx, "", filters, "")
	if !ok {
		return 0, reason, ""
	}
	defer rw.done()
	filters, _, egress := applyRewrite(filters, nil, rw)

	total := int64(0)
	for i, filter := range filters {
		c, err := s.countFilterInSlot(ctx, counter, store, filter, egressAt(egress, i))
		if err != nil {
			s.logStoreError(ctx, "count failed", err, "filter_idx", i)
			continue
		}
		total += c
	}
	return total, "", ""
}

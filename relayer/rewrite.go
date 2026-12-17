package relayer

import (
	"context"

	"github.com/nbd-wtf/go-nostr"
)

// ReqRewrite is what a relay may hand back from admission to narrow an
// accepted request (the relay's exposure rewrite). A nil *ReqRewrite
// means "serve the request exactly as sent", which is the only value a relay
// returns while the feature is off, so every handler then follows the same
// code path as before this hook existed.
type ReqRewrite struct {
	// Filters replaces the request filters for the store query AND the live
	// subscription (setListener). Same length and order as the request.
	Filters nostr.Filters
	// Drop marks filters removed by the rewrite: they are neither queried nor
	// subscribed. nil means none. Same length as Filters when set.
	Drop []bool
	// Egress holds a per-filter check applied to every event before it is
	// sent (history only; live events are matched against Filters). A nil
	// slice or a nil entry means no check. An event failing the check is
	// skipped and does not count towards the filter's limit. On the COUNT
	// paths a non-nil entry makes the filter counted by querying and checking
	// each event instead of the store's count.
	Egress []func(*nostr.Event) bool
	// Changed reports that Filters/Drop differ from the request (enforce mode
	// and at least one filter narrowed or dropped). The internal req-accept
	// API returns the rewritten filters to the gateway only when set.
	Changed bool
	// Done, when set, is called once after the request has been served
	// (shadow summaries).
	Done func()
}

// ReqAccepterRewriter, when implemented by the relay, is used instead of
// ReqAccepterWithReason: it runs admission and returns the rewrite for an
// accepted request in one pass so the scope data is looked up only once.
type ReqAccepterRewriter interface {
	AcceptReqRewrite(ctx context.Context, id string, filters nostr.Filters, authedPubkey string) (bool, string, *ReqRewrite)
}

// admitReq runs admission and, when the relay supports it, returns the rewrite
// for the accepted request (nil when nothing is to be changed).
func (s *Server) admitReq(ctx context.Context, id string, filters nostr.Filters, authedPubkey string) (bool, string, *ReqRewrite) {
	if a, ok := s.relay.(ReqAccepterRewriter); ok {
		ok, reason, rw := a.AcceptReqRewrite(ctx, id, filters, authedPubkey)
		if !ok {
			return false, reason, nil
		}
		if rw != nil && len(rw.Filters) != len(filters) {
			// a malformed rewrite must not shift filters against their
			// flags; serve the request as sent
			s.logger().ErrorContext(ctx, "malformed request rewrite ignored", "rewrite_filters", len(rw.Filters), "filters", len(filters))
			rw = nil
		}
		return true, "", rw
	}
	ok, reason := s.acceptReq(ctx, id, filters, authedPubkey)
	return ok, reason, nil
}

// applyRewrite returns the filters to serve, their limit:0 flags and their
// egress checks. With a nil rewrite it returns its inputs unchanged and nil
// egress.
func applyRewrite(filters nostr.Filters, limitZero []bool, rw *ReqRewrite) (nostr.Filters, []bool, []func(*nostr.Event) bool) {
	if rw == nil {
		return filters, limitZero, nil
	}
	out := make(nostr.Filters, 0, len(rw.Filters))
	outZero := make([]bool, 0, len(rw.Filters))
	var egress []func(*nostr.Event) bool
	for i, f := range rw.Filters {
		if i < len(rw.Drop) && rw.Drop[i] {
			continue
		}
		var eg func(*nostr.Event) bool
		if i < len(rw.Egress) {
			eg = rw.Egress[i]
		}
		if eg != nil && egress == nil {
			egress = make([]func(*nostr.Event) bool, len(out), cap(out))
		}
		if egress != nil {
			egress = append(egress, eg)
		}
		out = append(out, f)
		outZero = append(outZero, i < len(limitZero) && limitZero[i])
	}
	return out, outZero, egress
}

func egressAt(egress []func(*nostr.Event) bool, i int) func(*nostr.Event) bool {
	if i < len(egress) {
		return egress[i]
	}
	return nil
}

func (rw *ReqRewrite) done() {
	if rw != nil && rw.Done != nil {
		rw.Done()
	}
}

// AdmitReqRewrite is AdmitReq that also returns the rewritten filters when
// the relay narrowed the request in enforce mode (changed == true). With
// changed == false the caller keeps the filters it sent.
func (s *Server) AdmitReqRewrite(ctx context.Context, filters nostr.Filters) (accepted bool, reason string, rewritten nostr.Filters, changed bool) {
	ctx = context.WithValue(ctx, QueryPathContextKey, "ws")
	ok, reason, rw := s.admitReq(ctx, "", filters, "")
	if !ok {
		return false, reason, nil, false
	}
	defer rw.done()
	if rw == nil || !rw.Changed {
		return true, "", nil, false
	}
	out, _, _ := applyRewrite(rw.Filters, nil, rw)
	return true, "", out, true
}

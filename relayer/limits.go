package relayer

import (
	"context"
	"fmt"
	"strconv"
)

// Limits bounds what one client can make the relay read, hold or run with a
// single connection or request. A zero (or negative) field means its default.
// When a limit is exceeded the request is refused with a clear reason; the
// connection stays open, except for an oversized WebSocket message, which
// closes it with status 1009 (message too big).
//
// The defaults are far above what the clients send: messages are tens of
// kilobytes, an EVENTS batch carries two events, a connection holds a few
// subscriptions, and an HTTP /query request carries at most about 40 filters
// (13 chats with up to 3 filters each).
type Limits struct {
	// MaxMessageBytes is the WebSocket read limit (one message).
	MaxMessageBytes int64
	// MaxBatchEvents is the number of events of one EVENTS batch (WebSocket
	// EVENTS and the internal batch API).
	MaxBatchEvents int
	// MaxSubscriptions is the number of open subscriptions of one WebSocket
	// connection. A REQ that reuses an open subscription id replaces it and
	// does not count.
	MaxSubscriptions int
	// MaxSubIDLength is the length of a subscription id (REQ, COUNT).
	MaxSubIDLength int
	// HTTPMaxBodyBytes is the size of an HTTP /query request body.
	HTTPMaxBodyBytes int64
	// HTTPFilterConcurrency is the number of filters of one HTTP /query
	// request read from the database at the same time. Each of them holds a
	// slot of the database concurrency limit (RELAY_DB_MAX_CONCURRENCY), so
	// this bounds the slots one request can hold: a request with many
	// filters cannot take every slot and keep REQ and COUNT waiting. The
	// other filters of the request wait for their turn (within the request
	// timeout); none is refused.
	HTTPFilterConcurrency int
}

// Default limits. The number of filters of an HTTP /query request is an HTTP
// query limit (HTTPQueryLimits.MaxFilters, default DefaultHTTPMaxFilters).
const (
	DefaultMaxMessageBytes  = 16 << 20 // 16 MiB
	DefaultMaxBatchEvents   = 100
	DefaultMaxSubscriptions = 50
	DefaultMaxSubIDLength   = 100
	DefaultHTTPMaxBodyBytes = 4 << 20 // 4 MiB
	DefaultHTTPMaxFilters   = 100
	// DefaultHTTPFilterConcurrency keeps a request well under the default
	// database concurrency limit (32) while a client batch of about 40
	// filters still runs in about ten rounds of short indexed queries.
	DefaultHTTPFilterConcurrency = 4
)

// WithLimits sets the resource limits (see Limits); fields left zero keep
// their defaults.
func WithLimits(l Limits) Option {
	return func(o *Options) {
		o.limits = l
	}
}

func (l Limits) withDefaults() Limits {
	if l.MaxMessageBytes <= 0 {
		l.MaxMessageBytes = DefaultMaxMessageBytes
	}
	if l.MaxBatchEvents <= 0 {
		l.MaxBatchEvents = DefaultMaxBatchEvents
	}
	if l.MaxSubscriptions <= 0 {
		l.MaxSubscriptions = DefaultMaxSubscriptions
	}
	if l.MaxSubIDLength <= 0 {
		l.MaxSubIDLength = DefaultMaxSubIDLength
	}
	if l.HTTPMaxBodyBytes <= 0 {
		l.HTTPMaxBodyBytes = DefaultHTTPMaxBodyBytes
	}
	if l.HTTPFilterConcurrency <= 0 {
		l.HTTPFilterConcurrency = DefaultHTTPFilterConcurrency
	}
	return l
}

// Limits returns the limits in effect, defaults filled in.
func (s *Server) Limits() Limits {
	if s.options == nil {
		return Limits{}.withDefaults()
	}
	return s.options.limits.withDefaults()
}

// acquireDBSlot takes a slot of the database concurrency limit
// (RELAY_DB_MAX_CONCURRENCY, shared by REQ, COUNT and HTTP /query), waiting
// until one is free or ctx ends. The returned function gives the slot back.
// Without a limit (the server not started) it returns at once.
func (s *Server) acquireDBSlot(ctx context.Context) (release func(), err error) {
	if s.dbSem == nil {
		return func() {}, nil
	}
	select {
	case s.dbSem <- struct{}{}:
		return func() { <-s.dbSem }, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// Reasons sent when a limit is exceeded (NIP-01 machine-readable prefixes).
func reasonTooManyEvents(n, max int) string {
	return fmt.Sprintf("invalid: too many events in one batch (%d, max %d)", n, max)
}

func reasonSubIDTooLong(max int) string {
	return "invalid: subscription id too long (max " + strconv.Itoa(max) + " characters)"
}

func reasonTooManySubscriptions(max int) string {
	return "blocked: too many subscriptions on this connection (max " + strconv.Itoa(max) + "); close one first"
}

package relayer

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"sync"
	"time"

	"github.com/MosaviOrg/Mosavi-Eventstore/postgresql"
	"github.com/MosaviOrg/Mosavi-Relay-Service/relayer/v2/internal/logmask"
	"github.com/nbd-wtf/go-nostr"
)

// Helper functions
func isDisappearingMessage(evt nostr.Event) bool {
	for _, tag := range evt.Tags {
		if len(tag) >= 2 && tag[0] == "l" && tag[1] == "disappearing" {
			return true
		}
	}
	return false
}

// The validation errors of a disappearing message are client errors
// (clientErrorf): the caller logs them at DEBUG, store failures at ERROR.
func (s *Server) handleDisappearingMessage(ctx context.Context, evt nostr.Event) error {
	s.logger().DebugContext(ctx, "disappearing message", "event_id", evt.ID, "pubkey", logmask.Pubkey(evt.PubKey))

	var ttl int64
	var expiration time.Time

	// Extract the TTL and expiration information
	for _, tag := range evt.Tags {
		if len(tag) < 2 {
			continue
		}

		switch tag[0] {
		case "ttl":
			var err error
			ttl, err = strconv.ParseInt(tag[1], 10, 64)
			if err != nil {
				// the strconv error text embeds the tag value; keep only the reason
				var numErr *strconv.NumError
				if errors.As(err, &numErr) {
					err = numErr.Err
				}
				return clientErrorf("invalid ttl value: %v", err)
			}
			if ttl <= 0 {
				return clientErrorf("TTL must be positive, got %d", ttl)
			}
		case "expiration":
			timestamp, err := strconv.ParseInt(tag[1], 10, 64)
			if err != nil {
				var numErr *strconv.NumError
				if errors.As(err, &numErr) {
					err = numErr.Err
				}
				return clientErrorf("invalid expiration timestamp: %v", err)
			}
			expiration = time.Unix(timestamp, 0)
			if expiration.Before(time.Now()) {
				return clientErrorf("message already expired")
			}
		}
	}

	// Validate the required tags
	if ttl == 0 {
		return clientErrorf("missing ttl tag")
	}
	if expiration.IsZero() {
		return clientErrorf("missing expiration tag")
	}

	// Validate that the expiration time is greater than created_at+ttl
	createdAt := time.Unix(int64(evt.CreatedAt), 0)
	minExpiration := createdAt.Add(time.Duration(ttl) * time.Second)
	if expiration.Before(minExpiration) {
		return clientErrorf("expiration time must be greater than created_at + ttl")
	}

	// Call PostgresBackend directly with the passed-in context (which may carry a transaction)
	store := s.relay.Storage(ctx)
	if postgresBackend, ok := store.(*postgresql.PostgresBackend); ok {
		return postgresBackend.UpsertDisappearing(ctx, evt.ID, ttl, expiration, createdAt)
	}

	// For non-PostgreSQL backends, warn (once) but do not return an error
	s.warnDisappearingUnsupported()
	return nil
}

var disappearingUnsupportedOnce sync.Once

// warnDisappearingUnsupported warns once per process that disappearing
// messages are stored as plain events on this backend (no expiry).
func (s *Server) warnDisappearingUnsupported() {
	disappearingUnsupportedOnce.Do(func() {
		s.logger().Warn("disappearing messages need the PostgreSQL backend; they are stored without expiry")
	})
}

// handle disappearing message list - simplified to use PostgresBackend directly
func (s *Server) handleDisappearingMessageList(ctx context.Context, events []nostr.Event) error {
	if len(events) == 0 {
		return nil
	}

	s.logger().DebugContext(ctx, "disappearing messages in batch", "events", len(events))

	// Call PostgresBackend directly with the passed-in context (which may carry a transaction)
	store := s.relay.Storage(ctx)
	postgresBackend, ok := store.(*postgresql.PostgresBackend)
	if !ok {
		s.warnDisappearingUnsupported()
		return nil
	}

	// Process each disappearing-message event
	for _, evt := range events {
		var ttl int64
		var expiration time.Time

		// Extract the TTL and expiration information
		for _, tag := range evt.Tags {
			if len(tag) < 2 {
				continue
			}
			switch tag[0] {
			case "ttl":
				if parsed, err := strconv.ParseInt(tag[1], 10, 64); err == nil && parsed > 0 {
					ttl = parsed
				}
			case "expiration":
				if timestamp, err := strconv.ParseInt(tag[1], 10, 64); err == nil {
					expiration = time.Unix(timestamp, 0)
				}
			}
		}

		// Validate the required tags
		if ttl == 0 || expiration.IsZero() {
			s.logger().DebugContext(ctx, "disappearing message skipped: missing ttl or expiration tag", "event_id", evt.ID)
			continue
		}

		// Validate the expiration time
		createdAt := time.Unix(int64(evt.CreatedAt), 0)
		minExpiration := createdAt.Add(time.Duration(ttl) * time.Second)
		if expiration.Before(minExpiration) || expiration.Before(time.Now()) {
			s.logger().DebugContext(ctx, "disappearing message skipped: invalid expiration time", "event_id", evt.ID)
			continue
		}

		// Call the UpsertDisappearing method of PostgresBackend (supports a transaction context);
		// a failure is logged once by the caller
		if err := postgresBackend.UpsertDisappearing(ctx, evt.ID, ttl, expiration, createdAt); err != nil {
			return fmt.Errorf("failed to store disappearing message %s: %w", evt.ID, err)
		}

		s.logger().DebugContext(ctx, "disappearing message stored", "event_id", evt.ID, "ttl_s", ttl,
			"expires", expiration.UTC().Format(time.RFC3339))
	}

	return nil
}

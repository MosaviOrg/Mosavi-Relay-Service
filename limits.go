package main

// Resource limits per connection / request (see relayer.Limits):
//
//   NOSTR_RELAY_WS_MAX_MESSAGE_BYTES=<n>   (16777216 = 16 MiB) WebSocket message; also NIP-11 max_message_length
//   NOSTR_RELAY_MAX_BATCH_EVENTS=<n>       (100) events per EVENTS batch (WebSocket and /internal/v1/events/batch)
//   NOSTR_RELAY_MAX_SUBSCRIPTIONS=<n>      (50) open subscriptions per WebSocket connection; NIP-11 max_subscriptions
//   NOSTR_RELAY_MAX_SUBID_LENGTH=<n>       (100) subscription id length; NIP-11 max_subid_length
//   NOSTR_RELAY_HTTP_MAX_BODY_BYTES=<n>    (4194304 = 4 MiB) HTTP /query request body
//   NOSTR_RELAY_HTTP_MAX_FILTERS=<n>       (100) filters per HTTP /query request
//   NOSTR_RELAY_HTTP_FILTER_CONCURRENCY=<n> (4) filters of one HTTP /query request read at the same
//                                           time, i.e. the RELAY_DB_MAX_CONCURRENCY slots it can hold
//
// REQ and COUNT over the WebSocket keep the NIP-11 max_filters (30). Invalid
// or non-positive values fall back to the default.

import (
	"log/slog"

	"github.com/MosaviOrg/Mosavi-Relay-Service/relayer/v2"
)

func loadRelayLimits() relayer.Limits {
	return relayer.Limits{
		MaxMessageBytes:       int64(envPositiveInt("NOSTR_RELAY_WS_MAX_MESSAGE_BYTES", relayer.DefaultMaxMessageBytes, false)),
		MaxBatchEvents:        envPositiveInt("NOSTR_RELAY_MAX_BATCH_EVENTS", relayer.DefaultMaxBatchEvents, false),
		MaxSubscriptions:      envPositiveInt("NOSTR_RELAY_MAX_SUBSCRIPTIONS", relayer.DefaultMaxSubscriptions, false),
		MaxSubIDLength:        envPositiveInt("NOSTR_RELAY_MAX_SUBID_LENGTH", relayer.DefaultMaxSubIDLength, false),
		HTTPMaxBodyBytes:      int64(envPositiveInt("NOSTR_RELAY_HTTP_MAX_BODY_BYTES", relayer.DefaultHTTPMaxBodyBytes, false)),
		HTTPFilterConcurrency: envPositiveInt("NOSTR_RELAY_HTTP_FILTER_CONCURRENCY", relayer.DefaultHTTPFilterConcurrency, false),
	}
}

func loadHTTPMaxFilters() int {
	return envPositiveInt("NOSTR_RELAY_HTTP_MAX_FILTERS", relayer.DefaultHTTPMaxFilters, false)
}

// applyRelayLimits makes the NIP-11 document advertise the enforced limits
// and logs them.
func applyRelayLimits(l relayer.Limits) {
	relayLimitationDocument.MaxMessageLength = int(l.MaxMessageBytes)
	relayLimitationDocument.MaxSubscriptions = l.MaxSubscriptions
	relayLimitationDocument.MaxSubidLength = l.MaxSubIDLength
	relayLimitationDocument.MaxContentLength = int(l.MaxMessageBytes) // an event is never larger than its message
	slog.Info("resource limits",
		"ws_max_message_bytes", l.MaxMessageBytes,
		"max_batch_events", l.MaxBatchEvents,
		"max_subscriptions", l.MaxSubscriptions,
		"max_subid_length", l.MaxSubIDLength,
		"http_max_body_bytes", l.HTTPMaxBodyBytes,
		"http_max_filters", loadHTTPMaxFilters(),
		"http_filter_concurrency", l.HTTPFilterConcurrency,
		"max_filters", relayLimitationDocument.MaxFilters,
	)
}

package relayer

import (
	"context"
	"encoding/json"

	"github.com/MosaviOrg/Mosavi-Eventstore"
	"github.com/nbd-wtf/go-nostr"
	"github.com/nbd-wtf/go-nostr/nip11"
)

// Relay is the main interface for implementing a nostr relay.
type Relay interface {
	// Name is used as the "name" field in NIP-11 and as a prefix in default Server logging.
	// For other NIP-11 fields, see [Informationer].
	Name() string
	// Init is called at the very beginning by [Server.Start], allowing a relay
	// to initialize its internal resources.
	// Also see [eventstore.Store.Init].
	Init() error
	// AcceptEvent is called for every nostr event received by the server.
	// If the returned value is true, the event is passed on to [Storage.SaveEvent].
	// Otherwise, the server responds with a negative and "blocked" message as described
	// in NIP-20.
	AcceptEvent(context.Context, *nostr.Event) (bool, string)
	// Storage returns the relay storage implementation (writer)
	Storage(context.Context) eventstore.Store
	// ReaderStorage returns the relay read-only storage implementation (reader, fallback to writer if nil)
	ReaderStorage(context.Context) eventstore.Store
}

// EventPermissionChecker, when implemented by a Relay, is consulted by
// IngestEvent / IngestEvents for every event whose id and signature checks
// passed (in a batch also AcceptEvent); it is how the relay checks channel
// send permission on every write path. It runs before the storage
// transaction is opened, so it may call other services without holding a DB
// transaction.
//
// Unlike an AcceptEvent rejection (which aborts a whole EVENTS batch), a
// rejection here only drops that one event: it is answered with its own
// OK false and the reason, the rest of the batch is stored as usual. The
// reason should carry a NIP-01 prefix such as "blocked:".
//
// Returning (true, "") must leave the event's handling unchanged.
//
// When the relay also implements EventPermissionScope, an event in scope
// that is already stored is not checked (see there).
type EventPermissionChecker interface {
	CheckEventPermission(ctx context.Context, evt *nostr.Event) (ok bool, reason string)
}

// EventPermissionScope is optionally implemented next to
// EventPermissionChecker. PermissionCheckApplies reports whether
// CheckEventPermission would examine evt at all (for example only channel
// messages from senders that are not exempt, and only while the check is
// on). For such an event IngestEvent / IngestEvents first look its id up in
// the store: a stored event is answered OK true with the store's duplicate
// reason right away, without the check and without being written,
// broadcast or handled again (an AcceptEvent refusal still wins on the
// single-event path, as it does for any write). New events and events out of
// scope are handled as before; without this interface nothing is looked up.
type EventPermissionScope interface {
	PermissionCheckApplies(evt *nostr.Event) bool
}

// ReqAccepter is the main interface for implementing a nostr relay.
type ReqAccepter interface {
	// AcceptReq is called for every nostr request filters received by the
	// server. If the returned value is true, the filtres is passed on to
	// [Storage.QueryEvent].
	AcceptReq(ctx context.Context, id string, filters nostr.Filters, authedPubkey string) bool
}

// ReqAccepterWithReason is preferred over ReqAccepter when implemented. The
// returned reason is delivered to the client: as a CLOSED envelope for REQ and
// COUNT, and as the error message of the HTTP /query response. Reasons should
// use NIP-01 machine-readable prefixes such as "blocked:" or "rate-limited:".
type ReqAccepterWithReason interface {
	AcceptReqWithReason(ctx context.Context, id string, filters nostr.Filters, authedPubkey string) (bool, string)
}

// Auther is the interface for implementing NIP-42.
// ServiceURL() returns the URL used to verify the "AUTH" event from clients.
type Auther interface {
	ServiceURL() string
}

// AuthRelayURLResolver, when implemented by an Auther, chooses the URL the
// "relay" tag of a NIP-42 AUTH event is checked against (instead of always
// using ServiceURL), so one relay can accept several public hostnames. It is
// only called with a non-empty relay tag. Returning ok=false or an empty URL
// refuses the AUTH.
type AuthRelayURLResolver interface {
	ExpectedAuthRelayURL(relayTag string) (expected string, ok bool)
}

// AuthAccepter, when implemented, is consulted after a NIP-42 AUTH event has
// been validated. Returning false refuses the AUTH: the connection is not
// marked as authenticated and the client gets OK=false with the reason.
type AuthAccepter interface {
	AcceptAuth(ctx context.Context, pubkey string) (bool, string)
}

type Injector interface {
	InjectEvents() chan nostr.Event
}

// EventBroadcaster, if implemented by the outer relay, will be invoked
// whenever an event is accepted so the implementation can propagate
// the event to other relay instances (e.g., via Redis Pub/Sub).
//
// The relayer core only checks for this interface and calls it; it does not
// implement any transport itself.
type EventBroadcaster interface {
	BroadcastEvent(*nostr.Event)
}

// ScopeInvalidator, if implemented by the outer relay, is told after a group
// management transaction (3046/3047) commits which members' query scope
// changed: pubkeys whose own membership changed, and values (group ids) whose
// member set changed. Nothing is queued when ScopeInvalidationEnabled is false.
type ScopeInvalidator interface {
	ScopeInvalidationEnabled() bool
	InvalidateScope(ctx context.Context, pubkeys, values []string)
}

// Informationer is called to compose NIP-11 response to an HTTP request
// with application/nostr+json mime type.
// See also [Relay.Name].
type Informationer interface {
	GetNIP11InformationDocument() nip11.RelayInformationDocument
}

// CustomWebSocketHandler, if implemented, is passed nostr message types unrecognized
// by the server.
// The server handles "EVENT", "REQ" and "CLOSE" messages, as described in NIP-01.
type CustomWebSocketHandler interface {
	HandleUnknownType(ws *WebSocket, typ string, request []json.RawMessage)
}

// ShutdownAware is called during the server shutdown.
// See [Server.Shutdown] for details.
type ShutdownAware interface {
	OnShutdown(context.Context)
}

// Logger is what [Server] uses to log messages.
type Logger interface {
	Infof(format string, v ...any)
	Warningf(format string, v ...any)
	Errorf(format string, v ...any)
}

// ContextLogger is optionally implemented by a [Logger]. When it is, request
// entry logs are passed the request context so that context-scoped values
// (for example [ClientInfo]) can be emitted as structured fields. The
// formatted message must be the same text Infof would produce.
type ContextLogger interface {
	InfofContext(ctx context.Context, format string, v ...any)
}

// AdvancedDeleter methods are called before and after [Storage.DeleteEvent].
type AdvancedDeleter interface {
	BeforeDelete(ctx context.Context, id string, pubkey string)
	AfterDelete(id string, pubkey string)
}

// AdvancedSaver methods are called before and after [Storage.SaveEvent].
type AdvancedSaver interface {
	BeforeSave(context.Context, *nostr.Event)
	AfterSave(*nostr.Event)
}

type EventCounter interface {
	CountEvents(ctx context.Context, filter nostr.Filter) (int64, error)
}

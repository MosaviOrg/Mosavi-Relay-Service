package relayer

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"hash/fnv"
	"os"
	"regexp"
	"strings"
	"time"

	"sync"

	"github.com/MosaviOrg/Mosavi-Eventstore"
	"github.com/MosaviOrg/Mosavi-Eventstore/postgresql"
	"github.com/MosaviOrg/Mosavi-Relay-Service/relayer/v2/internal/logmask"
	"github.com/jmoiron/sqlx"
	"github.com/nbd-wtf/go-nostr"
	"github.com/nbd-wtf/go-nostr/nip04"
	"github.com/nbd-wtf/go-nostr/nip44"
)

// GroupManagementConfig holds the configuration for group management
type GroupManagementConfig struct {
	BotPrivateKey string
}

// GroupConfigProvider interface for getting group management configuration
type GroupConfigProvider interface {
	GetGroupManagementConfig() interface{} // Use interface{} for flexibility
}

// GroupMembershipData represents the data structure for group membership based on entgo schema
type GroupMembershipData struct {
	EventID             string  `json:"event_id" db:"event_id"`
	GroupID             string  `json:"group_id" db:"group_id"`
	MemberPubkey        string  `json:"member_pubkey" db:"member_pubkey"`
	EncryptedSessionKey string  `json:"encrypted_session_key" db:"encrypted_session_key"`
	AdminPubkey         string  `json:"admin_pubkey" db:"admin_pubkey"`
	GenPubkey           string  `json:"gen_pubkey" db:"gen_pubkey"`
	PreGenPubkey        *string `json:"pre_gen_pubkey" db:"pre_gen_pubkey"`
	Latest              bool    `json:"latest" db:"latest"`
	DecryptType         int     `json:"decrypt_type" db:"decrypt_type"`
	CreatedAt           int64   `json:"created_at" db:"created_at"`
	InsertedAt          int64   `json:"inserted_at" db:"inserted_at"`
}

// AdminKeyData represents the data structure for admin keys based on entgo schema
type AdminKeyData struct {
	EventID             string `json:"event_id" db:"event_id"`
	GroupID             string `json:"group_id" db:"group_id"`
	OwnerPubkey         string `json:"owner_pubkey" db:"owner_pubkey"`
	UserPubkey          string `json:"user_pubkey" db:"user_pubkey"`
	EncryptedPrivateKey string `json:"encrypted_private_key" db:"encrypted_private_key"`
	Latest              bool   `json:"latest" db:"latest"`
	CreatedAt           int64  `json:"created_at" db:"created_at"`
	InsertedAt          int64  `json:"inserted_at" db:"inserted_at"`
}

// SessionKeyRotationRequest represents the structure for 3046 events (gen-key update)
type SessionKeyRotationRequest struct {
	GroupID       string     `json:"groupId"`
	GenPubkey     string     `json:"genPubkey,omitempty"`
	PreGenPubkey  *string    `json:"preGenPubkey,omitempty"`
	EncryptPubkey string     `json:"encryptPubkey,omitempty"`
	Members       [][]string `json:"members,omitempty"`
	CreatedAt     int64      `json:"createdAt,omitempty"`
}

// AdminKeyUpdateRequest represents the structure for 3046 events (admin-key update)
type AdminKeyUpdateRequest struct {
	GroupID       string     `json:"groupId"`
	EncryptPubkey string     `json:"encryptPubkey,omitempty"`
	Roles         [][]string `json:"roles,omitempty"`
	CreatedAt     int64      `json:"createdAt,omitempty"`
}

// MemberAdditionRequest represents the structure for 3047 events (same as session key rotation)
type MemberAdditionRequest struct {
	Type          string `json:"type,omitempty"`
	GroupID       string `json:"groupId"`
	GenPubkey     string `json:"genPubkey"`
	PreGenPubkey  string `json:"preGenPubkey"` // ignored for additions: taken from the current gen key
	EncryptPubkey string `json:"encryptPubkey,omitempty"`
	// Members: [member pubkey, gen private key encrypted to that member]
	Members [][]string `json:"members,omitempty"`
	// CreatedAt is ignored for additions: the rows take the time of the
	// current gen key (see handleMemberAdditionEvent).
	CreatedAt int64 `json:"createdAt"`
}

// groupTimeMaxSkew bounds the createdAt a group management update may claim.
// The newest created_at of a group decides which gen key (and which admin
// keys) are "latest", and whether a 3046 snapshot is newer than the stored
// group_current_members, so a time far in the future would freeze both until
// that time. A claimed createdAt later than now + groupTimeMaxSkew is
// replaced by the server's receive time (boundedGroupTime), and rows already
// stored with such a time are brought back to their receive time before the
// latest flags or the snapshot are recomputed (futureTimeFix).
const groupTimeMaxSkew = 10 * time.Minute

// boundedGroupTime returns the time (unix seconds) a 3046 update is stored
// with: the claimed createdAt, or the event's created_at when it is missing,
// replaced by now when it is not positive or later than now + groupTimeMaxSkew.
func boundedGroupTime(claimed int64, evtCreatedAt nostr.Timestamp, now time.Time) int64 {
	ts := claimed
	if ts <= 0 {
		ts = int64(evtCreatedAt)
	}
	if ts <= 0 || ts > now.Add(groupTimeMaxSkew).Unix() {
		return now.Unix()
	}
	return ts
}

// futureTimeFix returns the statement that brings the rows of one group
// (arguments: group id, groupTimeMaxSkew in seconds) whose created_at is later
// than now + groupTimeMaxSkew back to receiveCol (the server time the row was
// written), never later than now. Such rows can only come from before the
// bound existed; without this a normal update could never become newer.
func futureTimeFix(table, receiveCol string) string {
	return fmt.Sprintf(`UPDATE %s SET created_at = LEAST(%s, now()) WHERE group_id = $1 AND created_at > now() + $2 * interval '1 second'`, table, receiveCol)
}

func groupTimeMaxSkewSeconds() int64 { return int64(groupTimeMaxSkew / time.Second) }

// IsShareableRequest represents the structure for 20041 events
type IsShareableRequest struct {
	GroupID     string `json:"groupId"`
	IsShareable bool   `json:"shareable"`
}

// JoinApprovalRequest represents the structure for 20042 events
type JoinApprovalRequest struct {
	GroupID                string `json:"groupId"`
	IsJoinApprovalRequired bool   `json:"review"`
}

// AliasRequest represents the structure for 39304 events
type AliasRequest struct {
	GroupID string `json:"groupId"`
	Alias   string `json:"alias"`
}

// GroupApprovalData represents the data structure for group approval status
type GroupApprovalData struct {
	GroupID                string    `json:"group_id" db:"group_id"`
	IsJoinApprovalRequired bool      `json:"is_join_approval_required" db:"is_join_approval_required"`
	CreatedAt              time.Time `json:"created_at" db:"created_at"`
	UpdatedAt              time.Time `json:"updated_at" db:"updated_at"`
	IsDissolved            bool      `json:"is_dissolved" db:"is_dissolved"`
}

// MemberAliasData represents the data structure for member aliases
type MemberAliasData struct {
	GroupID      string    `json:"group_id" db:"group_id"`
	MemberPubkey string    `json:"member_pubkey" db:"member_pubkey"`
	Alias        string    `json:"alias" db:"alias"`
	CreatedAt    time.Time `json:"created_at" db:"created_at"`
}

// Sentinel errors to signal non-fatal skips for group management handling
var (
	errBotKeyNotConfigured         = fmt.Errorf("bot private key not configured")
	errUnsupportedGroupMgmtBackend = fmt.Errorf("group management requires PostgreSQL backend")
)

// Fixed errors for operations with the bot private key. The key errors of
// go-nostr can contain the private key itself ("invalid private key: x
// coordinate <key> is not on the secp256k1 curve"), characters of it (hex
// decode errors) or full public keys, so they are never logged, wrapped or
// returned; one of these is returned instead.
var (
	errConversationKey = fmt.Errorf("failed to derive the encryption key with the bot key")
	errBotPubkey       = fmt.Errorf("failed to derive the bot public key")
	errBotSign         = fmt.Errorf("failed to sign with the bot key")
)

// optional schema provider interface; if implemented by relay, used to fetch schema
type GroupSchemaProvider interface {
	GetGroupManagementSchema() string
}

var schemaNameRe = regexp.MustCompile(`^[a-zA-Z_][a-zA-Z0-9_]*$`)

// getGroupSchema resolves schema for group management tables.
// Priority: relay provider -> env GROUP_MGMT_SCHEMA -> env RELAY_GROUP_SCHEMA -> "moss_api"
func (s *Server) getGroupSchema() string {
	if p, ok := s.relay.(GroupSchemaProvider); ok {
		if name := p.GetGroupManagementSchema(); schemaNameRe.MatchString(name) {
			return name
		} else if name != "" {
			s.warnInvalidSchemaOnce("provider", name)
		}
	}
	if env := os.Getenv("GROUP_MGMT_SCHEMA"); env != "" {
		if schemaNameRe.MatchString(env) {
			return env
		}
		s.warnInvalidSchemaOnce("GROUP_MGMT_SCHEMA", env)
	}
	if env := os.Getenv("RELAY_GROUP_SCHEMA"); env != "" {
		if schemaNameRe.MatchString(env) {
			return env
		}
		s.warnInvalidSchemaOnce("RELAY_GROUP_SCHEMA", env)
	}
	return "moss_api"
}

// invalidSchemaWarned keeps getGroupSchema (called for every statement) from
// repeating the same misconfiguration warning.
var invalidSchemaWarned sync.Map

func (s *Server) warnInvalidSchemaOnce(source, value string) {
	if _, seen := invalidSchemaWarned.LoadOrStore(source+"\x00"+value, struct{}{}); seen {
		return
	}
	s.logger().Warn("invalid group management schema name; using the default", "source", source,
		"value", value, "default", "moss_api")
}

// ---- Permission helpers ----

// isOwner returns true if pubkey is an owner for the group
func (s *Server) isOwner(ctx context.Context, backend *postgresql.PostgresBackend, groupID, pubkey string) (bool, error) {
	schema := s.getGroupSchema()
	query := fmt.Sprintf(`SELECT 1 FROM %s.admin_keys WHERE group_id = $1 AND owner_pubkey = $2 LIMIT 1`, schema)
	if tx, ok := eventstore.TxFrom(ctx); ok {
		var x int
		err := tx.QueryRowContext(ctx, query, groupID, pubkey).Scan(&x)
		if err == sql.ErrNoRows {
			return false, nil
		}
		if err != nil {
			return false, err
		}
		return true, nil
	}
	var x int
	err := backend.DB.QueryRowContext(ctx, query, groupID, pubkey).Scan(&x)
	if err == sql.ErrNoRows {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, nil
}

// isAdmin returns true if pubkey is an admin (has admin key with latest=true)
func (s *Server) isAdmin(ctx context.Context, backend *postgresql.PostgresBackend, groupID, pubkey string) (bool, error) {
	schema := s.getGroupSchema()
	query := fmt.Sprintf(`SELECT 1 FROM %s.admin_keys WHERE group_id = $1 AND user_pubkey = $2 AND latest = true LIMIT 1`, schema)
	if tx, ok := eventstore.TxFrom(ctx); ok {
		var x int
		err := tx.QueryRowContext(ctx, query, groupID, pubkey).Scan(&x)
		if err == sql.ErrNoRows {
			return false, nil
		}
		if err != nil {
			return false, err
		}
		return true, nil
	}
	var x int
	err := backend.DB.QueryRowContext(ctx, query, groupID, pubkey).Scan(&x)
	if err == sql.ErrNoRows {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, nil
}

// isMember returns true if pubkey is a current member of the group
func (s *Server) isMember(ctx context.Context, backend *postgresql.PostgresBackend, groupID, pubkey string) (bool, error) {
	schema := s.getGroupSchema()
	query := fmt.Sprintf(`SELECT 1 FROM %s.group_memberships WHERE group_id = $1 AND member_pubkey = $2 AND latest = true LIMIT 1`, schema)
	if tx, ok := eventstore.TxFrom(ctx); ok {
		var x int
		err := tx.QueryRowContext(ctx, query, groupID, pubkey).Scan(&x)
		if err == sql.ErrNoRows {
			return false, nil
		}
		if err != nil {
			return false, err
		}
		return true, nil
	}
	var x int
	err := backend.DB.QueryRowContext(ctx, query, groupID, pubkey).Scan(&x)
	if err == sql.ErrNoRows {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, nil
}

// preprocess group_current_members table
// if there is no record for the group in the table, insert the records from group_memberships
// if there are records, check if they are up to date (based on created_at between group_memberships and group_current_members)
func (s *Server) preprocessCurrentMembersInline(ctx context.Context, backend *postgresql.PostgresBackend, groupID string) error {
	schema := s.getGroupSchema()
	queryCheck := fmt.Sprintf(`SELECT 1 FROM %s.group_current_members WHERE group_id = $1 LIMIT 1`, schema)
	var x int
	if tx, ok := eventstore.TxFrom(ctx); ok {
		err := tx.QueryRowContext(ctx, queryCheck, groupID).Scan(&x)
		if err == nil {
			// Record exists, check if up to date
			return nil
		}
		if err != sql.ErrNoRows {
			return err
		}
		// No record, insert from group_memberships
		_, err = tx.ExecContext(ctx, fmt.Sprintf(`
INSERT INTO %s.group_current_members (group_id, member_pubkey, created_at, updated_at)
SELECT group_id, member_pubkey, created_at, inserted_at
FROM %s.group_memberships
WHERE group_id = $1 AND latest = true
`, schema, schema), groupID)
		return err
	}
	err := backend.DB.QueryRowContext(ctx, queryCheck, groupID).Scan(&x)
	if err == nil {
		// Record exists, nothing to do
		return nil
	}
	// No record, insert from group_memberships
	_, err = backend.DB.ExecContext(ctx, fmt.Sprintf(`
INSERT INTO %s.group_current_members (group_id, member_pubkey, created_at, updated_at)
SELECT group_id, member_pubkey, created_at, inserted_at
FROM %s.group_memberships
WHERE group_id = $1 AND latest = true
`, schema, schema), groupID)
	return err
}

// isJoinApprovalRequired returns whether the group currently requires join approval.
// If no record exists, defaults to false (no approval required).
func (s *Server) isJoinApprovalRequired(ctx context.Context, backend *postgresql.PostgresBackend, groupID string) (bool, error) {
	schema := s.getGroupSchema()
	query := fmt.Sprintf(`SELECT is_join_approval_required FROM %s.group_approval_status WHERE group_id = $1 LIMIT 1`, schema)
	var required bool
	if tx, ok := eventstore.TxFrom(ctx); ok {
		err := tx.QueryRowContext(ctx, query, groupID).Scan(&required)
		if err == sql.ErrNoRows {
			return false, nil
		}
		if err != nil {
			return false, err
		}
		return required, nil
	}
	err := backend.DB.QueryRowContext(ctx, query, groupID).Scan(&required)
	if err == sql.ErrNoRows {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return required, nil
}

// currentDisbandStatus returns whether the group is currently marked as dissolved.
func (s *Server) currentDisbandStatus(ctx context.Context, backend *postgresql.PostgresBackend, groupID string) (bool, error) {
	schema := s.getGroupSchema()
	query := fmt.Sprintf(`SELECT is_dissolved FROM %s.group_approval_status WHERE group_id = $1 LIMIT 1`, schema)
	var dissolved bool
	if tx, ok := eventstore.TxFrom(ctx); ok {
		err := tx.QueryRowContext(ctx, query, groupID).Scan(&dissolved)
		if err == sql.ErrNoRows {
			return false, nil
		}
		if err != nil {
			return false, err
		}
		return dissolved, nil
	}
	err := backend.DB.QueryRowContext(ctx, query, groupID).Scan(&dissolved)
	if err == sql.ErrNoRows {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return dissolved, nil
}

// ---- Consolidated permission helpers ----

// There is no "fresh group" rule: a group id without admin_keys rows is not a
// group that the first sender may set up. Groups are created by the group
// service (its own tables), never through these legacy events, so letting
// any sender register as the owner of an unknown id would only hand out
// owner / admin rights (and memberships that feed the query scope) to
// whoever asks first. Every lookup error refuses (fail closed).

// requireAdmin requires the sender to be a current admin of groupID.
func (s *Server) requireAdmin(ctx context.Context, backend *postgresql.PostgresBackend, groupID, pubkey string) error {
	if groupID == "" {
		return clientErrorf("forbidden: missing group id")
	}
	ok, err := s.isAdmin(ctx, backend, groupID, pubkey)
	if err != nil {
		return fmt.Errorf("permission check failed: %w", err)
	}
	if !ok {
		return clientErrorf("forbidden: requires admin of group %s", groupID)
	}
	return nil
}

// requireOwner requires the sender to be an owner of groupID.
func (s *Server) requireOwner(ctx context.Context, backend *postgresql.PostgresBackend, groupID, pubkey string) error {
	if groupID == "" {
		return clientErrorf("forbidden: missing group id")
	}
	ok, err := s.isOwner(ctx, backend, groupID, pubkey)
	if err != nil {
		return fmt.Errorf("permission check failed: %w", err)
	}
	if !ok {
		return clientErrorf("forbidden: requires owner of group %s", groupID)
	}
	return nil
}

// requireAdminOrOwner requires the sender to be a current admin or an owner
// of groupID (no "fresh group" rule, fail closed; see above).
func (s *Server) requireAdminOrOwner(ctx context.Context, backend *postgresql.PostgresBackend, groupID, pubkey string) error {
	if groupID == "" {
		return clientErrorf("forbidden: missing group id")
	}
	okAdmin, err := s.isAdmin(ctx, backend, groupID, pubkey)
	if err != nil {
		return fmt.Errorf("permission check failed: %w", err)
	}
	if okAdmin {
		return nil
	}
	okOwner, err := s.isOwner(ctx, backend, groupID, pubkey)
	if err != nil {
		return fmt.Errorf("permission check failed: %w", err)
	}
	if okOwner {
		return nil
	}
	return clientErrorf("forbidden: requires admin or owner of group %s", groupID)
}

// requireSenderMember ensures the sender is a current member of the group
func (s *Server) requireSenderMember(ctx context.Context, backend *postgresql.PostgresBackend, groupID, pubkey string) error {
	ok, err := s.isMember(ctx, backend, groupID, pubkey)
	if err != nil {
		return fmt.Errorf("failed to verify sender membership: %w", err)
	}
	if !ok {
		return clientErrorf("forbidden: sender %s is not a member of group %s", logmask.Pubkey(pubkey), groupID)
	}
	return nil
}

// checkJoinApprovalAllowsAdd returns an error if the group requires join
// approval (members are then not added through 3047) or if that cannot be
// confirmed: a failed lookup refuses (fail closed).
func (s *Server) checkJoinApprovalAllowsAdd(ctx context.Context, backend *postgresql.PostgresBackend, groupID string) error {
	required, err := s.isJoinApprovalRequired(ctx, backend, groupID)
	if err != nil {
		return fmt.Errorf("join approval check failed for group %s: %w", groupID, err)
	}
	if required {
		return clientErrorf("forbidden: group %s requires join approval; cannot add members via 3047", groupID)
	}
	return nil
}

// lockGroup serialises the group management writes of one group (3046, 3047,
// 20041, 20042): it takes a transaction-scoped PostgreSQL advisory lock keyed
// by the group id, held until the surrounding transaction commits or rolls
// back, and is called before anything of the group is read. Without it a 3047
// addition could read the current gen key while a concurrent 3046 rotation
// replaces it and commit rows marked latest for the old key afterwards (two
// "latest" gen keys until the next rotation), and the join approval and admin
// checks could read a state a concurrent 20042 / 3046 is changing. The
// handlers run in one transaction (handleGroupManagementEventInline begins one
// when the caller has none); without a transaction every statement commits on
// its own, there is nothing to hold the lock for, and the call does nothing.
//
// A batch with events of several groups takes their locks in its own order; if
// another batch takes the same locks in the opposite order, PostgreSQL detects
// the deadlock and fails one of the two batches (nothing of it is stored).
func (s *Server) lockGroup(ctx context.Context, groupID string) error {
	if groupID == "" {
		return nil // refused by the permission checks
	}
	tx, ok := eventstore.TxFrom(ctx)
	if !ok {
		return nil
	}
	if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock($1)`, groupLockKey(groupID)); err != nil {
		return fmt.Errorf("failed to lock group %s: %w", groupID, err)
	}
	return nil
}

// groupLockKey is the advisory lock key of a group: the 64-bit FNV-1a hash of
// the group id with a fixed prefix (a collision only serialises two groups).
func groupLockKey(groupID string) int64 {
	h := fnv.New64a()
	h.Write([]byte("relay-group-management:"))
	h.Write([]byte(groupID))
	return int64(h.Sum64())
}

// handleGroupManagementEventInline processes group management events inline
func (s *Server) handleGroupManagementEventInline(ctx context.Context, evt *nostr.Event) error {
	// Get bot private key from relay config
	var botPrivateKey string
	if configProvider, ok := s.relay.(interface{ GetGroupManagementConfig() string }); ok {
		botPrivateKey = configProvider.GetGroupManagementConfig()
	}

	if botPrivateKey == "" {
		return errBotKeyNotConfigured
	}

	// Get the PostgreSQL backend first
	store := s.relay.Storage(ctx)
	postgresBackend, ok := store.(*postgresql.PostgresBackend)
	if !ok {
		return errUnsupportedGroupMgmtBackend
	}

	// Ensure schema exists once before processing - use direct DB connection
	if err := s.ensureGroupMembershipsSchemaInline(ctx, postgresBackend); err != nil {
		return fmt.Errorf("failed to ensure group management schema: %w", err)
	}

	// Check if we already have a transaction in context
	var localTx *sqlx.Tx
	var err error
	if _, hasTx := eventstore.TxFrom(ctx); !hasTx {
		// No transaction in context, create one for group management operations
		localTx, err = postgresBackend.DB.BeginTxx(ctx, nil)
		if err != nil {
			return fmt.Errorf("failed to begin transaction: %w", err)
		}

		// Add transaction to context
		ctx = eventstore.WithTx(ctx, localTx)

		// Ensure transaction is committed or rolled back
		defer func() {
			if err != nil {
				localTx.Rollback()
				discardPostCommitBroadcast(localTx)
			} else {
				if cErr := localTx.Commit(); cErr != nil {
					discardPostCommitBroadcast(localTx)
				} else {
					flushPostCommitBroadcast(localTx, s.relay)
				}
			}
		}()
	}

	switch evt.Kind {
	case 3046:
		err = s.handleSessionKeyRotationEvent(ctx, evt, botPrivateKey)
	case 3047:
		err = s.handleMemberAdditionEvent(ctx, evt, botPrivateKey)
	case 20041:
		err = s.handleIsShareableEvent(ctx, evt, botPrivateKey)
	case 20042:
		err = s.handleJoinApprovalEvent(ctx, evt, botPrivateKey)
	case 39304:
		err = s.handleAliasEvent(ctx, evt, botPrivateKey)
	default:
		err = fmt.Errorf("unsupported group management event kind: %d", evt.Kind)
	}

	return err
}

// handleSessionKeyRotationEvent processes 3046 events (gen-key or admin-key updates)
func (s *Server) handleSessionKeyRotationEvent(ctx context.Context, evt *nostr.Event, botPrivateKey string) error {
	lg := s.logger()
	lg.DebugContext(ctx, "group management event", "kind", evt.Kind, "event_id", evt.ID, "pubkey", logmask.Pubkey(evt.PubKey))

	// Decrypt the content using NIP-04
	decryptedContent, err := s.decryptMessage(evt.Content, botPrivateKey, evt.PubKey)
	if err != nil {
		return fmt.Errorf("failed to decrypt 3046 content: %w", err)
	}

	lg.DebugContext(ctx, "group management content decrypted", "kind", evt.Kind, "event_id", evt.ID, "bytes", len(decryptedContent))

	// Try to determine if this is gen-key update (members>0) or admin-key update (roles>0)
	var rawData map[string]interface{}
	if err := json.Unmarshal([]byte(decryptedContent), &rawData); err != nil {
		return clientErrorf("failed to parse 3046 raw data: %w", err)
	}

	store := s.relay.Storage(ctx)
	postgresBackend, ok := store.(*postgresql.PostgresBackend)
	if !ok {
		return fmt.Errorf("group management requires PostgreSQL backend")
	}

	hasMembers := false
	hasRoles := false
	isDisband := false
	if eventType, ok := rawData["type"].(string); ok {
		if strings.ToLower(eventType) == "members" {
			hasMembers = true
		} else if strings.ToLower(eventType) == "admins" {
			hasRoles = true
		} else if strings.ToLower(eventType) == "disband" {
			isDisband = true
		}
	} else {
		// Default case
		if v, ok := rawData["members"]; ok && v != nil {
			if arr, ok2 := v.([]interface{}); ok2 && len(arr) > 0 {
				hasMembers = true
			}
		}
		if v, ok := rawData["roles"]; ok && v != nil {
			if arr, ok2 := v.([]interface{}); ok2 && len(arr) > 0 {
				hasRoles = true
			}
		}

		if hasMembers && hasRoles {
			return clientErrorf("invalid 3046 event: both members and admins present")
		}
	}
	switch {
	case hasMembers:
		return s.handleGenKeyUpdate(ctx, evt, decryptedContent, botPrivateKey, postgresBackend)
	case hasRoles:
		return s.handleAdminKeyUpdate(ctx, evt, decryptedContent, botPrivateKey, postgresBackend)
	case isDisband:
		return s.handleGroupDisbandEvent(ctx, evt, decryptedContent, botPrivateKey, postgresBackend)
	default:
		return clientErrorf("invalid 3046 event: neither members nor admins provided")
	}
}

// handleGenKeyUpdate processes gen-key updates (3046 with members)
func (s *Server) handleGenKeyUpdate(ctx context.Context, evt *nostr.Event, decryptedContent, botPrivateKey string, backend *postgresql.PostgresBackend) error {
	var request SessionKeyRotationRequest
	if err := json.Unmarshal([]byte(decryptedContent), &request); err != nil {
		return clientErrorf("failed to parse gen-key update request: %w", err)
	}

	lg := s.logger()
	lg.DebugContext(ctx, "gen-key update", "event_id", evt.ID, "group_id", request.GroupID, "members", len(request.Members))

	if err := s.lockGroup(ctx, request.GroupID); err != nil {
		return err
	}

	// Permission: the sender must be a current admin of an existing group.
	// A refusal is returned and logged once by the caller.
	if err := s.requireAdmin(ctx, backend, request.GroupID, evt.PubKey); err != nil {
		return err
	}

	// Determine the admin pubkey (encryptPubkey or sender)
	encryptKey := request.EncryptPubkey
	if encryptKey == "" {
		encryptKey = evt.PubKey
	}

	// Get transaction from context (should always exist now)
	tx, hasTx := eventstore.TxFrom(ctx)
	if !hasTx {
		return fmt.Errorf("transaction missing from context")
	}

	// Query existing records for this event to avoid duplicate processing
	schema := s.getGroupSchema()
	existingQuery := fmt.Sprintf(`SELECT member_pubkey FROM %s.group_memberships WHERE event_id = $1 AND group_id = $2`, schema)
	var existingMembers []string
	rows, err := tx.QueryContext(ctx, existingQuery, evt.ID, request.GroupID)
	if err == nil {
		defer rows.Close()
		for rows.Next() {
			var memberPubkey string
			if err := rows.Scan(&memberPubkey); err == nil {
				existingMembers = append(existingMembers, memberPubkey)
			}
		}
	}

	existingMemberMap := make(map[string]bool)
	for _, member := range existingMembers {
		existingMemberMap[member] = true
	}

	// The time of this rotation, bounded (see groupTimeMaxSkew): it orders the
	// gen keys and the current-members snapshots of the group.
	createdAt := boundedGroupTime(request.CreatedAt, evt.CreatedAt, time.Now())

	// Process session keys for all members; per-member lines are DEBUG, the
	// event is summarised once at the end
	var written, skipped, invalid, failed int
	var firstErr error
	for _, member := range request.Members {
		if len(member) < 2 {
			invalid++
			lg.DebugContext(ctx, "gen-key update: invalid member entry", "event_id", evt.ID, "group_id", request.GroupID, "fields", len(member))
			continue
		}

		memberPubKey := member[0]
		encryptedGenPrivkey := member[1] // This is nip44V2Encrypt(role privkey, member pubkey, gen-privkey)

		// Skip if this member already exists for this event
		if existingMemberMap[memberPubKey] {
			skipped++
			lg.DebugContext(ctx, "gen-key update: member already stored for this event", "event_id", evt.ID, "pubkey", logmask.Pubkey(memberPubKey))
			continue
		}

		membershipData := GroupMembershipData{
			EventID:             evt.ID,
			GroupID:             request.GroupID,
			MemberPubkey:        memberPubKey,
			EncryptedSessionKey: encryptedGenPrivkey,
			AdminPubkey:         encryptKey,
			GenPubkey:           request.GenPubkey,
			PreGenPubkey:        request.PreGenPubkey,
			Latest:              false, // Will be set correctly after all inserts
			DecryptType:         0,     // Admin-generated
			CreatedAt:           createdAt,
			InsertedAt:          time.Now().Unix(),
		}

		err := s.upsertGroupMembershipInline(ctx, backend, membershipData)
		if err != nil {
			// Continue processing other members (unchanged behaviour); the
			// failures are logged once below
			failed++
			if firstErr == nil {
				firstErr = err
			}
		} else {
			written++
		}
	}
	if failed > 0 {
		lg.ErrorContext(ctx, "gen-key update: member rows not written", "event_id", evt.ID, "group_id", request.GroupID,
			"failed", failed, "written", written, "first_error", errText(firstErr))
	}

	// Always update latest flags to ensure consistency (an error is logged once by the caller)
	err = s.updateLatestFlagsForGroupMembership(ctx, backend, request.GroupID)
	if err != nil {
		return err
	}

	// Update group_current_members table using this snapshot
	snapshotCreatedAt := time.Unix(createdAt, 0).UTC()
	lg.DebugContext(ctx, "gen-key update: refreshing current members", "group_id", request.GroupID, "snapshot_at", snapshotCreatedAt.Format(time.RFC3339))

	if err := s.updateGroupCurrentMembersInline(ctx, backend, request.GroupID, "", &snapshotCreatedAt, request.Members); err != nil {
		return err
	}

	// After rotating gen key, republish the alias list (39305) to the new gen_pubkey
	if err := s.publishAliasListForGroup(ctx, backend, request.GroupID, botPrivateKey); err != nil {
		// Do not fail the rotation if publishing fails; the members miss
		// the alias list until the next change
		lg.WarnContext(ctx, "alias list not published after gen-key update", "event_id", evt.ID,
			"group_id", request.GroupID, "error", errText(err))
	}

	lg.InfoContext(ctx, "group management event applied", "kind", evt.Kind, "type", "members", "event_id", evt.ID,
		"group_id", request.GroupID, "members", len(request.Members), "written", written, "skipped", skipped,
		"invalid", invalid, "failed", failed)

	// members holding the new gen key, plus everyone whose set holds the
	// group (covers members removed by this rotation)
	queueScopeInvalidation(ctx, s.relay, memberPubkeys(request.Members), []string{request.GroupID})
	return nil
}

// updateLatestFlagsForGroupMembership ensures only the records with max created_at have latest=true
func (s *Server) updateLatestFlagsForGroupMembership(ctx context.Context, backend *postgresql.PostgresBackend, groupID string) error {
	tx, hasTx := eventstore.TxFrom(ctx)
	if !hasTx {
		return fmt.Errorf("transaction required for latest flag updates")
	}

	schema := s.getGroupSchema()
	// rows claiming a time beyond the bound would stay "newest" whatever
	// later rotation arrives (see groupTimeMaxSkew)
	if _, err := tx.ExecContext(ctx, futureTimeFix(schema+".group_memberships", "inserted_at"), groupID, groupTimeMaxSkewSeconds()); err != nil {
		return fmt.Errorf("failed to bound future created_at: %w", err)
	}
	latestGenQuery := fmt.Sprintf(`
		SELECT gen_pubkey
		FROM %s.group_memberships
		WHERE group_id = $1
		  AND created_at = (
			SELECT max(created_at)
			FROM %s.group_memberships
			WHERE group_id = $1
		  )
		ORDER BY gen_pubkey DESC
		LIMIT 1
	`, schema, schema)

	var latestGen sql.NullString
	if err := tx.QueryRowContext(ctx, latestGenQuery, groupID).Scan(&latestGen); err != nil {
		if err == sql.ErrNoRows {
			return nil
		}
		return fmt.Errorf("failed to determine latest gen_pubkey: %w", err)
	}
	if !latestGen.Valid || latestGen.String == "" {
		return nil
	}

	reset := fmt.Sprintf(`
		UPDATE %s.group_memberships
		SET latest = false
		WHERE group_id = $1 AND latest = true AND gen_pubkey <> $2
	`, schema)
	if _, err := tx.ExecContext(ctx, reset, groupID, latestGen.String); err != nil {
		return fmt.Errorf("failed to reset latest flags: %w", err)
	}

	set := fmt.Sprintf(`
		UPDATE %s.group_memberships
		SET latest = true
		WHERE group_id = $1 AND gen_pubkey = $2 AND latest = false
	`, schema)
	if _, err := tx.ExecContext(ctx, set, groupID, latestGen.String); err != nil {
		return fmt.Errorf("failed to set latest flags: %w", err)
	}

	s.logger().DebugContext(ctx, "group membership latest flags updated", "group_id", groupID)
	return nil
}

// handleAdminKeyUpdate processes admin-key updates (3046 with roles)
func (s *Server) handleAdminKeyUpdate(ctx context.Context, evt *nostr.Event, decryptedContent, botPrivateKey string, backend *postgresql.PostgresBackend) error {
	var request AdminKeyUpdateRequest
	if err := json.Unmarshal([]byte(decryptedContent), &request); err != nil {
		return clientErrorf("failed to parse admin-key update request: %w", err)
	}

	lg := s.logger()
	lg.DebugContext(ctx, "admin-key update", "event_id", evt.ID, "group_id", request.GroupID, "roles", len(request.Roles))

	if err := s.lockGroup(ctx, request.GroupID); err != nil {
		return err
	}

	// Permission: the sender must be an owner of an existing group. A group
	// id without admin_keys rows is refused: otherwise the first sender would
	// become its owner and could then pass every admin / owner check.
	if err := s.requireOwner(ctx, backend, request.GroupID, evt.PubKey); err != nil {
		return err // logged once by the caller
	}

	// The time of this update, bounded (see groupTimeMaxSkew): the newest one
	// decides which admin keys are latest.
	createdAt := boundedGroupTime(request.CreatedAt, evt.CreatedAt, time.Now())

	// Process admin keys for all roles
	var written, invalid, failed int
	var firstErr error
	for _, role := range request.Roles {
		if len(role) < 2 {
			invalid++
			lg.DebugContext(ctx, "admin-key update: invalid role entry", "event_id", evt.ID, "group_id", request.GroupID, "fields", len(role))
			continue
		}

		rolePubkey := role[0]
		encryptedAdminPrivkey := role[1] // This is nip44V2Encrypt(owner privkey, role pubkey, admin-privkey)

		adminKeyData := AdminKeyData{
			EventID:             evt.ID,
			GroupID:             request.GroupID,
			OwnerPubkey:         evt.PubKey, // Event sender is the owner
			UserPubkey:          rolePubkey,
			EncryptedPrivateKey: encryptedAdminPrivkey,
			Latest:              false, // Will be set correctly after all inserts
			CreatedAt:           createdAt,
			InsertedAt:          time.Now().Unix(),
		}

		err := s.upsertAdminKeyInline(ctx, backend, adminKeyData)
		if err != nil {
			// Continue processing other roles (unchanged behaviour); logged once below
			failed++
			if firstErr == nil {
				firstErr = err
			}
		} else {
			written++
		}
	}
	if failed > 0 {
		lg.ErrorContext(ctx, "admin-key update: admin key rows not written", "event_id", evt.ID, "group_id", request.GroupID,
			"failed", failed, "written", written, "first_error", errText(firstErr))
	}

	// Always update latest flags to ensure consistency (an error is logged once by the caller)
	err := s.updateLatestFlagsForAdminKeys(ctx, backend, request.GroupID)
	if err != nil {
		return err
	}

	lg.InfoContext(ctx, "group management event applied", "kind", evt.Kind, "type", "admins", "event_id", evt.ID,
		"group_id", request.GroupID, "roles", len(request.Roles), "written", written, "invalid", invalid, "failed", failed)
	return nil
}

// updateLatestFlagsForAdminKeys ensures only the records with max created_at have latest=true
func (s *Server) updateLatestFlagsForAdminKeys(ctx context.Context, backend *postgresql.PostgresBackend, groupID string) error {
	tx, hasTx := eventstore.TxFrom(ctx)
	if !hasTx {
		return fmt.Errorf("transaction required for admin key latest flag updates")
	}

	// Compatibility-safe SQL-only implementation to avoid type issues (BIGINT vs TIMESTAMPTZ)
	{
		schema := s.getGroupSchema()
		if _, err := tx.ExecContext(ctx, futureTimeFix(schema+".admin_keys", "inserted_at"), groupID, groupTimeMaxSkewSeconds()); err != nil {
			return fmt.Errorf("failed to bound future admin key created_at: %w", err)
		}
		reset := fmt.Sprintf(`
            UPDATE %s.admin_keys 
            SET latest = false 
            WHERE group_id = $1 AND latest = true AND created_at <> (
                SELECT max(created_at) FROM %s.admin_keys WHERE group_id = $1
            )
        `, schema, schema)
		if _, err := tx.ExecContext(ctx, reset, groupID); err != nil {
			return fmt.Errorf("failed to reset admin key latest flags: %w", err)
		}

		set := fmt.Sprintf(`
            UPDATE %s.admin_keys 
            SET latest = true 
            WHERE group_id = $1 AND latest = false AND created_at = (
                SELECT max(created_at) FROM %s.admin_keys WHERE group_id = $1
            )
        `, schema, schema)
		if _, err := tx.ExecContext(ctx, set, groupID); err != nil {
			return fmt.Errorf("failed to set admin key latest flags: %w", err)
		}

		s.logger().DebugContext(ctx, "admin key latest flags updated", "group_id", groupID)
		return nil
	}
}

func (s *Server) handleGroupDisbandEvent(ctx context.Context, evt *nostr.Event, decryptedContent, botPrivateKey string, backend *postgresql.PostgresBackend) error {
	var rawData map[string]interface{}
	if err := json.Unmarshal([]byte(decryptedContent), &rawData); err != nil {
		return clientErrorf("failed to parse disband request: %w", err)
	}

	groupID, ok := rawData["groupId"].(string)
	if !ok || groupID == "" {
		return clientErrorf("invalid disband request: missing groupId")
	}

	lg := s.logger()
	lg.DebugContext(ctx, "group disband", "event_id", evt.ID, "group_id", groupID)

	store := s.relay.Storage(ctx)
	postgresBackend, ok := store.(*postgresql.PostgresBackend)
	if !ok {
		return errUnsupportedGroupMgmtBackend
	}
	if err := s.lockGroup(ctx, groupID); err != nil {
		return err
	}
	// Permission: the sender must be an owner of an existing group.
	if err := s.requireOwner(ctx, postgresBackend, groupID, evt.PubKey); err != nil {
		return err // logged once by the caller
	}

	approvalData := GroupApprovalData{
		GroupID:                groupID,
		IsJoinApprovalRequired: true,
		CreatedAt:              evt.CreatedAt.Time(),
		UpdatedAt:              time.Now(),
		IsDissolved:            true,
	}

	err := s.upsertGroupApprovalInline(ctx, postgresBackend, approvalData)
	if err != nil {
		return err // logged once by the caller
	}

	lg.InfoContext(ctx, "group management event applied", "kind", evt.Kind, "type", "disband", "event_id", evt.ID, "group_id", groupID)
	queueScopeInvalidation(ctx, s.relay, nil, []string{groupID})
	return nil
}

// handleMemberAdditionEvent processes 3047 events (member addition)
func (s *Server) handleMemberAdditionEvent(ctx context.Context, evt *nostr.Event, botPrivateKey string) error {
	lg := s.logger()
	lg.DebugContext(ctx, "group management event", "kind", evt.Kind, "event_id", evt.ID, "pubkey", logmask.Pubkey(evt.PubKey))

	// Decrypt the content
	decryptedContent, err := s.decryptMessage(evt.Content, botPrivateKey, evt.PubKey)
	if err != nil {
		return fmt.Errorf("failed to decrypt member addition content: %w", err)
	}

	lg.DebugContext(ctx, "group management content decrypted", "kind", evt.Kind, "event_id", evt.ID, "bytes", len(decryptedContent))

	// Parse the member addition request (same structure as session key rotation)
	var request MemberAdditionRequest
	if err := json.Unmarshal([]byte(decryptedContent), &request); err != nil {
		return clientErrorf("failed to parse member addition request: %w", err)
	}

	// Use PostgresBackend to update group membership
	store := s.relay.Storage(ctx)
	if postgresBackend, ok := store.(*postgresql.PostgresBackend); ok {
		// before the gen key, join approval and membership are read: a
		// concurrent 3046 / 20042 of the group is either committed or waits
		if err := s.lockGroup(ctx, request.GroupID); err != nil {
			return err
		}

		// if type exists and is "leave", handle member leaving
		if request.Type == "leave" {
			// Handle member leaving
			lg.DebugContext(ctx, "member leave", "event_id", evt.ID, "group_id", request.GroupID, "members", len(request.Members))
			// check the user is a member and they is not the owner and the genpubkey in the request matches the latest genpubkey
			if isMember, err := s.isMember(ctx, postgresBackend, request.GroupID, evt.PubKey); err != nil {
				return fmt.Errorf("failed to verify sender membership: %w", err)
			} else if !isMember {
				return clientErrorf("forbidden: sender %s is not a member of group %s", logmask.Pubkey(evt.PubKey), request.GroupID)
			}
			if isOwner, err := s.isOwner(ctx, postgresBackend, request.GroupID, evt.PubKey); err != nil {
				return fmt.Errorf("failed to verify sender ownership: %w", err)
			} else if isOwner {
				return clientErrorf("forbidden: owner %s cannot leave group %s", logmask.Pubkey(evt.PubKey), request.GroupID)
			}
			// check latest genpubkey
			if latestGenPubkey, err := s.getGroupGenPubkey(ctx, postgresBackend, request.GroupID); err != nil {
				return fmt.Errorf("failed to get latest gen pubkey for group %s: %w", request.GroupID, err)
			} else if latestGenPubkey != request.GenPubkey {
				return clientErrorf("forbidden: gen pubkey mismatch for group %s", request.GroupID)
			}

			// Check if the group members record exists in group_current_members table, if not, pre process the members from group_memberships to group_current_members
			if err := s.preprocessCurrentMembersInline(ctx, postgresBackend, request.GroupID); err != nil {
				return fmt.Errorf("failed to preprocess current members for group %s: %w", request.GroupID, err)
			}
			// if exists, delete the member from group_current_members and update updated_at field for the group
			if err := s.updateGroupCurrentMembersInline(ctx, postgresBackend, request.GroupID, evt.PubKey, nil, nil); err != nil {
				return fmt.Errorf("failed to remove member %s from group %s: %w", logmask.Pubkey(evt.PubKey), request.GroupID, err)
			}
			lg.InfoContext(ctx, "group management event applied", "kind", evt.Kind, "type", "leave", "event_id", evt.ID,
				"group_id", request.GroupID, "pubkey", logmask.Pubkey(evt.PubKey))
			queueScopeInvalidation(ctx, s.relay, []string{evt.PubKey}, nil)

		} else {
			// Handle member addition
			lg.DebugContext(ctx, "member addition", "event_id", evt.ID, "group_id", request.GroupID, "members", len(request.Members))

			// Determine the admin pubkey (encryptPubkey or sender)
			encryptKey := request.EncryptPubkey
			if encryptKey == "" {
				encryptKey = evt.PubKey
			}

			// Permission: if group requires join approval, adding members via
			// 3047 is forbidden; a failed lookup refuses (fail closed)
			if err := s.checkJoinApprovalAllowsAdd(ctx, postgresBackend, request.GroupID); err != nil {
				return err // logged once by the caller
			}

			// Additional check: sender must be an existing member
			senderIsMember, errSM := s.isMember(ctx, postgresBackend, request.GroupID, evt.PubKey)
			if errSM != nil {
				return fmt.Errorf("failed to verify sender membership: %w", errSM)
			}
			if !senderIsMember {
				return clientErrorf("forbidden: sender %s is not a member of group %s", logmask.Pubkey(evt.PubKey), request.GroupID)
			}

			// A member adds others by handing them the group's current gen
			// key, the one the member holds: the event must name it, and the
			// new rows take that key's time and lineage instead of the
			// createdAt / preGenPubkey of the content. An addition therefore
			// never changes which gen key is latest, never dates
			// group_current_members past the next rotation, and cannot attach
			// a gen key of its own choosing to the group.
			genPubkey, preGenPubkey, genAt, errGen := s.currentGenKey(ctx, postgresBackend, request.GroupID)
			if errors.Is(errGen, sql.ErrNoRows) {
				return clientErrorf("forbidden: group %s has no current gen key", request.GroupID)
			}
			if errGen != nil {
				return fmt.Errorf("failed to read the current gen key of group %s: %w", request.GroupID, errGen)
			}
			if request.GenPubkey != genPubkey {
				return clientErrorf("forbidden: gen pubkey is not the current gen key of group %s", request.GroupID)
			}

			// Ensure legacy groups have baseline current members before incremental updates
			if err := s.preprocessCurrentMembersInline(ctx, postgresBackend, request.GroupID); err != nil {
				return fmt.Errorf("failed to prepare current members snapshot for group %s: %w", request.GroupID, err)
			}

			// Process all new members; per-member lines are DEBUG, the event
			// is summarised once at the end
			var added, already, invalid, checkFailed, failed int
			var firstCheckErr, firstErr error
			for _, member := range request.Members {
				if len(member) < 2 {
					invalid++
					lg.DebugContext(ctx, "member addition: invalid member entry", "event_id", evt.ID, "group_id", request.GroupID, "fields", len(member))
					continue
				}

				memberPubKey := member[0]
				encryptedKey := member[1]

				// Skip if already a current member
				isCurrent, err := s.isMember(ctx, postgresBackend, request.GroupID, memberPubKey)
				if err != nil {
					// the member is skipped and the event still succeeds
					// (unchanged behaviour); logged once below
					checkFailed++
					if firstCheckErr == nil {
						firstCheckErr = err
					}
					continue
				}
				if isCurrent {
					already++
					lg.DebugContext(ctx, "member addition: already a member", "event_id", evt.ID, "pubkey", logmask.Pubkey(memberPubKey))
					continue
				}

				membershipData := GroupMembershipData{
					EventID:             evt.ID,
					GroupID:             request.GroupID,
					MemberPubkey:        memberPubKey,
					EncryptedSessionKey: encryptedKey,
					AdminPubkey:         encryptKey,
					GenPubkey:           genPubkey,
					PreGenPubkey:        preGenPubkey,
					Latest:              true, // the current gen key (checked above)
					DecryptType:         0,    // Admin-generated
					CreatedAt:           genAt.Unix(),
					InsertedAt:          time.Now().Unix(),
				}

				upsertErr := s.upsertGroupMembershipInline(ctx, postgresBackend, membershipData)
				if upsertErr != nil {
					// Continue processing other members (unchanged behaviour); logged once below
					failed++
					if firstErr == nil {
						firstErr = upsertErr
					}
					continue
				}
				added++
			}
			if checkFailed > 0 {
				lg.ErrorContext(ctx, "member addition: membership check failed; members skipped", "event_id", evt.ID,
					"group_id", request.GroupID, "skipped", checkFailed, "first_error", errText(firstCheckErr))
			}
			if failed > 0 {
				lg.ErrorContext(ctx, "member addition: member rows not written", "event_id", evt.ID,
					"group_id", request.GroupID, "failed", failed, "added", added, "first_error", errText(firstErr))
			}

			// The latest flags are not recomputed: the new rows carry the
			// current gen key with its own time, so the latest gen key is
			// unchanged. Sync new members into group_current_members with the
			// same time.
			if err := s.upsertGroupCurrentMembersFromAddition(ctx, postgresBackend, request.GroupID, genAt.UTC(), request.Members); err != nil {
				return fmt.Errorf("failed to sync group_current_members for addition in group %s: %w", request.GroupID, err)
			}
			lg.InfoContext(ctx, "group management event applied", "kind", evt.Kind, "type", "addition", "event_id", evt.ID,
				"group_id", request.GroupID, "members", len(request.Members), "added", added, "already_members", already,
				"invalid", invalid, "check_failed", checkFailed, "failed", failed)
			queueScopeInvalidation(ctx, s.relay, memberPubkeys(request.Members), nil)
		}
		return nil
	}

	return fmt.Errorf("group management requires PostgreSQL backend")
}

// upsertGroupMembershipInline inserts or updates group membership data inline
// Errors are returned, not logged: the caller counts and logs them once.
func (s *Server) upsertGroupMembershipInline(ctx context.Context, backend *postgresql.PostgresBackend, data GroupMembershipData) error {
	// Schema is already ensured in handleGroupManagementEventInline, skip here to avoid context cancellation

	schema := s.getGroupSchema()
	query := fmt.Sprintf(`
        INSERT INTO %s.group_memberships (
            event_id, group_id, member_pubkey, encrypted_session_key, admin_pubkey, 
            gen_pubkey, pre_gen_pubkey, latest, decrypt_type, created_at, inserted_at
        )
        VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, to_timestamp($10::double precision), to_timestamp($11::double precision))
        ON CONFLICT (event_id, group_id, member_pubkey)
        DO UPDATE SET
            encrypted_session_key = EXCLUDED.encrypted_session_key,
            admin_pubkey = EXCLUDED.admin_pubkey,
            gen_pubkey = EXCLUDED.gen_pubkey,
            pre_gen_pubkey = EXCLUDED.pre_gen_pubkey,
            latest = EXCLUDED.latest,
            decrypt_type = EXCLUDED.decrypt_type,
            inserted_at = EXCLUDED.inserted_at
        `, schema)

	args := []interface{}{
		data.EventID,
		data.GroupID,
		data.MemberPubkey,
		data.EncryptedSessionKey,
		data.AdminPubkey,
		data.GenPubkey,
		data.PreGenPubkey,
		data.Latest,
		data.DecryptType,
		data.CreatedAt,
		data.InsertedAt,
	}

	// Check if we have a transaction in context
	if tx, hasTx := eventstore.TxFrom(ctx); hasTx {
		if _, err := tx.ExecContext(ctx, query, args...); err != nil {
			return err
		}
		s.logger().DebugContext(ctx, "group membership row written", "event_id", data.EventID, "group_id", data.GroupID,
			"pubkey", logmask.Pubkey(data.MemberPubkey), "in_tx", true)
		return nil
	}

	// No transaction, use direct DB connection
	if _, err := backend.DB.ExecContext(ctx, query, args...); err != nil {
		return err
	}
	s.logger().DebugContext(ctx, "group membership row written", "event_id", data.EventID, "group_id", data.GroupID,
		"pubkey", logmask.Pubkey(data.MemberPubkey), "in_tx", false)
	return nil
}

// upsertAdminKeyInline inserts or updates admin key data inline
func (s *Server) upsertAdminKeyInline(ctx context.Context, backend *postgresql.PostgresBackend, data AdminKeyData) error {
	// Schema is already ensured in handleGroupManagementEventInline, skip here to avoid context cancellation

	schema := s.getGroupSchema()
	query := fmt.Sprintf(`
        INSERT INTO %s.admin_keys (
            event_id, group_id, owner_pubkey, user_pubkey, encrypted_private_key, 
            latest, created_at, inserted_at
        )
        VALUES ($1, $2, $3, $4, $5, $6, to_timestamp($7::double precision), to_timestamp($8::double precision))
        ON CONFLICT (event_id, group_id, user_pubkey)
        DO UPDATE SET
            owner_pubkey = EXCLUDED.owner_pubkey,
            encrypted_private_key = EXCLUDED.encrypted_private_key,
            latest = EXCLUDED.latest,
            inserted_at = EXCLUDED.inserted_at
        `, schema)

	args := []interface{}{
		data.EventID,
		data.GroupID,
		data.OwnerPubkey,
		data.UserPubkey,
		data.EncryptedPrivateKey,
		data.Latest,
		data.CreatedAt,
		data.InsertedAt,
	}

	// Check if we have a transaction in context
	if tx, hasTx := eventstore.TxFrom(ctx); hasTx {
		_, err := tx.ExecContext(ctx, query, args...)
		return err
	}

	// No transaction, use direct DB connection
	_, err := backend.DB.ExecContext(ctx, query, args...)
	return err
}

// updateGroupCurrentMembersInline refreshes group_current_members either by removing a single member
// (memberToLeave != "") or by overwriting the snapshot when a newer 3046 arrives (snapshotCreatedAt != nil).
func (s *Server) updateGroupCurrentMembersInline(
	ctx context.Context,
	backend *postgresql.PostgresBackend,
	groupID string,
	memberToLeave string,
	snapshotCreatedAt *time.Time,
	snapshotMembers [][]string,
) error {
	tx, hasTx := eventstore.TxFrom(ctx)
	if !hasTx {
		return fmt.Errorf("transaction required for updating current members")
	}

	schema := s.getGroupSchema()

	// Snapshot refresh path (3046)
	if snapshotCreatedAt != nil {
		snapshotTime := snapshotCreatedAt.UTC()

		// a stored time beyond the bound would make every later snapshot
		// "not newer" (see groupTimeMaxSkew)
		if _, err := tx.ExecContext(ctx, futureTimeFix(schema+".group_current_members", "updated_at"), groupID, groupTimeMaxSkewSeconds()); err != nil {
			return fmt.Errorf("failed to bound future current-member times for group %s: %w", groupID, err)
		}
		maxQuery := fmt.Sprintf(`SELECT MAX(created_at) FROM %s.group_current_members WHERE group_id = $1`, schema)
		var latest sql.NullTime
		if err := tx.QueryRowContext(ctx, maxQuery, groupID).Scan(&latest); err != nil && err != sql.ErrNoRows {
			return fmt.Errorf("failed to read current snapshot timestamp for group %s: %w", groupID, err)
		}

		if latest.Valid && !snapshotTime.After(latest.Time) {
			s.logger().DebugContext(ctx, "current members not refreshed: snapshot not newer", "group_id", groupID,
				"snapshot_at", snapshotTime.Format(time.RFC3339), "stored_at", latest.Time.UTC().Format(time.RFC3339))
		} else {
			deleteQuery := fmt.Sprintf(`DELETE FROM %s.group_current_members WHERE group_id = $1`, schema)
			if _, err := tx.ExecContext(ctx, deleteQuery, groupID); err != nil {
				return fmt.Errorf("failed to clear members for group %s: %w", groupID, err)
			}

			if len(snapshotMembers) == 0 {
				return nil
			}

			now := time.Now().UTC()
			seen := make(map[string]struct{}, len(snapshotMembers))
			values := make([]string, 0, len(snapshotMembers))
			args := make([]interface{}, 0, len(snapshotMembers)*4)
			valid := 0
			for _, member := range snapshotMembers {
				if len(member) == 0 {
					continue
				}
				memberPubKey := strings.TrimSpace(member[0])
				if memberPubKey == "" {
					continue
				}
				if _, exists := seen[memberPubKey]; exists {
					continue
				}
				seen[memberPubKey] = struct{}{}
				offset := valid * 4
				values = append(values, fmt.Sprintf("($%d,$%d,$%d,$%d)", offset+1, offset+2, offset+3, offset+4))
				args = append(args, groupID, memberPubKey, snapshotTime, now)
				valid++
			}

			if valid == 0 {
				return nil
			}

			insertQuery := fmt.Sprintf(`
				INSERT INTO %s.group_current_members (group_id, member_pubkey, created_at, updated_at)
				VALUES %s
			`, schema, strings.Join(values, ","))
			if _, err := tx.ExecContext(ctx, insertQuery, args...); err != nil {
				return fmt.Errorf("failed to insert refreshed members for group %s: %w", groupID, err)
			}
			return nil
		}
	}

	// Single member removal path (3047 leave)
	if memberToLeave == "" {
		return nil
	}

	deleteQuery := fmt.Sprintf(`
		DELETE FROM %s.group_current_members
		WHERE group_id = $1 AND member_pubkey = $2
	`, schema)
	if _, err := tx.ExecContext(ctx, deleteQuery, groupID, memberToLeave); err != nil {
		return fmt.Errorf("failed to delete member %s from group %s: %w", logmask.Pubkey(memberToLeave), groupID, err)
	}

	updateQuery := fmt.Sprintf(`
		UPDATE %s.group_current_members
		SET updated_at = NOW()
		WHERE group_id = $1
	`, schema)
	if _, err := tx.ExecContext(ctx, updateQuery, groupID); err != nil {
		return fmt.Errorf("failed to update updated_at for group %s: %w", groupID, err)
	}

	return nil
}

// upsertGroupCurrentMembersFromAddition adds/updates members after a 3047 addition event.
func (s *Server) upsertGroupCurrentMembersFromAddition(
	ctx context.Context,
	backend *postgresql.PostgresBackend,
	groupID string,
	createdAt time.Time,
	members [][]string,
) error {
	if len(members) == 0 {
		return nil
	}

	tx, hasTx := eventstore.TxFrom(ctx)
	if !hasTx {
		return fmt.Errorf("transaction required for updating current members")
	}

	schema := s.getGroupSchema()
	now := time.Now().UTC()
	seen := make(map[string]struct{}, len(members))
	values := make([]string, 0, len(members))
	args := make([]interface{}, 0, len(members)*4)
	valid := 0

	for _, member := range members {
		if len(member) == 0 {
			continue
		}
		memberPubKey := strings.TrimSpace(member[0])
		if memberPubKey == "" {
			continue
		}
		if _, exists := seen[memberPubKey]; exists {
			continue
		}
		seen[memberPubKey] = struct{}{}
		offset := valid * 4
		values = append(values, fmt.Sprintf("($%d,$%d,$%d,$%d)", offset+1, offset+2, offset+3, offset+4))
		args = append(args, groupID, memberPubKey, createdAt, now)
		valid++
	}

	if valid == 0 {
		return nil
	}

	query := fmt.Sprintf(`
		INSERT INTO %s.group_current_members (group_id, member_pubkey, created_at, updated_at)
		VALUES %s
		ON CONFLICT (group_id, member_pubkey) DO UPDATE SET
			created_at = EXCLUDED.created_at,
			updated_at = EXCLUDED.updated_at
		WHERE EXCLUDED.created_at > %s.group_current_members.created_at
	`, schema, strings.Join(values, ","), schema)

	if _, err := tx.ExecContext(ctx, query, args...); err != nil {
		return fmt.Errorf("failed to upsert current members for group %s: %w", groupID, err)
	}

	return nil
}

// ensureGroupMembershipsSchemaInline ensures the group_memberships table exists with correct schema
var groupSchemaOnce sync.Once

func (s *Server) ensureGroupMembershipsSchemaInline(ctx context.Context, backend *postgresql.PostgresBackend) error {
	// Ensure schema only once per process
	var onceErr error
	groupSchemaOnce.Do(func() {
		// Create a separate context for schema operations to avoid cancellation issues
		// Schema creation should not be interrupted by transaction timeouts
		schemaCtx := context.Background()

		// Schema creation must be executed immediately and not wait for outer transaction commit
		// Use direct DB connection instead of transaction for schema operations
		schema := s.getGroupSchema()
		statements := []string{
			fmt.Sprintf(`CREATE SCHEMA IF NOT EXISTS %s`, schema),

			fmt.Sprintf(`CREATE TABLE IF NOT EXISTS %s.group_memberships (
                id SERIAL PRIMARY KEY,
                event_id VARCHAR(64) NOT NULL,
                group_id VARCHAR(64) NOT NULL,
                member_pubkey VARCHAR(64) NOT NULL,
                encrypted_session_key TEXT NOT NULL,
                admin_pubkey VARCHAR(64) NOT NULL,
                gen_pubkey VARCHAR(64) NOT NULL DEFAULT 'default_value',
                pre_gen_pubkey VARCHAR(64),
                latest BOOLEAN NOT NULL DEFAULT false,
                decrypt_type INTEGER NOT NULL DEFAULT 0,
                created_at TIMESTAMPTZ NOT NULL,
                inserted_at TIMESTAMPTZ NOT NULL,
                UNIQUE(event_id, group_id, member_pubkey)
            )`, schema),

			fmt.Sprintf(`CREATE INDEX IF NOT EXISTS idx_group_memberships_event_group_member ON %s.group_memberships(event_id, group_id, member_pubkey)`, schema),
			fmt.Sprintf(`CREATE INDEX IF NOT EXISTS idx_group_memberships_query ON %s.group_memberships(member_pubkey, group_id, created_at, admin_pubkey, encrypted_session_key, decrypt_type)`, schema),
			fmt.Sprintf(`CREATE INDEX IF NOT EXISTS idx_group_id_latest_member_pubkey ON %s.group_memberships(group_id, latest, member_pubkey)`, schema),

			fmt.Sprintf(`CREATE TABLE IF NOT EXISTS %s.admin_keys (
                id SERIAL PRIMARY KEY,
                event_id VARCHAR(64) NOT NULL,
                group_id VARCHAR(64) NOT NULL,
                owner_pubkey VARCHAR(64) NOT NULL,
                user_pubkey VARCHAR(64) NOT NULL,
                encrypted_private_key TEXT NOT NULL,
                latest BOOLEAN NOT NULL DEFAULT false,
                created_at TIMESTAMPTZ NOT NULL,
                inserted_at TIMESTAMPTZ NOT NULL,
                UNIQUE(event_id, group_id, user_pubkey)
            )`, schema),

			fmt.Sprintf(`CREATE INDEX IF NOT EXISTS idx_admin_keys_event_group_user ON %s.admin_keys(event_id, group_id, user_pubkey)`, schema),

			fmt.Sprintf(`CREATE TABLE IF NOT EXISTS %s.group_approval_status (
                id BIGINT GENERATED BY DEFAULT AS IDENTITY NOT NULL,
                group_id VARCHAR NOT NULL,
                is_join_approval_required BOOLEAN DEFAULT false NOT NULL,
                created_at TIMESTAMPTZ NOT NULL,
                updated_at TIMESTAMPTZ NOT NULL,
                CONSTRAINT group_approval_status_pkey PRIMARY KEY (id)
            )`, schema),

			fmt.Sprintf(`CREATE UNIQUE INDEX IF NOT EXISTS group_approval_status_group_id_key ON %s.group_approval_status USING btree (group_id)`, schema),

			fmt.Sprintf(`CREATE TABLE IF NOT EXISTS %s.member_alias (
                id BIGINT GENERATED BY DEFAULT AS IDENTITY NOT NULL,
                group_id VARCHAR NOT NULL,
                member_pubkey VARCHAR NOT NULL,
                alias VARCHAR NOT NULL,
                created_at TIMESTAMPTZ NOT NULL,
                CONSTRAINT member_alias_pkey PRIMARY KEY (id)
            )`, schema),

			fmt.Sprintf(`CREATE UNIQUE INDEX IF NOT EXISTS memberalias_group_id_member_pubkey ON %s.member_alias USING btree (group_id, member_pubkey)`, schema),
		}

		// Always use direct DB connection for schema operations to ensure immediate effect
		// Use a clean context to avoid cancellation issues
		for i, stmt := range statements {
			if _, err := backend.DB.ExecContext(schemaCtx, stmt); err != nil {
				// logged once by the caller (the statement index is in the error)
				onceErr = fmt.Errorf("failed to execute schema statement %d: %w", i+1, err)
				return
			}
			s.logger().Debug("group management schema statement executed", "statement", i+1)
		}

		s.logger().Info("group management schema ensured", "schema", schema)
	})

	return onceErr
}

// decryptMessage decrypts NIP-04 or NIP-44 encrypted messages
func (s *Server) decryptMessage(encryptedContent, botPrivateKey, senderPubKey string) (string, error) {
	// Require encrypted content (NIP-04 or NIP-44)
	// Every error here is the sender's: the bot key is checked at start-up.
	if !strings.Contains(encryptedContent, "?iv=") && !strings.HasPrefix(encryptedContent, "nip44_") {
		return "", clientErrorf("invalid content: expected encrypted payload (nip04 or nip44)")
	}

	// Try NIP-04 decryption first (most common in group_bot)
	if strings.Contains(encryptedContent, "?iv=") {
		sharedKey, err := nip04.ComputeSharedSecret(senderPubKey, botPrivateKey)
		if err != nil {
			return "", clientError{errConversationKey} // never the go-nostr error: it can contain key material
		}

		decrypted, err := nip04.Decrypt(encryptedContent, sharedKey)
		if err == nil {
			return decrypted, nil
		}
		s.logger().Debug("NIP-04 decryption failed", "pubkey", logmask.Pubkey(senderPubKey), "error", err.Error())
	}

	// Try NIP-44 decryption if NIP-04 fails
	if strings.HasPrefix(encryptedContent, "nip44_") {
		encryptedData := encryptedContent[6:] // Remove "nip44_" prefix
		conversationKey, err := nip44.GenerateConversationKey(senderPubKey, botPrivateKey)
		if err != nil {
			return "", clientError{errConversationKey} // never the go-nostr error: it can contain key material
		}
		decrypted, err := nip44.Decrypt(encryptedData, conversationKey)
		if err == nil {
			return decrypted, nil
		}
		s.logger().Debug("NIP-44 decryption failed", "pubkey", logmask.Pubkey(senderPubKey), "error", err.Error())
	}

	return "", clientErrorf("failed to decrypt message with both NIP-04 and NIP-44")
}

// handleIsShareableEvent processes 20041 events (group shareable status)
func (s *Server) handleIsShareableEvent(ctx context.Context, evt *nostr.Event, botPrivateKey string) error {
	lg := s.logger()
	lg.DebugContext(ctx, "group management event", "kind", evt.Kind, "event_id", evt.ID, "pubkey", logmask.Pubkey(evt.PubKey))

	// Decrypt the content using NIP-44
	decryptedContent, err := s.decryptMessageWithNIP44(evt.Content, botPrivateKey, evt.PubKey)
	if err != nil {
		return fmt.Errorf("failed to decrypt 20041 content: %w", err)
	}

	lg.DebugContext(ctx, "group management content decrypted", "kind", evt.Kind, "event_id", evt.ID, "bytes", len(decryptedContent))

	var request IsShareableRequest
	if err := json.Unmarshal([]byte(decryptedContent), &request); err != nil {
		return clientErrorf("failed to parse is_shareable request: %w", err)
	}

	store := s.relay.Storage(ctx)
	postgresBackend, ok := store.(*postgresql.PostgresBackend)
	if !ok {
		return errUnsupportedGroupMgmtBackend
	}
	if err := s.lockGroup(ctx, request.GroupID); err != nil {
		return err
	}
	// Permission: the sender must be a current admin of an existing group.
	if err := s.requireAdmin(ctx, postgresBackend, request.GroupID, evt.PubKey); err != nil {
		return err // logged once by the caller
	}

	// Like group_bot, don't store to database, just publish a 32040 event
	err = s.publishShareableStatusEvent(ctx, request.GroupID, request.IsShareable, botPrivateKey)
	if err != nil {
		return err // logged once by the caller
	}

	lg.InfoContext(ctx, "group management event applied", "kind", evt.Kind, "type", "shareable", "event_id", evt.ID,
		"group_id", request.GroupID, "shareable", request.IsShareable)
	return nil
}

// handleJoinApprovalEvent processes 20042 events (group join approval status)
func (s *Server) handleJoinApprovalEvent(ctx context.Context, evt *nostr.Event, botPrivateKey string) error {
	lg := s.logger()
	lg.DebugContext(ctx, "group management event", "kind", evt.Kind, "event_id", evt.ID, "pubkey", logmask.Pubkey(evt.PubKey))

	// Decrypt the content using NIP-44
	decryptedContent, err := s.decryptMessageWithNIP44(evt.Content, botPrivateKey, evt.PubKey)
	if err != nil {
		return fmt.Errorf("failed to decrypt 20042 content: %w", err)
	}

	lg.DebugContext(ctx, "group management content decrypted", "kind", evt.Kind, "event_id", evt.ID, "bytes", len(decryptedContent))

	var request JoinApprovalRequest
	if err := json.Unmarshal([]byte(decryptedContent), &request); err != nil {
		return clientErrorf("failed to parse join_approval request: %w", err)
	}

	store := s.relay.Storage(ctx)
	postgresBackend, ok := store.(*postgresql.PostgresBackend)
	if !ok {
		return errUnsupportedGroupMgmtBackend
	}
	if err := s.lockGroup(ctx, request.GroupID); err != nil {
		return err
	}

	// Permission: only a current admin or the owner of the group may switch
	// join approval. A group without admin rows has nobody who may change it,
	// and a failed lookup refuses instead of allowing.
	if err := s.requireAdminOrOwner(ctx, postgresBackend, request.GroupID, evt.PubKey); err != nil {
		return err // logged once by the caller
	}

	// The row also carries the dissolved flag; writing it without knowing
	// the current value could revive a dissolved group, so a failed lookup
	// refuses.
	isDissolved, errStatus := s.currentDisbandStatus(ctx, postgresBackend, request.GroupID)
	if errStatus != nil {
		return fmt.Errorf("failed to load disband status for group %s: %w", request.GroupID, errStatus)
	}

	approvalData := GroupApprovalData{
		GroupID:                request.GroupID,
		IsJoinApprovalRequired: request.IsJoinApprovalRequired,
		CreatedAt:              evt.CreatedAt.Time(),
		UpdatedAt:              time.Now(),
		IsDissolved:            isDissolved,
	}

	err = s.upsertGroupApprovalInline(ctx, postgresBackend, approvalData)
	if err != nil {
		return err // logged once by the caller
	}

	lg.InfoContext(ctx, "group management event applied", "kind", evt.Kind, "type", "join_approval", "event_id", evt.ID,
		"group_id", request.GroupID, "join_approval_required", request.IsJoinApprovalRequired)
	return nil
}

// handleAliasEvent processes 39304 events (member alias)
func (s *Server) handleAliasEvent(ctx context.Context, evt *nostr.Event, botPrivateKey string) error {
	lg := s.logger()
	lg.DebugContext(ctx, "group management event", "kind", evt.Kind, "event_id", evt.ID, "pubkey", logmask.Pubkey(evt.PubKey))

	// Extract group ID from event tags
	var groupID string
	for _, tag := range evt.Tags {
		if len(tag) >= 2 && tag[0] == "d" {
			groupID = tag[1]
			break
		}
	}
	if groupID == "" {
		return clientErrorf("no group ID found in event tags")
	}

	// Decrypt the alias using NIP-04
	decryptedAlias, err := s.decryptMessage(evt.Content, botPrivateKey, evt.PubKey)
	if err != nil {
		return fmt.Errorf("failed to decrypt alias content: %w", err)
	}

	// Permission: require member of the group
	store := s.relay.Storage(ctx)
	postgresBackend, ok := store.(*postgresql.PostgresBackend)
	if !ok {
		return errUnsupportedGroupMgmtBackend
	}
	okMember, errMember := s.isMember(ctx, postgresBackend, groupID, evt.PubKey)
	if errMember != nil {
		return fmt.Errorf("permission check failed: %w", errMember)
	}
	if !okMember {
		return clientErrorf("forbidden: 39304 requires group member of %s", groupID)
	}

	lg.DebugContext(ctx, "group management content decrypted", "kind", evt.Kind, "event_id", evt.ID, "group_id", groupID, "bytes", len(decryptedAlias))

	aliasData := MemberAliasData{
		GroupID:      groupID,
		MemberPubkey: evt.PubKey,
		Alias:        decryptedAlias,
		CreatedAt:    evt.CreatedAt.Time(),
	}

	err = s.upsertMemberAliasInline(ctx, postgresBackend, aliasData)
	if err != nil {
		return err // logged once by the caller
	}

	// After updating the alias, publish the updated alias list for the group (like group_bot does)
	err = s.publishAliasListForGroup(ctx, postgresBackend, groupID, botPrivateKey)
	if err != nil {
		// Don't return error here as the alias was successfully stored;
		// the members miss the new list until the next change
		lg.WarnContext(ctx, "alias list not published after alias update", "event_id", evt.ID,
			"group_id", groupID, "error", errText(err))
	}

	lg.InfoContext(ctx, "group management event applied", "kind", evt.Kind, "type", "alias", "event_id", evt.ID,
		"group_id", groupID, "pubkey", logmask.Pubkey(evt.PubKey), "alias_list_published", err == nil)
	return nil
}

// upsertGroupApprovalInline inserts or updates group approval status
func (s *Server) upsertGroupApprovalInline(ctx context.Context, backend *postgresql.PostgresBackend, data GroupApprovalData) error {
	schema := s.getGroupSchema()
	query := fmt.Sprintf(`
        INSERT INTO %s.group_approval_status (
            group_id, is_join_approval_required, created_at, updated_at, is_dissolved
        )
        VALUES ($1, $2, $3, $4, $5)
        ON CONFLICT (group_id)
        DO UPDATE SET
            is_join_approval_required = EXCLUDED.is_join_approval_required,
            updated_at = EXCLUDED.updated_at,
            is_dissolved = EXCLUDED.is_dissolved
    `, schema)

	args := []interface{}{
		data.GroupID,
		data.IsJoinApprovalRequired,
		data.CreatedAt,
		data.UpdatedAt,
		data.IsDissolved,
	}

	// Check if we have a transaction in context
	if tx, hasTx := eventstore.TxFrom(ctx); hasTx {
		_, err := tx.ExecContext(ctx, query, args...)
		return err
	}

	// No transaction, use direct DB connection
	_, err := backend.DB.ExecContext(ctx, query, args...)
	return err
}

// upsertMemberAliasInline inserts or updates member alias
func (s *Server) upsertMemberAliasInline(ctx context.Context, backend *postgresql.PostgresBackend, data MemberAliasData) error {
	schema := s.getGroupSchema()
	query := fmt.Sprintf(`
        INSERT INTO %s.member_alias (
            group_id, member_pubkey, alias, created_at
        )
        VALUES ($1, $2, $3, $4)
        ON CONFLICT (group_id, member_pubkey)
        DO UPDATE SET
            alias = EXCLUDED.alias,
            created_at = EXCLUDED.created_at
        WHERE EXCLUDED.created_at > %s.member_alias.created_at
    `, schema, schema)

	args := []interface{}{
		data.GroupID,
		data.MemberPubkey,
		data.Alias,
		data.CreatedAt,
	}

	// Check if we have a transaction in context
	if tx, hasTx := eventstore.TxFrom(ctx); hasTx {
		_, err := tx.ExecContext(ctx, query, args...)
		return err
	}

	// No transaction, use direct DB connection
	_, err := backend.DB.ExecContext(ctx, query, args...)
	return err
}

// decryptMessageWithNIP44 decrypts NIP-44 encrypted messages specifically
func (s *Server) decryptMessageWithNIP44(encryptedContent, botPrivateKey, senderPubKey string) (string, error) {
	conversationKey, err := nip44.GenerateConversationKey(senderPubKey, botPrivateKey)
	if err != nil {
		return "", clientError{errConversationKey} // never the go-nostr error: it can contain key material
	}

	decrypted, err := nip44.Decrypt(encryptedContent, conversationKey)
	if err != nil {
		return "", clientErrorf("failed to decrypt with NIP-44: %w", err)
	}

	return decrypted, nil
}

// publishAliasListForGroup publishes a 39305 event with all aliases for the group
func (s *Server) publishAliasListForGroup(ctx context.Context, backend *postgresql.PostgresBackend, groupID, botPrivateKey string) error {
	// Get all aliases for the group from database
	aliases, err := s.getAllAliasesForGroup(ctx, backend, groupID)
	if err != nil {
		return fmt.Errorf("failed to get aliases for group %s: %w", groupID, err)
	}

	// Get the group's genPubkey
	genPubkey, err := s.getGroupGenPubkey(ctx, backend, groupID)
	if err != nil {
		return fmt.Errorf("failed to get genPubkey for group %s: %w", groupID, err)
	}

	// Prepare the alias list content
	aliasList := make([][]string, 0, len(aliases))
	for _, alias := range aliases {
		aliasList = append(aliasList, []string{alias.MemberPubkey, alias.Alias})
	}

	content := map[string]interface{}{
		"groupId": groupID,
		"alias":   aliasList,
	}

	contentBytes, err := json.Marshal(content)
	if err != nil {
		return fmt.Errorf("failed to marshal alias list content: %w", err)
	}

	// Encrypt content with NIP-44
	encryptedContent, err := s.encryptContentWithNIP44(string(contentBytes), botPrivateKey, genPubkey)
	if err != nil {
		return fmt.Errorf("failed to encrypt alias list content: %w", err)
	}

	// Get bot public key
	botPubkey, err := nostr.GetPublicKey(botPrivateKey)
	if err != nil {
		return errBotPubkey // never the go-nostr error: it can contain characters of the key
	}

	// Create the 39305 event
	aliasListEvent := nostr.Event{
		PubKey:    botPubkey,
		CreatedAt: nostr.Now(),
		Kind:      39305,
		Tags: nostr.Tags{
			{"d", genPubkey},
			{"p", genPubkey},
		},
		Content: encryptedContent,
	}

	// Sign the event
	if err := aliasListEvent.Sign(botPrivateKey); err != nil {
		return errBotSign // never the go-nostr error: it can contain the key
	}

	// Publish the event through the relay (we need to implement this)
	err = s.publishEventToRelay(ctx, &aliasListEvent)
	if err != nil {
		return fmt.Errorf("failed to publish alias list event: %w", err)
	}

	s.logger().DebugContext(ctx, "alias list published", "group_id", groupID, "aliases", len(aliases), "event_id", aliasListEvent.ID)
	return nil
}

// getAllAliasesForGroup retrieves all aliases for a given group
func (s *Server) getAllAliasesForGroup(ctx context.Context, backend *postgresql.PostgresBackend, groupID string) ([]MemberAliasData, error) {
	schema := s.getGroupSchema()
	query := fmt.Sprintf(`
		SELECT group_id, member_pubkey, alias, created_at
		FROM %s.member_alias
		WHERE group_id = $1
		ORDER BY member_pubkey
	`, schema)

	var aliases []MemberAliasData

	// Check if we have a transaction in context
	if tx, hasTx := eventstore.TxFrom(ctx); hasTx {
		rows, err := tx.QueryContext(ctx, query, groupID)
		if err != nil {
			return nil, err
		}
		defer rows.Close()

		for rows.Next() {
			var alias MemberAliasData
			err := rows.Scan(&alias.GroupID, &alias.MemberPubkey, &alias.Alias, &alias.CreatedAt)
			if err != nil {
				return nil, err
			}
			aliases = append(aliases, alias)
		}
		return aliases, nil
	}

	// No transaction, use direct DB connection
	rows, err := backend.DB.QueryContext(ctx, query, groupID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	for rows.Next() {
		var alias MemberAliasData
		err := rows.Scan(&alias.GroupID, &alias.MemberPubkey, &alias.Alias, &alias.CreatedAt)
		if err != nil {
			return nil, err
		}
		aliases = append(aliases, alias)
	}

	return aliases, nil
}

// getGroupGenPubkey retrieves the genPubkey for a group from the latest membership records
func (s *Server) getGroupGenPubkey(ctx context.Context, backend *postgresql.PostgresBackend, groupID string) (string, error) {
	schema := s.getGroupSchema()
	query := fmt.Sprintf(`
		SELECT gen_pubkey
		FROM %s.group_memberships
		WHERE group_id = $1 AND latest = true
		LIMIT 1
	`, schema)

	var genPubkey string

	// Check if we have a transaction in context
	if tx, hasTx := eventstore.TxFrom(ctx); hasTx {
		err := tx.QueryRowContext(ctx, query, groupID).Scan(&genPubkey)
		if err != nil {
			return "", err
		}
	} else {
		// No transaction, use direct DB connection
		err := backend.DB.QueryRowContext(ctx, query, groupID).Scan(&genPubkey)
		if err != nil {
			return "", err
		}
	}

	if genPubkey == "" || genPubkey == "default_value" {
		return "", fmt.Errorf("genPubkey is empty or default for group %s", groupID)
	}

	return genPubkey, nil
}

// currentGenKey returns the group's current ("latest") gen key, with the
// pre_gen_pubkey and created_at of its newest row. sql.ErrNoRows: the group
// has no current gen key (also for the placeholder value of the column
// default).
func (s *Server) currentGenKey(ctx context.Context, backend *postgresql.PostgresBackend, groupID string) (string, *string, time.Time, error) {
	query := fmt.Sprintf(`
		SELECT gen_pubkey, pre_gen_pubkey, created_at
		FROM %s.group_memberships
		WHERE group_id = $1 AND latest = true
		ORDER BY created_at DESC
		LIMIT 1
	`, s.getGroupSchema())
	var gen string
	var preGen sql.NullString
	var createdAt time.Time
	var row *sql.Row
	if tx, hasTx := eventstore.TxFrom(ctx); hasTx {
		row = tx.QueryRowContext(ctx, query, groupID)
	} else {
		row = backend.DB.QueryRowContext(ctx, query, groupID)
	}
	if err := row.Scan(&gen, &preGen, &createdAt); err != nil {
		return "", nil, time.Time{}, err
	}
	if gen == "" || gen == "default_value" {
		return "", nil, time.Time{}, sql.ErrNoRows
	}
	var pre *string
	if preGen.Valid {
		v := preGen.String
		pre = &v
	}
	return gen, pre, createdAt, nil
}

// encryptContentWithNIP44 encrypts content using NIP-44
func (s *Server) encryptContentWithNIP44(content, botPrivateKey, recipientPubkey string) (string, error) {
	conversationKey, err := nip44.GenerateConversationKey(recipientPubkey, botPrivateKey)
	if err != nil {
		return "", errConversationKey // never the go-nostr error: it can contain key material
	}

	encrypted, err := nip44.Encrypt(content, conversationKey)
	if err != nil {
		return "", fmt.Errorf("failed to encrypt content: %w", err)
	}

	return encrypted, nil
}

// publishEventToRelay publishes an event to the relay
func (s *Server) publishEventToRelay(ctx context.Context, evt *nostr.Event) error {
	// Store the event in the relay's storage
	store := s.relay.Storage(ctx)
	if store != nil {
		if err := store.SaveEvent(ctx, evt); err != nil {
			return fmt.Errorf("failed to save event to relay storage: %w", err)
		}
	}

	// Broadcast after commit if inside a transaction; otherwise broadcast now
	if queued := queuePostCommitBroadcast(ctx, evt); !queued {
		s.broadcastEvent(evt)
		// Also propagate to external listeners if supported
		if b, ok := s.relay.(EventBroadcaster); ok {
			b.BroadcastEvent(evt)
		}
	}

	return nil
}

// broadcastEvent broadcasts an event to all connected websocket clients
func (s *Server) broadcastEvent(evt *nostr.Event) {
	// Use the existing relay broadcasting functionality
	BroadcastEvent(evt)
	s.logger().Debug("event broadcast to connected clients", "event_id", evt.ID, "kind", evt.Kind)
}

// publishShareableStatusEvent publishes a 32040 event with shareable status
func (s *Server) publishShareableStatusEvent(ctx context.Context, groupID string, isShareable bool, botPrivateKey string) error {
	// Create content structure like group_bot does
	contentStruct := struct {
		Shareable bool `json:"shareable"`
	}{
		Shareable: isShareable,
	}

	contentBytes, err := json.Marshal(contentStruct)
	if err != nil {
		return fmt.Errorf("failed to marshal shareable content: %w", err)
	}

	// Get bot public key
	botPubkey, err := nostr.GetPublicKey(botPrivateKey)
	if err != nil {
		return errBotPubkey // never the go-nostr error: it can contain characters of the key
	}

	// Create the 32040 event
	shareableEvent := nostr.Event{
		PubKey:    botPubkey,
		CreatedAt: nostr.Now(),
		Kind:      32040,
		Tags: nostr.Tags{
			{"d", groupID},
		},
		Content: string(contentBytes),
	}

	// Sign the event
	if err := shareableEvent.Sign(botPrivateKey); err != nil {
		return errBotSign // never the go-nostr error: it can contain the key
	}

	// Publish the event through the relay
	err = s.publishEventToRelay(ctx, &shareableEvent)
	if err != nil {
		return fmt.Errorf("failed to publish shareable event: %w", err)
	}

	s.logger().DebugContext(ctx, "shareable status published", "group_id", groupID, "shareable", isShareable, "event_id", shareableEvent.ID)
	return nil
}

// memberPubkeys returns the pubkeys (first element) of [pubkey, ...] entries.
func memberPubkeys(members [][]string) []string {
	out := make([]string, 0, len(members))
	for _, m := range members {
		if len(m) > 0 && m[0] != "" {
			out = append(out, m[0])
		}
	}
	return out
}

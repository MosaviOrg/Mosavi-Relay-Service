package main

import (
	"context"
	"log/slog"
	"os"
	"strings"

	"github.com/MosaviOrg/Mosavi-Relay-Service/internal/logmask"
)

// Operator pubkey blocklist from the environment.
//
// NOSTR_RELAY_BLOCKED_PUBKEYS is a comma-separated list of 64-char hex
// pubkeys. It is merged with the DB `blocklist` table (see reload) and is
// enforced at every entry point that carries an identity:
//   - AUTH (NIP-42): a blocked pubkey is refused and never becomes ws.authed
//   - EVENT / EVENTS / internal ingest: events signed by a blocked pubkey
//   - REQ / COUNT / HTTP /query / internal req-accept: requests whose authed
//     or edge-supplied (Pubkey header) identity is blocked
//
// Matching is on the full 64-char key only (case-insensitive); malformed
// entries are logged and ignored so a typo can never widen the match.
// Unset or empty keeps the relay's previous behaviour.
const envBlockedPubkeys = "NOSTR_RELAY_BLOCKED_PUBKEYS"

// parseBlockedPubkeys returns the valid, lower-cased keys in v and the
// number of rejected entries.
func parseBlockedPubkeys(v string) (map[string]struct{}, int) {
	set := map[string]struct{}{}
	invalid := 0
	for _, k := range strings.Split(v, ",") {
		k = strings.ToLower(strings.TrimSpace(k))
		if k == "" {
			continue
		}
		if !isHexPubkey(k) {
			invalid++
			continue
		}
		set[k] = struct{}{}
	}
	return set, invalid
}

func isHexPubkey(k string) bool {
	if len(k) != 64 {
		return false
	}
	for i := 0; i < len(k); i++ {
		c := k[i]
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

// loadBlockedPubkeysFromEnv fills r.envBlockset once at startup.
func (r *Relay) loadBlockedPubkeysFromEnv() {
	set, invalid := parseBlockedPubkeys(os.Getenv(envBlockedPubkeys))
	if invalid > 0 {
		slog.Warn("pubkey_blocklist: ignored malformed entries", "env", envBlockedPubkeys, "invalid", invalid)
	}
	if len(set) == 0 {
		return
	}
	prefixes := make([]string, 0, len(set))
	for k := range set {
		prefixes = append(prefixes, logmask.Pubkey(k))
	}
	r.mu.Lock()
	r.envBlockset = set
	r.mu.Unlock()
	slog.Info("pubkey_blocklist: loaded", "env", envBlockedPubkeys, "count", len(set), "pubkey_prefixes", prefixes)
}

// blockedLocked reports whether pubkey is on the DB or env blocklist.
// The caller must hold r.mu.
func (r *Relay) blockedLocked(pubkey string) bool {
	if pubkey == "" {
		return false
	}
	if _, ok := r.blockset[pubkey]; ok {
		return true
	}
	if len(r.envBlockset) == 0 {
		return false
	}
	_, ok := r.envBlockset[strings.ToLower(pubkey)]
	return ok
}

// AcceptAuth implements relayer.AuthAccepter: a blocked pubkey cannot
// complete NIP-42 AUTH.
func (r *Relay) AcceptAuth(ctx context.Context, pubkey string) (bool, string) {
	if !r.isBlocked(pubkey) {
		return true, ""
	}
	logRefusal(ctx, "pubkey_blocklist.reject.auth", "blocklist/auth/"+logmask.Pubkey(pubkey), "pubkey_blocklist",
		"action", "reject", "stage", "auth", "pubkey_prefix", logmask.Pubkey(pubkey))
	return false, policyReasonBlocked
}

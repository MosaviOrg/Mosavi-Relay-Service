package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/MosaviOrg/Mosavi-Relay-Service/internal/logmask"
	"github.com/MosaviOrg/Mosavi-Relay-Service/relayer/v2"
	"github.com/jmoiron/sqlx"
	"github.com/nbd-wtf/go-nostr"
)

// Left-records shadow (NOSTR_RELAY_SCOPE_LEFT_SHADOW=on, default off).
//
// S(P) keeps groups P has left (group_members is soft-deleted through
// left_at), the gen pubkeys of those groups (group_gen_keys keeps every
// version) and channels that were dissolved (channels.deleted_at; the
// channel_members rows stay). Whether they should be dropped is not decided yet.
// This shadow loads, next to S(P), the "current" variant C(P) of the same
// queries with those records excluded and records leftOnly = S(P) \ C(P).
// When a request passes the scope rule and one of the #p values it was
// judged on is in leftOnly, a WARN "scope_left_shadow would_drop" is logged.
// The decision is never changed.
//
// With the switch off none of this runs: dbScopeSource.Load (scope.go) is
// untouched and executes exactly queries().

// leftShadowSource is implemented by sources that can split S(P).
type leftShadowSource interface {
	LoadWithLeft(ctx context.Context, pubkey string) (map[string]struct{}, map[string]string, error)
}

const (
	scopeValueGenPubkey = "gen_pubkey"
	scopeValueGroupID   = "group_id"
	scopeValueChannelID = "channel_id"
)

// scopeQueryValueTypes gives the value type of each query in queries().
var scopeQueryValueTypes = []string{
	scopeValueGenPubkey, // legacy group_memberships gen_pubkey
	scopeValueGroupID,   // legacy group_memberships group_id
	scopeValueGenPubkey, // change log shards
	scopeValueGenPubkey, // group_metadata_event_index
	scopeValueGroupID,   // group_members
	scopeValueGroupID,   // group_gen_keys
	scopeValueChannelID, // channel_members
}

// leftGroupPredicate is true when the member $1 has left the group of
// alias.group_id: some group_members row with left_at set and none without.
// Groups with no group_members row at all are not "left" (missing data is a
// different case and stays in C(P)).
func leftGroupPredicate(schema, alias string) string {
	return fmt.Sprintf(`(EXISTS (SELECT 1 FROM %[1]s.group_members gm WHERE gm.group_id = %[2]s.group_id AND gm.member_pubkey = $1 AND gm.left_at IS NOT NULL)
		AND NOT EXISTS (SELECT 1 FROM %[1]s.group_members gm WHERE gm.group_id = %[2]s.group_id AND gm.member_pubkey = $1 AND gm.left_at IS NULL))`, schema, alias)
}

// currentQueries mirrors queries() with left records excluded. An empty
// string means "same as queries()[i]" (the legacy table has no left marker),
// so its rows are reused instead of being read twice.
func (s *dbScopeSource) currentQueries() []string {
	gs, cs := s.groupServiceSchema, s.channelSchema
	left := leftGroupPredicate(gs, "k")
	return []string{
		"",
		"",
		// change log shards: only key versions of groups the member has not left
		fmt.Sprintf(`WITH mine AS MATERIALIZED (SELECT k.group_id, k.trace_id FROM %s.group_gen_keys k WHERE k.member_pubkey = $1 AND NOT %s) `, gs, left) +
			changeLogShardsUnion(gs),
		fmt.Sprintf(`SELECT i.gen_pubkey FROM %s.group_gen_keys k
			JOIN %s.group_metadata_event_index i ON i.group_id = k.group_id AND i.ver = k.ver
			WHERE k.member_pubkey = $1 AND i.gen_pubkey IS NOT NULL AND NOT %s`, gs, gs, left),
		fmt.Sprintf(`SELECT group_id FROM %s.group_members WHERE member_pubkey = $1 AND left_at IS NULL`, gs),
		fmt.Sprintf(`SELECT k.group_id FROM %s.group_gen_keys k WHERE k.member_pubkey = $1 AND NOT %s`, gs, left),
		// channels the member is in that were not dissolved
		fmt.Sprintf(`SELECT cm.channel_id FROM %s.channel_members cm WHERE cm.pubkey = $1 AND cm.left_at IS NULL
			AND NOT EXISTS (SELECT 1 FROM %s.channels c WHERE c.id = cm.channel_id AND c.deleted_at IS NOT NULL)`, cs, cs),
	}
}

// changeLogShardsUnion is the UNION part of changeLogShardsQuery (after the
// "mine" CTE), shared with the current variant.
func changeLogShardsUnion(schema string) string {
	full := changeLogShardsQuery(schema)
	head := fmt.Sprintf(`WITH mine AS MATERIALIZED (SELECT group_id, trace_id FROM %s.group_gen_keys WHERE member_pubkey = $1) `, schema)
	return full[len(head):]
}

// runScopeQuery runs one query and calls add for each value. skipped reports
// that the table does not exist (or did not at an attempt less than
// scopeSourceRetry ago); the query is tried again after that interval.
func (s *dbScopeSource) runScopeQuery(ctx context.Context, db *sqlx.DB, q, pubkey string, add func(string)) (skipped bool, err error) {
	if s.missing.skip(q) {
		return true, nil
	}
	rows, err := db.QueryContext(ctx, q, pubkey)
	if err != nil {
		if isMissingRelation(err) {
			if s.missing.markMissing(q) {
				slog.Warn("query_policy scope source table missing; source skipped and retried later; until it loads, enforce mode refuses filters whose membership cannot be confirmed",
					"retry_s", int64(s.missing.interval()/time.Second), "error", errText(err))
			}
			return true, nil
		}
		return false, err
	}
	if s.missing.markPresent(q) {
		slog.Info("query_policy scope source table available again")
	}
	defer rows.Close()
	for rows.Next() {
		var v string
		if err := rows.Scan(&v); err != nil {
			return false, err
		}
		if v != "" && v != "default_value" {
			add(v)
		}
	}
	return false, rows.Err()
}

// LoadWithLeft returns S(P) (identical to Load, including the
// *scopeIncompleteError when a table is missing) and its left-only values.
func (s *dbScopeSource) LoadWithLeft(ctx context.Context, pubkey string) (map[string]struct{}, map[string]string, error) {
	db := s.db()
	if db == nil {
		return nil, nil, errors.New("no database")
	}
	cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), s.timeout)
	defer cancel()

	set := map[string]struct{}{pubkey: {}}
	typ := map[string]string{}
	perQuery := make([][]string, len(s.queries()))
	skippedMain := 0
	for i, q := range s.queries() {
		skipped, err := s.runScopeQuery(cctx, db, q, pubkey, func(v string) {
			set[v] = struct{}{}
			perQuery[i] = append(perQuery[i], v)
			if _, ok := typ[v]; !ok {
				typ[v] = scopeQueryValueTypes[i]
			}
		})
		if err != nil {
			return nil, nil, err
		}
		if skipped {
			skippedMain++
		}
	}
	current := map[string]struct{}{pubkey: {}}
	for i, q := range s.currentQueries() {
		reuse := q == ""
		if !reuse {
			skipped, err := s.runScopeQuery(cctx, db, q, pubkey, func(v string) { current[v] = struct{}{} })
			if err != nil {
				return nil, nil, err
			}
			// a table the current variant needs is missing (e.g. no channels
			// table): treat the values as current rather than as left
			reuse = skipped
		}
		if reuse {
			for _, v := range perQuery[i] {
				current[v] = struct{}{}
			}
		}
	}
	var leftOnly map[string]string
	for v := range set {
		if _, ok := current[v]; !ok {
			if leftOnly == nil {
				leftOnly = map[string]string{}
			}
			leftOnly[v] = typ[v]
		}
	}
	if skippedMain > 0 {
		return set, leftOnly, &scopeIncompleteError{skipped: skippedMain}
	}
	return set, leftOnly, nil
}

// leftOnlyType reports whether value is a left-only value of the cached
// S(pubkey), and its type.
func (c *scopeCache) leftOnlyType(pubkey, value string) (string, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	t, ok := c.entries[pubkey].leftOnly[value]
	return t, ok
}

// leftShadowDrop is one #p value a request was accepted on that would be
// dropped if left records were removed from S(P).
type leftShadowDrop struct {
	filterIdx int
	kinds     []int
	valueType string
}

// collectLeftShadow records the left-only values among the #p values that a
// filter passed on.
func (s *scopeRule) collectLeftShadow(pubkey string, f nostr.Filter, idx int, pTags []string, drops *[]leftShadowDrop) {
	for _, v := range pTags {
		if t, ok := s.cache.leftOnlyType(pubkey, v); ok {
			*drops = append(*drops, leftShadowDrop{filterIdx: idx, kinds: f.Kinds, valueType: t})
		}
	}
}

// logLeftShadow logs one DEBUG line per collected value, counted in
// policy_stats. It is called only when the scope rule let the request through
// (no real violation).
func (s *scopeRule) logLeftShadow(ctx context.Context, pubkey string, filters nostr.Filters, drops []leftShadowDrop) {
	for _, d := range drops {
		logPolicyHit(ctx, "scope_left_shadow.would_drop", "scope_left_shadow would_drop",
			"action", "scope_left_shadow", "rule", scopeRuleP, "kind", d.kinds, "path", relayer.GetQueryPath(ctx),
			"value_type", d.valueType, "pubkey", logmask.Pubkey(pubkey), "filter_idx", d.filterIdx,
			"observe", d.filterIdx < len(filters) && s.observed(filters[d.filterIdx]))
	}
}

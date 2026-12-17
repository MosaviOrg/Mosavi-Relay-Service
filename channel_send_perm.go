package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/MosaviOrg/Mosavi-Relay-Service/internal/logmask"
	"github.com/nbd-wtf/go-nostr"
)

// Channel send permission on the relay write path.
//
// Mosavi-WsGateway-Service can check kind 4001 (channel message) for single ["EVENT"] frames only; ["EVENTS"]
// batches and clients that connect to the relay directly are not covered there. Checking here covers every write
// path at once: WS EVENT / EVENTS and the internal ingest API all go through relayer.IngestEvent / IngestEvents,
// which consult EventPermissionChecker.
//
// The check calls the channel service's internal API (the one the WebSocket gateway uses, see the sendperm package
// of Mosavi-Go-Common):
//
//	GET /internal/v1/channels/{channelId}/send-permission?pubkey={pubkey}
//	→ {"code":0,"msg":"..","data":{"allowed":false,"reason":"muted"}}
//
// Sender: the event author (evt.PubKey, proven by the signature the relay verified just before).
//
// Channels: EVERY "p" tag of the event. A channel subscription is a {"kinds":[4001],"#p":[channels]} filter, and
// "#p" matches an event when ANY of its p tags is in the set. Checking only the first p tag would let a second p tag
// reach a channel the author may not post in, so the event is rejected when any p tag is rejected. Clients put
// exactly one p tag (the channel) on a kind 4001, so the normal cost is one call. Channel ids are lower-case 64-hex;
// a p value of any other shape cannot be a channel and is rejected without calling the channel service (it never
// feeds the breaker). A kind 4001 without any p tag matches no channel subscription and is not checked.
//
// Exempt authors: NOSTR_RELAY_SERVICE_PUBKEYS, the relay bot key and NOSTR_RELAY_CHANNEL_SEND_PERM_EXEMPT_PUBKEYS.
// The channel service itself publishes kind 4001 system notices signed with its own key (MosaviEventNsec), which is
// not a channel member; that key must be exempt.
//
// Configuration:
//
//	NOSTR_RELAY_CHANNEL_SEND_PERM_MODE     off | shadow | enforce. Unset: enforce when NOSTR_RELAY_CHANNEL_SEND_PERM_URL
//	    is set, otherwise off with a startup warning (channel messages are then not checked at all, so any user can
//	    post in any channel, also through EVENTS batches that ws-gateway does not check). Explicit off also warns.
//	    shadow:  call the channel service and log what would be blocked, never reject
//	    enforce: reject with OK false "blocked: <reason>"
//	NOSTR_RELAY_CHANNEL_SEND_PERM_URL      channel service base URL, e.g. http://127.0.0.1:8200 (required unless off)
//	NOSTR_RELAY_CHANNEL_SEND_PERM_TIMEOUT  per-call timeout, default 1s
//	NOSTR_RELAY_CHANNEL_SEND_PERM_ON_ERROR deny (default) | allow
//	    what enforce mode does when the channel service cannot answer (network error, timeout, 5xx, unparsable
//	    response, open breaker). deny = fail closed with "blocked: channel permission check unavailable", also
//	    while the breaker is open; allow = fail open, an explicit opt-in that also lets every channel message
//	    through unchecked while the breaker is open.
//	NOSTR_RELAY_CHANNEL_SEND_PERM_EXEMPT_PUBKEYS  extra exempt authors (comma separated)
//
// Circuit breaker: 5 consecutive transport failures (network error, timeout, 5xx, unparsable response) open it for
// 30s, then one probe call decides. Every well-formed answer is a definite decision and resets the count: code 0
// with allowed=true allows, anything else (allowed=false, any non-zero code, any 4xx) denies. A sender therefore
// cannot open the breaker with requests the channel service answers, such as messages to unknown channel ids, and
// the count is not keyed by author (authors are chosen by the sender). A call the caller abandoned (its context was
// canceled, e.g. the client went away) is not counted either. Results are not cached across events.
const (
	envSendPermMode    = "NOSTR_RELAY_CHANNEL_SEND_PERM_MODE"
	envSendPermURL     = "NOSTR_RELAY_CHANNEL_SEND_PERM_URL"
	envSendPermTimeout = "NOSTR_RELAY_CHANNEL_SEND_PERM_TIMEOUT"
	envSendPermOnError = "NOSTR_RELAY_CHANNEL_SEND_PERM_ON_ERROR"
	envSendPermExempt  = "NOSTR_RELAY_CHANNEL_SEND_PERM_EXEMPT_PUBKEYS"
	envServicePubkeys  = "NOSTR_RELAY_SERVICE_PUBKEYS"

	channelMsgKind = 4001

	defaultSendPermTimeout = time.Second

	sendPermBreakerFailThreshold = 5
	sendPermBreakerCooldown      = 30 * time.Second

	sendPermUnavailableReason = "channel permission check unavailable"
	sendPermInvalidReason     = "invalid channel id"
	sendPermRejectedReason    = "channel permission check rejected"
)

var (
	// errSendPermUnavailable: the channel service could not answer (network, timeout, 5xx, unparsable response,
	// open breaker). A transport failure: counts for the breaker; enforce mode applies ON_ERROR.
	errSendPermUnavailable = errors.New("sendperm: unavailable")
	// errSendPermRejected: the channel service answered, but not with a usable decision (4xx, non-zero code,
	// denial without reason). A denial, never counted by the breaker.
	errSendPermRejected = errors.New("sendperm: rejected")

	errSendPermBreakerOpen = fmt.Errorf("%w: circuit breaker open", errSendPermUnavailable)
)

type sendPermMode int

const (
	sendPermOff sendPermMode = iota
	sendPermShadow
	sendPermEnforce
)

func (m sendPermMode) String() string {
	switch m {
	case sendPermShadow:
		return "shadow"
	case sendPermEnforce:
		return "enforce"
	default:
		return "off"
	}
}

// sendPermSource answers whether pubkey may post in channelID. A non-nil err wraps errSendPermUnavailable or
// errSendPermRejected.
type sendPermSource interface {
	CheckSend(ctx context.Context, channelID, pubkey string) (allowed bool, reason string, err error)
}

// channelSendPerm is the relay-side policy. nil = off.
type channelSendPerm struct {
	mode        sendPermMode
	source      sendPermSource
	timeout     time.Duration
	allowOnFail bool
	exempt      map[string]struct{}
}

type sendPermConfig struct {
	mode        sendPermMode
	baseURL     string
	timeout     time.Duration
	allowOnFail bool
	exempt      map[string]struct{}
}

// parseSendPermConfig reads the configuration through getenv. Invalid values fall back to the safe side: an unknown
// mode is treated as unset (enforce when the URL is set, so a typo cannot turn the check off), an unknown on-error
// value is deny, a bad timeout is the default.
func parseSendPermConfig(getenv func(string) string) (sendPermConfig, []string) {
	var warns []string
	cfg := sendPermConfig{timeout: defaultSendPermTimeout, exempt: map[string]struct{}{}}

	modeSet := true
	switch m := strings.ToLower(strings.TrimSpace(getenv(envSendPermMode))); m {
	case "":
		modeSet = false
	case "off":
		cfg.mode = sendPermOff
	case "shadow":
		cfg.mode = sendPermShadow
	case "enforce":
		cfg.mode = sendPermEnforce
	default:
		modeSet = false
		warns = append(warns, fmt.Sprintf("%s=%q is not off/shadow/enforce; treated as unset", envSendPermMode, m))
	}

	cfg.baseURL = strings.TrimRight(strings.TrimSpace(getenv(envSendPermURL)), "/")
	switch {
	case !modeSet && cfg.baseURL != "":
		// The channel service is configured: check by default.
		cfg.mode = sendPermEnforce
	case !modeSet:
		warns = append(warns, fmt.Sprintf("%s is not set: channel messages (kind 4001) are NOT permission-checked, so muted, "+
			"blacklisted and non-member users can post; set it to the channel service URL (enforce is then the default)", envSendPermURL))
	case cfg.mode == sendPermOff:
		warns = append(warns, fmt.Sprintf("%s=off: channel messages (kind 4001) are NOT permission-checked", envSendPermMode))
	}
	if cfg.mode != sendPermOff && cfg.baseURL == "" {
		warns = append(warns, fmt.Sprintf("%s=%s but %s is empty; treated as off", envSendPermMode, cfg.mode, envSendPermURL))
		cfg.mode = sendPermOff
	}

	if v := strings.TrimSpace(getenv(envSendPermTimeout)); v != "" {
		if d, err := time.ParseDuration(v); err == nil && d > 0 {
			cfg.timeout = d
		} else {
			warns = append(warns, fmt.Sprintf("%s=%q is not a positive duration; using %s", envSendPermTimeout, v, defaultSendPermTimeout))
		}
	}

	switch v := strings.ToLower(strings.TrimSpace(getenv(envSendPermOnError))); v {
	case "", "deny":
	case "allow":
		cfg.allowOnFail = true
	default:
		warns = append(warns, fmt.Sprintf("%s=%q is not deny/allow; using deny", envSendPermOnError, v))
	}

	for _, env := range []string{envServicePubkeys, envSendPermExempt} {
		for _, k := range strings.Split(getenv(env), ",") {
			if k = strings.ToLower(strings.TrimSpace(k)); k != "" {
				cfg.exempt[k] = struct{}{}
			}
		}
	}
	// The bot key is added later (loadChannelSendPermFromEnv) and does not count: the channel service signs its own
	// notices with MosaviEventNsec, which must be listed here, or they are refused once the check is on.
	if cfg.mode != sendPermOff && len(cfg.exempt) == 0 {
		warns = append(warns, fmt.Sprintf("%s and %s are both empty: the channel service's own notices (signed with its "+
			"MosaviEventNsec key) will be refused; add its public key to %s", envServicePubkeys, envSendPermExempt, envSendPermExempt))
	}
	return cfg, warns
}

func newChannelSendPerm(cfg sendPermConfig) *channelSendPerm {
	if cfg.mode == sendPermOff {
		return nil
	}
	return &channelSendPerm{
		mode:        cfg.mode,
		source:      newSendPermBreaker(newHTTPSendPermSource(cfg.baseURL, cfg.timeout)),
		timeout:     cfg.timeout,
		allowOnFail: cfg.allowOnFail,
		exempt:      cfg.exempt,
	}
}

// loadChannelSendPermFromEnv sets r.sendPerm once at startup.
func (r *Relay) loadChannelSendPermFromEnv() {
	cfg, warns := parseSendPermConfig(os.Getenv)
	for _, w := range warns {
		slog.Warn("channel_send_perm: " + w)
	}
	if r.botPrivateKey != "" {
		if pk, err := nostr.GetPublicKey(r.botPrivateKey); err == nil {
			cfg.exempt[pk] = struct{}{}
		}
	}
	r.sendPerm = newChannelSendPerm(cfg)
	if r.sendPerm != nil {
		slog.Info("channel_send_perm: enabled", "mode", cfg.mode.String(), "timeout", cfg.timeout.String(),
			"on_error", map[bool]string{false: "deny", true: "allow"}[cfg.allowOnFail],
			"exempt_pubkeys", len(cfg.exempt))
	}
}

// CheckEventPermission implements relayer.EventPermissionChecker.
func (r *Relay) CheckEventPermission(ctx context.Context, evt *nostr.Event) (bool, string) {
	if r.sendPerm == nil {
		return true, ""
	}
	return r.sendPerm.check(ctx, evt)
}

// PermissionCheckApplies implements relayer.EventPermissionScope: only the events that check would send to the
// channel service (channel messages with a p tag from a sender that is not exempt, while the check is on) are
// looked up in the store before the check (a stored one is answered as a duplicate, not checked, written or
// forwarded again), so other events cost no extra query.
func (r *Relay) PermissionCheckApplies(evt *nostr.Event) bool {
	return r.sendPerm != nil && r.sendPerm.applies(evt)
}

// applies mirrors the early returns of check: false when check would allow evt without asking the channel service.
func (p *channelSendPerm) applies(evt *nostr.Event) bool {
	if evt == nil || evt.PubKey == "" || len(channelIDsOf(evt)) == 0 {
		return false
	}
	_, exempt := p.exempt[strings.ToLower(evt.PubKey)]
	return !exempt
}

// channelIDsOf returns the distinct "p" tag values of a kind 4001 event (the channels its #p subscriptions match),
// or nil for other kinds.
func channelIDsOf(evt *nostr.Event) []string {
	if evt == nil || evt.Kind != channelMsgKind {
		return nil
	}
	var ids []string
	seen := map[string]struct{}{}
	for _, tag := range evt.Tags {
		if len(tag) < 2 || tag[0] != "p" {
			continue
		}
		if _, dup := seen[tag[1]]; dup {
			continue
		}
		seen[tag[1]] = struct{}{}
		ids = append(ids, tag[1])
	}
	return ids
}

func (p *channelSendPerm) check(ctx context.Context, evt *nostr.Event) (bool, string) {
	ids := channelIDsOf(evt)
	if len(ids) == 0 || evt.PubKey == "" {
		return true, ""
	}
	if _, ok := p.exempt[strings.ToLower(evt.PubKey)]; ok {
		return true, ""
	}
	for _, channelID := range ids {
		if allowed, reason := p.checkOne(ctx, evt, channelID); !allowed {
			return false, reason
		}
	}
	return true, ""
}

// checkOne decides one channel; the returned reason is the full OK reason. Channel ids and authors are logged in
// the shortened logmask form (a p value can be anything, including a user's public key).
func (p *channelSendPerm) checkOne(ctx context.Context, evt *nostr.Event, channelID string) (bool, string) {
	logAttrs := []any{"channel", logmask.Pubkey(channelID), "pubkey_prefix", logmask.Pubkey(evt.PubKey), "event_id", evt.ID}

	var reason string
	if !isHexPubkey(channelID) { // lower-case 64-hex, same shape as channel ids
		reason = sendPermInvalidReason
	} else {
		cctx, cancel := context.WithTimeout(ctx, p.timeout)
		allowed, why, err := p.source.CheckSend(cctx, channelID, evt.PubKey)
		cancel()
		switch {
		case err == nil && allowed:
			return true, ""
		case err == nil:
			reason = why
		case errors.Is(err, errSendPermRejected):
			// the channel service refused the call itself (4xx / code != 0):
			// a broken internal call, not a decision about this sender
			reason = sendPermRejectedReason
			logAttrs = append(logAttrs, "error", errText(err))
			if ok, suppressed := sendPermRejectedLimiter.allow(time.Now()); ok {
				slog.WarnContext(ctx, "channel_send_perm: channel service rejected the permission call",
					append([]any{"mode", p.mode.String(), "suppressed", suppressed}, logAttrs...)...)
			}
		default: // unavailable
			if p.mode == sendPermShadow || p.allowOnFail {
				// degraded: allowed without an answer; one line per 30 s
				// (the breaker state is logged on its own)
				policyStats.add("channel_send_perm.allow_on_error")
				if ok, suppressed := sendPermUnavailableLimiter.allow(time.Now()); ok {
					slog.WarnContext(ctx, "channel_send_perm", append([]any{"action", "allow_on_error", "mode", p.mode.String(),
						"error", errText(err), "suppressed", suppressed}, logAttrs...)...)
				}
				return true, ""
			}
			reason = sendPermUnavailableReason
			logAttrs = append(logAttrs, "error", errText(err))
			// refused because the service is down: a server-side fault,
			// one WARN per 30 s
			policyStats.add("channel_send_perm.block_on_error")
			if ok, suppressed := sendPermUnavailableLimiter.allow(time.Now()); ok {
				slog.WarnContext(ctx, "channel_send_perm", append([]any{"action", "block_on_error", "mode", p.mode.String(),
					"suppressed", suppressed}, logAttrs...)...)
			}
			return false, "blocked: " + reason
		}
	}

	if p.mode == sendPermShadow {
		logPolicyHit(ctx, "channel_send_perm.would_block", "channel_send_perm", append([]any{"action", "would_block", "reason", reason}, logAttrs...)...)
		return true, ""
	}
	logRefusal(ctx, "channel_send_perm.block", "send_perm/"+logmask.Pubkey(evt.PubKey), "channel_send_perm",
		append([]any{"action", "block", "reason", reason}, logAttrs...)...)
	return false, "blocked: " + reason
}

// Rate limits of the channel send permission warnings (one per 30 s with the
// number suppressed): the channel service unavailable (allow_on_error) and
// the service rejecting the call itself.
var (
	sendPermUnavailableLimiter = logLimiter{every: 30 * time.Second}
	sendPermRejectedLimiter    = logLimiter{every: 30 * time.Second}
)

// ---- HTTP source ----

// sendPermPath mirrors Path of the sendperm package of Mosavi-Go-Common (the relay does not depend on that module);
// the wire contract is pinned by channel_send_perm_test.go with the same cases as that package's tests.
func sendPermPath(channelID, pubkey string) string {
	return "/internal/v1/channels/" + url.PathEscape(channelID) + "/send-permission?pubkey=" + url.QueryEscape(pubkey)
}

// sendPermResponse mirrors Response of the sendperm package of Mosavi-Go-Common.
type sendPermResponse struct {
	Code int    `json:"code"`
	Msg  string `json:"msg"`
	Data struct {
		Allowed bool   `json:"allowed"`
		Reason  string `json:"reason"`
	} `json:"data"`
}

type httpSendPermSource struct {
	baseURL string
	httpc   *http.Client
}

func newHTTPSendPermSource(baseURL string, timeout time.Duration) *httpSendPermSource {
	return &httpSendPermSource{
		baseURL: baseURL,
		httpc: &http.Client{
			Timeout: timeout,
			// Own pool: channel messages are a hot path and must not compete with other outbound calls on
			// http.DefaultTransport.
			Transport: &http.Transport{
				MaxIdleConns:        64,
				MaxIdleConnsPerHost: 32,
				IdleConnTimeout:     90 * time.Second,
			},
		},
	}
}

// withoutURL drops the request URL from a net/http error: it carries the author's public key in its query, and the
// error text is logged.
func withoutURL(err error) error {
	var ue *url.Error
	if errors.As(err, &ue) {
		return fmt.Errorf("%s: %w", ue.Op, ue.Err)
	}
	return err
}

func (s *httpSendPermSource) CheckSend(ctx context.Context, channelID, pubkey string) (bool, string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.baseURL+sendPermPath(channelID, pubkey), nil)
	if err != nil {
		return false, "", fmt.Errorf("%w: build request: %v", errSendPermRejected, withoutURL(err))
	}
	resp, err := s.httpc.Do(req)
	if err != nil {
		return false, "", fmt.Errorf("%w: http do: %v", errSendPermUnavailable, withoutURL(err))
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err != nil {
		return false, "", fmt.Errorf("%w: read body: %v", errSendPermUnavailable, withoutURL(err))
	}
	switch {
	case resp.StatusCode >= 500:
		return false, "", fmt.Errorf("%w: status=%d", errSendPermUnavailable, resp.StatusCode)
	case resp.StatusCode != http.StatusOK:
		return false, "", fmt.Errorf("%w: status=%d", errSendPermRejected, resp.StatusCode)
	}
	var parsed sendPermResponse
	if err := json.Unmarshal(body, &parsed); err != nil {
		return false, "", fmt.Errorf("%w: parse json: %v", errSendPermUnavailable, err)
	}
	switch {
	case parsed.Code != 0:
		// A well-formed answer: a definite decision (deny), not a transport failure.
		return false, "", fmt.Errorf("%w: api code=%d", errSendPermRejected, parsed.Code)
	case !parsed.Data.Allowed && parsed.Data.Reason == "":
		return false, "", fmt.Errorf("%w: denied without reason", errSendPermRejected)
	}
	return parsed.Data.Allowed, parsed.Data.Reason, nil
}

// ---- circuit breaker ----

type sendPermBreaker struct {
	inner sendPermSource
	now   func() time.Time

	mu          sync.Mutex
	consecFails int       // consecutive transport failures
	openUntil   time.Time // zero = closed
	probing     bool
}

func newSendPermBreaker(inner sendPermSource) *sendPermBreaker {
	return &sendPermBreaker{inner: inner, now: time.Now}
}

func (b *sendPermBreaker) CheckSend(ctx context.Context, channelID, pubkey string) (bool, string, error) {
	b.mu.Lock()
	now := b.now()
	if !b.openUntil.IsZero() && now.Before(b.openUntil) {
		b.mu.Unlock()
		return false, "", errSendPermBreakerOpen
	}
	wasProbe := false
	if !b.openUntil.IsZero() {
		if b.probing {
			b.mu.Unlock()
			return false, "", errSendPermBreakerOpen
		}
		b.probing = true
		wasProbe = true
	}
	b.mu.Unlock()

	allowed, reason, err := b.inner.CheckSend(ctx, channelID, pubkey)

	b.mu.Lock()
	defer b.mu.Unlock()
	if wasProbe {
		b.probing = false
	}
	if err != nil && errors.Is(err, errSendPermUnavailable) {
		if errors.Is(ctx.Err(), context.Canceled) {
			// The caller gave up (not a failure of the channel service): neither counted nor deciding a probe.
			return false, "", err
		}
		if wasProbe {
			b.openUntil = b.now().Add(sendPermBreakerCooldown)
			return false, "", err
		}
		b.consecFails++
		if b.consecFails >= sendPermBreakerFailThreshold {
			b.openUntil = b.now().Add(sendPermBreakerCooldown)
			b.consecFails = 0
			slog.Warn("channel_send_perm: circuit breaker open", "failures", sendPermBreakerFailThreshold,
				"cooldown", sendPermBreakerCooldown.String())
		}
		return false, "", err
	}
	// The service answered (allow, deny or a definite rejection): it is available.
	if wasProbe {
		slog.Info("channel_send_perm: circuit breaker closed")
		b.openUntil = time.Time{}
	}
	b.consecFails = 0
	return allowed, reason, err
}

package main

import (
	"log/slog"
	"net/url"
	"os"
	"strings"

	"github.com/MosaviOrg/Mosavi-Relay-Service/relayer/v2"
	"golang.org/x/net/publicsuffix"
)

// NIP-42 AUTH relay-tag binding.
//
// An AUTH event's "relay" tag must name this relay. The relayer refuses a
// missing / empty relay tag and an empty expected URL on its own (see
// relayer.authExpectedRelayURL); this file decides the expected URL:
//
//   - NOSTR_RELAY_AUTH_RELAY_HOSTS unset (default): the relay tag is compared
//     with SERVICE_URL exactly as before (scheme, host and path). With
//     SERVICE_URL unset as well, every AUTH is refused.
//   - NOSTR_RELAY_AUTH_RELAY_HOSTS set: a comma-separated list of hostnames;
//     an entry starting with "*." matches any subdomain of the rest (not the
//     bare domain itself). The rest must be a registrable domain or below
//     (at least two labels and not itself a public suffix such as "men",
//     "win" or "co.jp"); otherwise anyone registering a domain under that
//     suffix would pass the binding, so such wildcards are rejected and
//     logged. A relay tag whose scheme is ws/wss and whose
//     hostname (case-insensitive, port ignored) is on the list is accepted
//     with any path. Any other tag falls back to the SERVICE_URL comparison.
//
// Clients reach the relay through several rotating public domains and the
// ws-gateway, so a single SERVICE_URL cannot describe every legitimate value.
const envAuthRelayHosts = "NOSTR_RELAY_AUTH_RELAY_HOSTS"

var _ relayer.AuthRelayURLResolver = (*Relay)(nil)

type authRelayPolicy struct {
	serviceURL string
	exact      map[string]struct{}
	suffixes   []string // ".example.com" for "*.example.com"
}

// newAuthRelayPolicy parses the host list; entries that are not a plain
// hostname (or "*." + hostname) are returned in invalid and ignored, so a typo
// can never widen the match; so are wildcards over a public suffix (see
// validWildcardBase).
func newAuthRelayPolicy(serviceURL, hosts string) (p authRelayPolicy, invalid []string) {
	p.serviceURL = serviceURL
	p.exact = map[string]struct{}{}
	for _, h := range strings.Split(hosts, ",") {
		h = strings.ToLower(strings.TrimSpace(h))
		if h == "" {
			continue
		}
		if rest, ok := strings.CutPrefix(h, "*."); ok {
			if !validHostname(rest) || !validWildcardBase(rest) {
				invalid = append(invalid, h)
				continue
			}
			p.suffixes = append(p.suffixes, "."+rest)
			continue
		}
		if !validHostname(h) {
			invalid = append(invalid, h)
			continue
		}
		p.exact[h] = struct{}{}
	}
	return p, invalid
}

// validWildcardBase reports whether "*."+base is narrow enough: base has at
// least two labels and is not itself a public suffix (ICANN or private
// section of the Public Suffix List, e.g. "men", "co.jp", "github.io").
func validWildcardBase(base string) bool {
	if strings.Count(base, ".") < 1 {
		return false
	}
	if ps, _ := publicsuffix.PublicSuffix(base); ps == base {
		return false
	}
	// errors when base is a public suffix or shorter than eTLD+1
	_, err := publicsuffix.EffectiveTLDPlusOne(base)
	return err == nil
}

func validHostname(h string) bool {
	if h == "" || len(h) > 253 || strings.HasPrefix(h, ".") || strings.HasSuffix(h, ".") || strings.Contains(h, "..") {
		return false
	}
	for i := 0; i < len(h); i++ {
		c := h[i]
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '.') {
			return false
		}
	}
	return true
}

func (p authRelayPolicy) hostAllowed(host string) bool {
	if host == "" {
		return false
	}
	if _, ok := p.exact[host]; ok {
		return true
	}
	for _, s := range p.suffixes {
		if strings.HasSuffix(host, s) {
			return true
		}
	}
	return false
}

// expectedRelayURL implements the rule above for a non-empty relay tag.
func (p authRelayPolicy) expectedRelayURL(tag string) (string, bool) {
	if len(p.exact) > 0 || len(p.suffixes) > 0 {
		u, err := url.Parse(strings.ToLower(strings.TrimSpace(tag)))
		if err == nil && (u.Scheme == "wss" || u.Scheme == "ws") && p.hostAllowed(u.Hostname()) {
			// The tag itself is the expected URL: nip42 then still checks
			// the challenge, kind, timestamp and signature.
			return tag, true
		}
	}
	if p.serviceURL == "" {
		return "", false
	}
	return p.serviceURL, true
}

// loadAuthRelayPolicyFromEnv fixes the AUTH relay-tag policy at startup.
func (r *Relay) loadAuthRelayPolicyFromEnv() {
	p, invalid := newAuthRelayPolicy(r.serviceURL, os.Getenv(envAuthRelayHosts))
	if len(invalid) > 0 {
		// entries are hostnames, not secrets
		slog.Warn("auth_relay: ignored malformed or public-suffix entries", "env", envAuthRelayHosts,
			"count", len(invalid), "entries", invalid)
	}
	r.authRelay = p
	slog.Info("auth_relay: loaded", "service_url_set", r.serviceURL != "",
		"hosts", len(p.exact), "wildcards", len(p.suffixes))
}

// ExpectedAuthRelayURL implements relayer.AuthRelayURLResolver.
func (r *Relay) ExpectedAuthRelayURL(relayTag string) (string, bool) {
	return r.authRelay.expectedRelayURL(relayTag)
}

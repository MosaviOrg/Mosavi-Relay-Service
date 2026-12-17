package main

import (
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"
)

func TestAuthRelayPolicy(t *testing.T) {
	const svc = "wss://relay.example.com/v2/ws"
	cases := []struct {
		name, serviceURL, hosts, tag string
		want                         string
		wantOK                       bool
	}{
		// unset NOSTR_RELAY_AUTH_RELAY_HOSTS = previous behaviour: compare with SERVICE_URL
		{"unset, service url", svc, "", "wss://example.io/v2/ws", svc, true},
		{"unset, no service url", "", "", "wss://example.io/v2/ws", "", false},
		// host list
		{"exact host", "", "example.io,sub.example.io", "wss://example.io/v2/ws", "wss://example.io/v2/ws", true},
		{"exact host, case and port", "", "example.io", "WSS://Example.IO:443/v2/ws", "WSS://Example.IO:443/v2/ws", true},
		{"exact host, any path", "", "example.io", "wss://example.io/", "wss://example.io/", true},
		{"ws scheme", "", "relay.internal", "ws://relay.internal:7447", "ws://relay.internal:7447", true},
		{"exact rotating domain", "", "example.men,example.win", "wss://example.men/v2/ws", "wss://example.men/v2/ws", true},
		{"wildcard subdomain", "", "*.example.io", "wss://sub.example.io/v2/ws", "wss://sub.example.io/v2/ws", true},
		{"wildcard deeper subdomain", "", "*.example.io", "wss://a.b.example.io/v2/ws", "wss://a.b.example.io/v2/ws", true},
		// wildcards over a public suffix are rejected: anyone could register under it
		{"wildcard over single-label tld", "", "*.men", "wss://attacker.men/v2/ws", "", false},
		{"wildcard over com", "", "*.com", "wss://attacker.com/v2/ws", "", false},
		{"wildcard over co.jp", "", "*.co.jp", "wss://attacker.co.jp/v2/ws", "", false},
		{"wildcard over private suffix", "", "*.github.io", "wss://attacker.github.io/v2/ws", "", false},
		{"rejected wildcard falls back to service url", svc, "*.win", "wss://attacker.win", svc, true},
		{"wildcard does not match bare domain", "", "*.example.io", "wss://example.io/v2/ws", "", false},
		{"host not on list", "", "example.io", "wss://evil.example.com/v2/ws", "", false},
		{"suffix trick", "", "example.io", "wss://example.io.evil.com/v2/ws", "", false},
		{"userinfo trick", "", "example.io", "wss://example.io@evil.com/v2/ws", "", false},
		{"http scheme refused", "", "example.io", "https://example.io/v2/ws", "", false},
		{"not on list falls back to service url", svc, "example.io", "wss://evil.example.com", svc, true},
		{"malformed entries ignored", "", "wss://example.io, *., example .io", "wss://example.io", "", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			p, _ := newAuthRelayPolicy(c.serviceURL, c.hosts)
			got, ok := p.expectedRelayURL(c.tag)
			if ok != c.wantOK || got != c.want {
				t.Fatalf("expectedRelayURL(%q) = %q,%v want %q,%v", c.tag, got, ok, c.want, c.wantOK)
			}
		})
	}
}

func TestAuthRelayPolicyInvalidCount(t *testing.T) {
	p, invalid := newAuthRelayPolicy("", " example.io ,*.example.io,*.men,*.co.jp,*.com, ,wss://x.com,*.,a..b")
	want := []string{"*.men", "*.co.jp", "*.com", "wss://x.com", "*.", "a..b"}
	if !reflect.DeepEqual(invalid, want) || len(p.exact) != 1 || len(p.suffixes) != 1 {
		t.Fatalf("invalid=%q exact=%v suffixes=%v", invalid, p.exact, p.suffixes)
	}
}

func TestValidWildcardBase(t *testing.T) {
	for base, want := range map[string]bool{
		"example.io": true, "sub.example.io": true, "example.co.jp": true,
		"men": false, "win": false, "com": false, "co.jp": false, "github.io": false,
	} {
		if got := validWildcardBase(base); got != want {
			t.Errorf("validWildcardBase(%q)=%v want %v", base, got, want)
		}
	}
}

func TestRelayExpectedAuthRelayURLFromEnv(t *testing.T) {
	t.Setenv(envAuthRelayHosts, "example.io")
	r := &Relay{}
	r.loadAuthRelayPolicyFromEnv()
	if _, ok := r.ExpectedAuthRelayURL("wss://example.io/v2/ws"); !ok {
		t.Fatal("listed host refused")
	}
	if _, ok := r.ExpectedAuthRelayURL("wss://other.io/v2/ws"); ok {
		t.Fatal("unlisted host accepted with SERVICE_URL unset")
	}
}

func TestReloadHandler(t *testing.T) {
	cases := []struct {
		name, secret, header string
		set                  bool
		wantCode             int
		wantCalls            int
	}{
		{"no header", tSecret, "", false, http.StatusForbidden, 0},
		{"wrong secret", tSecret, "wrong", true, http.StatusForbidden, 0},
		{"empty header", tSecret, "", true, http.StatusForbidden, 0},
		{"correct secret", tSecret, tSecret, true, http.StatusOK, 1},
		{"secret unset, no header", "", "", false, http.StatusForbidden, 0},
		{"secret unset, empty header", "", "", true, http.StatusForbidden, 0},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			calls := 0
			h := reloadHandler(c.secret, func() { calls++ })
			req := httptest.NewRequest(http.MethodGet, "/reload", nil)
			if c.set {
				req.Header.Set(internalSecretHeader, c.header)
			}
			rec := httptest.NewRecorder()
			h(rec, req)
			if rec.Code != c.wantCode || calls != c.wantCalls {
				t.Fatalf("code=%d calls=%d want %d,%d", rec.Code, calls, c.wantCode, c.wantCalls)
			}
			if rec.Code == http.StatusForbidden && rec.Body.String() != "forbidden\n" {
				t.Fatalf("403 body leaks detail: %q", rec.Body.String())
			}
		})
	}
}

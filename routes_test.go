package main

import (
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/MosaviOrg/Mosavi-Eventstore/sqlite3"
	"github.com/MosaviOrg/Mosavi-Relay-Service/relayer/v2"
)

// These tests go through the same wiring as main: a real Relay (SQLite
// backend, policies loaded from the environment by Relay.Init), a real
// relayer.Server and mountRoutes, served over HTTP. A route registered
// without its guard, or a policy that is not consulted on /query, fails here.

const routesTestPubkey = "b3e1c7d9a5f20486ce17ad39f0b85e6d2c4a7190e8d3f5b6a1c09e7d4f2b8a63"

func newRoutesTestServer(t *testing.T, secret string, env map[string]string) *httptest.Server {
	t.Helper()
	for _, k := range []string{
		"NOSTR_RELAY_QUERY_POLICY_MODE", "NOSTR_RELAY_SCOPE_MODE", "NOSTR_RELAY_EXPOSURE_MODE",
		anonModeEnvName, "NOSTR_RELAY_REDIS_ADDR", "NOSTR_RELAY_BLOCKED_PUBKEYS",
	} {
		t.Setenv(k, "")
	}
	for k, v := range env {
		t.Setenv(k, v)
	}
	r := &Relay{
		driverName: "sqlite3",
		sqlite3Storage: &sqlite3.SQLite3Backend{
			DatabaseURL:    filepath.Join(t.TempDir(), "routes.sqlite"),
			QueryLimit:     relayLimitationDocument.MaxLimit,
			QueryTagsLimit: relayLimitationDocument.MaxEventTags,
		},
	}
	server, err := relayer.NewServer(r)
	if err != nil {
		t.Fatal(err)
	}
	r.ready()
	mountRoutes(server, r, secret)
	ts := httptest.NewServer(server)
	t.Cleanup(func() {
		ts.Close()
		if db := r.DB(); db != nil {
			db.Close()
		}
	})
	return ts
}

func doRoute(t *testing.T, ts *httptest.Server, method, path, body string, hdr map[string]string) (int, string) {
	t.Helper()
	var rd io.Reader
	if body != "" {
		rd = strings.NewReader(body)
	}
	req, err := http.NewRequest(method, ts.URL+path, rd)
	if err != nil {
		t.Fatal(err)
	}
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := ts.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

// The operator endpoints require the internal secret; /internal/v1/* is
// mounted only with a secret.
func TestRoutesOperatorEndpointsRequireSecret(t *testing.T) {
	ts := newRoutesTestServer(t, tSecret, nil)
	good := map[string]string{internalSecretHeader: tSecret}
	bad := map[string]string{internalSecretHeader: "not-the-secret"}

	cases := []struct {
		method, path, body string
		okCode             int
	}{
		{http.MethodGet, "/query/config", "", http.StatusOK},
		{http.MethodPost, "/query/config", `{"max_events":7}`, http.StatusNoContent},
		{http.MethodGet, "/info", "", http.StatusOK},
		{http.MethodGet, "/reload", "", http.StatusOK},
	}
	for _, c := range cases {
		t.Run(c.method+" "+c.path, func(t *testing.T) {
			for _, h := range []map[string]string{nil, bad} {
				code, body := doRoute(t, ts, c.method, c.path, c.body, h)
				if code != http.StatusForbidden || body != "forbidden\n" {
					t.Fatalf("without the secret: code=%d body=%q, want 403 forbidden", code, body)
				}
			}
			code, body := doRoute(t, ts, c.method, c.path, c.body, good)
			if code != c.okCode {
				t.Fatalf("with the secret: code=%d body=%q, want %d", code, body, c.okCode)
			}
			if c.path == "/info" {
				var info Info
				if err := json.Unmarshal([]byte(body), &info); err != nil || info.Version != version {
					t.Fatalf("/info body=%q err=%v", body, err)
				}
			}
		})
	}

	// the POST above changed the limits; GET shows the new value
	_, body := doRoute(t, ts, http.MethodGet, "/query/config", "", good)
	var lim relayer.HTTPQueryLimits
	if err := json.Unmarshal([]byte(body), &lim); err != nil || lim.MaxEvents != 7 {
		t.Fatalf("limits after POST: %q (err %v)", body, err)
	}

	// /internal/v1/* is mounted (guarded), not answered by the static files
	if code, _ := doRoute(t, ts, http.MethodPost, "/internal/v1/events", "[]", nil); code != http.StatusForbidden {
		t.Fatalf("/internal/v1/events without the secret: code=%d, want 403", code)
	}
}

// Without a secret every operator endpoint refuses and /internal/v1/* is
// not registered at all.
func TestRoutesWithoutSecret(t *testing.T) {
	ts := newRoutesTestServer(t, "", nil)
	for _, h := range []map[string]string{nil, {internalSecretHeader: ""}} {
		for _, path := range []string{"/query/config", "/info", "/reload"} {
			if code, body := doRoute(t, ts, http.MethodGet, path, "", h); code != http.StatusForbidden {
				t.Fatalf("%s: code=%d body=%q, want 403", path, code, body)
			}
		}
	}
	if code, _ := doRoute(t, ts, http.MethodPost, "/internal/v1/events", "[]", nil); code != http.StatusNotFound {
		t.Fatalf("/internal/v1/events without a configured secret: code=%d, want 404", code)
	}
}

// NOSTR_RELAY_ANON_QUERY_MODE=enforce rejects an anonymous /query on its own,
// with the query policy left at its default (shadow); a request with the
// pubkey header keeps the shadow policy and is served.
func TestRoutesQueryAnonymousEnforce(t *testing.T) {
	foreign := `{"filters":[{"kinds":[1059],"#p":["` + routesTestPubkey + `"]}]}`
	byID := `{"filters":[{"ids":["` + strings.Repeat("0", 64) + `"]}]}`

	decode := func(t *testing.T, body string) relayer.QueryResponse {
		t.Helper()
		var resp relayer.QueryResponse
		if err := json.Unmarshal([]byte(body), &resp); err != nil {
			t.Fatalf("decode %q: %v", body, err)
		}
		return resp
	}

	t.Run("anonymous enforce", func(t *testing.T) {
		ts := newRoutesTestServer(t, tSecret, map[string]string{anonModeEnvName: "enforce"})
		// the client version in the User-Agent changes nothing: an old, a
		// new, a missing and a garbage version get the same decision
		for _, ua := range []string{
			"",
			"Version/1.0.0 Build/1 OS/android AppName/Mosavi",
			"Version/99.0.0 Build/9999 OS/ios AppName/Mosavi",
			"Version/not-a-version Build/x OS/?",
		} {
			_, body := doRoute(t, ts, http.MethodPost, "/query", foreign, map[string]string{"User-Agent": ua})
			if resp := decode(t, body); resp.Code != -1 || resp.Msg != policyReasonScope {
				t.Fatalf("anonymous out-of-scope query (UA %q): %+v, want rejected with %q", ua, resp, policyReasonScope)
			}
		}
		_, body := doRoute(t, ts, http.MethodPost, "/query", byID, nil)
		if resp := decode(t, body); resp.Code != 0 {
			t.Fatalf("anonymous fetch by id: %+v, want served", resp)
		}
		_, body = doRoute(t, ts, http.MethodPost, "/query", foreign, map[string]string{"pubkey": routesTestPubkey})
		if resp := decode(t, body); resp.Code != 0 {
			t.Fatalf("identified query under the shadow policy: %+v, want served", resp)
		}
	})

	t.Run("anonymous shadow (default)", func(t *testing.T) {
		ts := newRoutesTestServer(t, tSecret, nil)
		_, body := doRoute(t, ts, http.MethodPost, "/query", foreign, nil)
		if resp := decode(t, body); resp.Code != 0 {
			t.Fatalf("anonymous query in shadow: %+v, want served", resp)
		}
	})
}

// The listen address default is loopback: the relay trusts the pubkey header
// as sent, so it must not be reachable from other hosts unless configured.
func TestDefaultListenAddrIsLoopback(t *testing.T) {
	host, port, err := net.SplitHostPort(defaultListenAddr)
	if err != nil || port != "7447" {
		t.Fatalf("defaultListenAddr=%q: %v", defaultListenAddr, err)
	}
	if ip := net.ParseIP(host); ip == nil || !ip.IsLoopback() {
		t.Fatalf("defaultListenAddr host %q is not a loopback address", host)
	}
}

package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/MosaviOrg/Mosavi-Relay-Service/relayer/v2"
)

// /query/config reads and changes the HTTP query limits at runtime; it must
// require the internal secret like /reload and /internal/v1/*.
func TestQueryConfigRequiresInternalSecret(t *testing.T) {
	newServer := func(t *testing.T) *relayer.Server {
		t.Helper()
		s, err := relayer.NewServer(&apiFakeRelay{store: &apiFakeStore{}})
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	const body = `{"max_events":1,"request_timeout_secs":1}`

	cases := []struct {
		name, secret, header string
		set                  bool
		method               string
		wantCode             int
		wantChanged          bool
	}{
		{"post, no header", tSecret, "", false, http.MethodPost, http.StatusForbidden, false},
		{"post, wrong secret", tSecret, "wrong", true, http.MethodPost, http.StatusForbidden, false},
		{"post, empty header", tSecret, "", true, http.MethodPost, http.StatusForbidden, false},
		{"get, no header", tSecret, "", false, http.MethodGet, http.StatusForbidden, false},
		{"post, secret unset", "", "", true, http.MethodPost, http.StatusForbidden, false},
		{"get, secret unset", "", "", false, http.MethodGet, http.StatusForbidden, false},
		{"post, correct secret", tSecret, tSecret, true, http.MethodPost, http.StatusNoContent, true},
		{"get, correct secret", tSecret, tSecret, true, http.MethodGet, http.StatusOK, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			s := newServer(t)
			before := s.HTTPQueryLimits()
			h := queryConfigHandler(c.secret, s.HandleHTTPQueryConfig)

			var req *http.Request
			if c.method == http.MethodPost {
				req = httptest.NewRequest(c.method, "/query/config", strings.NewReader(body))
			} else {
				req = httptest.NewRequest(c.method, "/query/config", nil)
			}
			if c.set {
				req.Header.Set(internalSecretHeader, c.header)
			}
			rec := httptest.NewRecorder()
			h(rec, req)

			if rec.Code != c.wantCode {
				t.Fatalf("code = %d, want %d", rec.Code, c.wantCode)
			}
			if rec.Code == http.StatusForbidden && rec.Body.String() != "forbidden\n" {
				t.Fatalf("403 body leaks detail: %q", rec.Body.String())
			}
			after := s.HTTPQueryLimits()
			if changed := after != before; changed != c.wantChanged {
				t.Fatalf("limits changed = %v, want %v (before %+v, after %+v)", changed, c.wantChanged, before, after)
			}
			if c.wantChanged && (after.MaxEvents != 1 || after.RequestTimeoutSecs != 1) {
				t.Fatalf("limits not applied: %+v", after)
			}
			if c.method == http.MethodGet && rec.Code == http.StatusOK {
				var got relayer.HTTPQueryLimits
				if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil || got != before {
					t.Fatalf("GET body = %q (err %v), want %+v", rec.Body.String(), err, before)
				}
			}
		})
	}
}

// An invalid body is a client error and leaves the limits as they were.
func TestQueryConfigInvalidBody(t *testing.T) {
	s, err := relayer.NewServer(&apiFakeRelay{store: &apiFakeStore{}})
	if err != nil {
		t.Fatal(err)
	}
	before := s.HTTPQueryLimits()
	h := queryConfigHandler(tSecret, s.HandleHTTPQueryConfig)
	for _, body := range []string{"not json", `{"max_events":` + strings.Repeat("9", 8<<10) + `}`} {
		req := httptest.NewRequest(http.MethodPost, "/query/config", strings.NewReader(body))
		req.Header.Set(internalSecretHeader, tSecret)
		rec := httptest.NewRecorder()
		h(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("body %.20q: code = %d, want 400", body, rec.Code)
		}
		if after := s.HTTPQueryLimits(); after != before {
			t.Fatalf("limits changed by an invalid body: %+v", after)
		}
	}
}

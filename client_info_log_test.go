package main

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"strings"
	"testing"

	"github.com/MosaviOrg/Mosavi-Relay-Service/relayer/v2"
	"github.com/nbd-wtf/go-nostr"
)

// captureJSONLogs routes slog through the production handler chain
// (traceIDHandler over a JSON handler) into a buffer for the test.
func captureJSONLogs(t *testing.T) *bytes.Buffer {
	t.Helper()
	buf := &bytes.Buffer{}
	prev := slog.Default()
	base := slog.NewJSONHandler(buf, &slog.HandlerOptions{Level: slog.LevelDebug})
	slog.SetDefault(slog.New(traceIDHandler{handler: base}))
	t.Cleanup(func() { slog.SetDefault(prev) })
	return buf
}

func decodeLogLines(t *testing.T, buf *bytes.Buffer) []map[string]any {
	t.Helper()
	var out []map[string]any
	for _, line := range strings.Split(strings.TrimSpace(buf.String()), "\n") {
		if line == "" {
			continue
		}
		m := map[string]any{}
		if err := json.Unmarshal([]byte(line), &m); err != nil {
			t.Fatalf("log line is not JSON: %q: %v", line, err)
		}
		out = append(out, m)
	}
	return out
}

var clientFields = []string{"client_app", "client_ver", "client_build", "client_os"}

func TestInfofContextAddsClientFieldsKeepsMsg(t *testing.T) {
	buf := captureJSONLogs(t)
	ci := relayer.ParseClientUserAgent("Version/1.9.5 Build/179 OS/ios OSVersion/18.4 Device/iPhone15,2 AppName/Mosavi")
	ctx := relayer.WithClientInfo(context.WithValue(context.Background(), traceIDContextKey, "t-1"), ci)

	var r Relay
	r.InfofContext(ctx, "HTTP request with user pubkey: %s%s", "abc123", " trace_id=t-1")

	lines := decodeLogLines(t, buf)
	if len(lines) != 1 {
		t.Fatalf("got %d lines", len(lines))
	}
	l := lines[0]
	if l["msg"] != "HTTP request with user pubkey: abc123 trace_id=t-1" {
		t.Fatalf("msg changed: %q", l["msg"])
	}
	want := map[string]string{"client_app": "Mosavi", "client_ver": "1.9.5", "client_build": "179", "client_os": "ios", "trace_id": "t-1"}
	for k, v := range want {
		if l[k] != v {
			t.Errorf("%s = %v, want %q", k, l[k], v)
		}
	}
	if strings.Contains(buf.String(), "iPhone15,2") || strings.Contains(buf.String(), "OSVersion") {
		t.Fatalf("device / raw UA leaked: %s", buf.String())
	}
}

// The Contributor Insights rules key on $.msg starting with "AcceptReq from [";
// on the HTTP path that line must keep its exact msg and only gain fields.
func TestAcceptReqLogMsgUnchangedWithClientFields(t *testing.T) {
	buf := captureJSONLogs(t)
	r := newTestRelay(policyModeOff, 0, 0)
	pk := strings.Repeat("a", 64)

	httpCtx := relayer.WithClientInfo(policyCtx("http", pk), relayer.ParseClientUserAgent("okhttp/4.12.0"))
	r.AcceptReqWithReason(httpCtx, "", nostr.Filters{{Kinds: []int{1}}}, "")
	// WS requests do not carry client info: the line must stay as before.
	r.AcceptReqWithReason(policyCtx("ws", pk), "sub", nostr.Filters{{Kinds: []int{1}}}, "")

	var accept []map[string]any
	for _, l := range decodeLogLines(t, buf) {
		if msg, _ := l["msg"].(string); strings.HasPrefix(msg, "AcceptReq from [") {
			accept = append(accept, l)
		}
	}
	if len(accept) != 2 {
		t.Fatalf("AcceptReq lines = %d, want 2; logs:\n%s", len(accept), buf.String())
	}
	for _, l := range accept {
		if l["msg"] != "AcceptReq from ["+pk[:4]+"..."+pk[len(pk)-4:]+"]" {
			t.Fatalf("AcceptReq msg changed: %q", l["msg"])
		}
	}
	for _, k := range clientFields {
		if accept[0][k] != relayer.ClientInfoUnknown {
			t.Errorf("http line %s = %v, want unknown", k, accept[0][k])
		}
		if _, ok := accept[1][k]; ok {
			t.Errorf("ws line unexpectedly has %s", k)
		}
	}
}

func TestTraceIDHandlerWithoutClientInfo(t *testing.T) {
	buf := captureJSONLogs(t)
	slog.InfoContext(context.Background(), "plain")
	l := decodeLogLines(t, buf)[0]
	for _, k := range clientFields {
		if _, ok := l[k]; ok {
			t.Errorf("unexpected %s", k)
		}
	}
}

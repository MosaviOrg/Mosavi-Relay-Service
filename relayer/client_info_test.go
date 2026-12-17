package relayer

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

func TestParseClientUserAgent(t *testing.T) {
	u := ClientInfoUnknown
	cases := []struct {
		name string
		ua   string
		want ClientInfo
	}{
		{
			name: "rn client",
			ua:   "Version/1.9.5 Build/179 OS/ios OSVersion/18.4 Device/iPhone15,2 Resolution/1179*2556 Env/98 Language/ja AppName/Mosavi BuildConfig/Release TimeZoneID/Asia/Tokyo TimeZone/UTC+09:00 Environment/prod isForeground/1 Platform/mobile",
			want: ClientInfo{App: "Mosavi", Version: "1.9.5", Build: "179", OS: "ios"},
		},
		{
			name: "legacy android",
			ua:   "Version/1.3.1 Build/38 OS/android OSVersion/33 Device/23124RN87C Resolution/720*1454 Env/98 Language/zh-Hans AppName/Mosavi BuildConfig/Release",
			want: ClientInfo{App: "Mosavi", Version: "1.3.1", Build: "38", OS: "android"},
		},
		{
			name: "legacy ios without AppName",
			ua:   "Version/1.8.0 Build/91 OS/ios OSVersion/18.4 Device/iPhone15,2",
			want: ClientInfo{App: u, Version: "1.8.0", Build: "91", OS: "ios"},
		},
		{
			name: "gateway rewrite of browser UA",
			ua:   "Version/1.0.2 Build/1 OS/web OSVersion/1.0 Device/browser",
			want: ClientInfo{App: u, Version: "1.0.2", Build: "1", OS: "web"},
		},
		{
			name: "device model with spaces does not shift version fields",
			ua:   "Version/1.9.0 Build/120 OS/android OSVersion/34 Device/Pixel 7 Pro AppName/Mosavi",
			want: ClientInfo{App: "Mosavi", Version: "1.9.0", Build: "120", OS: "android"},
		},
		{
			name: "pre-release version",
			ua:   "Version/1.10.0-beta.1+meta Build/1 OS/android",
			want: ClientInfo{App: u, Version: "1.10.0-beta.1+meta", Build: "1", OS: "android"},
		},
		{
			name: "repeated key keeps last value like the gateway",
			ua:   "Version/1.0.0 Build/1 OS/ios Version/1.9.5",
			want: ClientInfo{App: u, Version: "1.9.5", Build: "1", OS: "ios"},
		},
		{
			name: "empty",
			ua:   "",
			want: ClientInfo{App: u, Version: u, Build: u, OS: u},
		},
		{
			name: "whitespace only",
			ua:   "   \t ",
			want: ClientInfo{App: u, Version: u, Build: u, OS: u},
		},
		{
			name: "raw browser UA (Safari has an unrelated Version/)",
			ua:   "Mozilla/5.0 (iPhone; CPU iPhone OS 17_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.1 Mobile/15E148 Safari/604.1",
			want: ClientInfo{App: u, Version: u, Build: u, OS: u},
		},
		{
			name: "generic http client",
			ua:   "okhttp/4.12.0",
			want: ClientInfo{App: u, Version: u, Build: u, OS: u},
		},
		{
			name: "empty values",
			ua:   "Version/ Build/ OS/ AppName/",
			want: ClientInfo{App: u, Version: u, Build: u, OS: u},
		},
		{
			name: "values with forbidden characters",
			ua:   `Version/1.0"} Build/<b> OS/a=b AppName/foo@example.com`,
			want: ClientInfo{App: u, Version: u, Build: u, OS: u},
		},
		{
			name: "later invalid value overrides earlier valid one",
			ua:   "Version/1.0.0 Version/bad\"",
			want: ClientInfo{App: u, Version: u, Build: u, OS: u},
		},
		{
			name: "overlong value",
			ua:   "Version/" + strings.Repeat("1", clientInfoMaxLen+1) + " Build/" + strings.Repeat("2", clientInfoMaxLen),
			want: ClientInfo{App: u, Version: u, Build: strings.Repeat("2", clientInfoMaxLen), OS: u},
		},
		{
			name: "key match is case sensitive",
			ua:   "version/1.0.0 build/2 os/ios appname/x",
			want: ClientInfo{App: u, Version: u, Build: u, OS: u},
		},
		{
			name: "non-ascii value",
			ua:   "Version/１.０ Build/3 OS/ios",
			want: ClientInfo{App: u, Version: u, Build: "3", OS: "ios"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := ParseClientUserAgent(tc.ua); got != tc.want {
				t.Fatalf("ParseClientUserAgent(%q)\n got  %+v\n want %+v", tc.ua, got, tc.want)
			}
		})
	}
}

func TestClientInfoContext(t *testing.T) {
	if _, ok := GetClientInfo(context.Background()); ok {
		t.Fatal("empty context must not report client info")
	}
	//nolint:staticcheck // nil context is handled defensively
	if _, ok := GetClientInfo(nil); ok {
		t.Fatal("nil context must not report client info")
	}
	want := ClientInfo{App: "Mosavi", Version: "1.9.5", Build: "179", OS: "ios"}
	got, ok := GetClientInfo(WithClientInfo(context.Background(), want))
	if !ok || got != want {
		t.Fatalf("got %+v ok=%v, want %+v", got, ok, want)
	}
}

type plainLogger struct{ lines []string }

func (l *plainLogger) Infof(format string, v ...any) {
	l.lines = append(l.lines, fmt.Sprintf(format, v...))
}
func (l *plainLogger) Warningf(format string, v ...any) {
	l.lines = append(l.lines, fmt.Sprintf(format, v...))
}
func (l *plainLogger) Errorf(format string, v ...any) {
	l.lines = append(l.lines, fmt.Sprintf(format, v...))
}

type ctxLogEntry struct {
	msg string
	ctx context.Context
}

type ctxLogger struct {
	plainLogger
	ctxLines []ctxLogEntry
}

func (l *ctxLogger) InfofContext(ctx context.Context, format string, v ...any) {
	l.ctxLines = append(l.ctxLines, ctxLogEntry{msg: fmt.Sprintf(format, v...), ctx: ctx})
}

// A custom printf Logger set on Server.Log still receives the lines (INFO
// and above) as "msg key=value ... trace_id=...", by level; a ContextLogger
// gets the context of INFO lines.
func TestPrintfLoggerAdapter(t *testing.T) {
	l := &ctxLogger{}
	s := &Server{Log: l}
	ctx := context.WithValue(context.Background(), traceIDContextKey, "t-1")
	s.logger().DebugContext(ctx, "dropped", "k", 1)
	s.logger().InfoContext(ctx, "hello", "k", "v")
	s.logger().With("a", 1).WarnContext(ctx, "careful", "n", 2)
	s.logger().ErrorContext(ctx, "broken")
	if len(l.ctxLines) != 1 || l.ctxLines[0].msg != "hello k=v trace_id=t-1" {
		t.Fatalf("ctx lines = %+v", l.ctxLines)
	}
	want := []string{"careful a=1 n=2 trace_id=t-1", "broken trace_id=t-1"}
	if strings.Join(l.lines, "|") != strings.Join(want, "|") {
		t.Fatalf("lines = %q, want %q", l.lines, want)
	}

	p := &plainLogger{}
	(&Server{Log: p}).logger().Info("plain", "x", "y")
	if len(p.lines) != 1 || p.lines[0] != "plain x=y" {
		t.Fatalf("plain lines = %q", p.lines)
	}
}

type capturedRecord struct {
	level slog.Level
	msg   string
	attrs map[string]string
	ctx   context.Context
}

// captureHandler records slog records with their context.
type captureHandler struct {
	mu      *sync.Mutex
	records *[]capturedRecord
}

func newCaptureLogger() (*slog.Logger, func() []capturedRecord) {
	h := captureHandler{mu: &sync.Mutex{}, records: &[]capturedRecord{}}
	return slog.New(h), func() []capturedRecord {
		h.mu.Lock()
		defer h.mu.Unlock()
		return append([]capturedRecord(nil), *h.records...)
	}
}

func (h captureHandler) Enabled(context.Context, slog.Level) bool { return true }
func (h captureHandler) Handle(ctx context.Context, r slog.Record) error {
	rec := capturedRecord{level: r.Level, msg: r.Message, attrs: map[string]string{}, ctx: ctx}
	r.Attrs(func(a slog.Attr) bool {
		rec.attrs[a.Key] = a.Value.String()
		return true
	})
	h.mu.Lock()
	*h.records = append(*h.records, rec)
	h.mu.Unlock()
	return nil
}
func (h captureHandler) WithAttrs([]slog.Attr) slog.Handler { return h }
func (h captureHandler) WithGroup(string) slog.Handler      { return h }

// The HTTP /query lines carry the parsed client info in their context (the
// relay's handler turns it into fields), the masked pubkey, and never the
// raw User-Agent.
func TestHandleHttpReqEntryLogCarriesClientInfo(t *testing.T) {
	cases := []struct {
		name string
		ua   string
		want ClientInfo
	}{
		{"app UA", "Version/1.9.5 Build/179 OS/android OSVersion/34 Device/Pixel AppName/Mosavi", ClientInfo{"Mosavi", "1.9.5", "179", "android"}},
		{"no UA", "", ClientInfo{ClientInfoUnknown, ClientInfoUnknown, ClientInfoUnknown, ClientInfoUnknown}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			lg, records := newCaptureLogger()
			s := &Server{options: &Options{logger: lg}}
			req := httptest.NewRequest(http.MethodPost, "/query", strings.NewReader(`{"filters":[]}`))
			req.Header.Set("pubkey", "abc123")
			req.Header.Set("Trace-Id", "t-1")
			if tc.ua != "" {
				req.Header.Set("User-Agent", tc.ua)
			} else {
				req.Header.Del("User-Agent")
			}
			// nil store: a server fault, answered with an error and logged once at ERROR.
			s.HandleHttpReq(httptest.NewRecorder(), req, nil)

			recs := records()
			if len(recs) != 1 {
				t.Fatalf("log records = %+v, want 1", recs)
			}
			e := recs[0]
			if e.level != slog.LevelError || e.msg != "HTTP query answered with an error" ||
				e.attrs["reason"] != "no store available" || e.attrs["pubkey"] != "****" {
				t.Fatalf("record = %+v", e)
			}
			if traceIDFromContext(e.ctx) != "t-1" {
				t.Fatalf("trace id missing from the context")
			}
			got, ok := GetClientInfo(e.ctx)
			if !ok || got != tc.want {
				t.Fatalf("client info = %+v ok=%v, want %+v", got, ok, tc.want)
			}
			for _, v := range e.attrs {
				if strings.Contains(v, "Device/") || strings.Contains(v, "Pixel") {
					t.Fatalf("raw UA leaked into log: %q", v)
				}
			}
		})
	}
}

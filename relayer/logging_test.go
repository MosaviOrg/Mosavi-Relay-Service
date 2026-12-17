package relayer

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/fasthttp/websocket"
	"github.com/nbd-wtf/go-nostr"
)

func TestErrTextRemovesAddressesAndURLs(t *testing.T) {
	opErr := &net.OpError{Op: "dial", Net: "tcp",
		Addr: &net.TCPAddr{IP: net.ParseIP("192.0.2.10"), Port: 5432}, Err: errors.New("connect: connection refused")}
	urlErr := &url.Error{Op: "Get", URL: "https://user:secret@example.test/x?token=abc", Err: opErr}
	cases := []struct {
		name    string
		err     error
		want    string
		forbids []string
	}{
		{"nil", nil, "", nil},
		{"plain", errors.New("pq: relation does not exist"), "pq: relation does not exist", nil},
		{"net op", fmt.Errorf("query failed: %w", opErr), "query failed: dial: connect: connection refused", []string{"192.0.2.10"}},
		{"url", fmt.Errorf("call: %w", urlErr), "call: Get <url>: dial: connect: connection refused",
			[]string{"secret", "token", "example.test", "192.0.2.10"}},
		{"close", fmt.Errorf("read: %w", &websocket.CloseError{Code: 4000, Text: "client text"}), "read: close 4000", []string{"client text"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := errText(tc.err)
			if got != tc.want {
				t.Fatalf("errText = %q, want %q", got, tc.want)
			}
			for _, f := range tc.forbids {
				if strings.Contains(got, f) {
					t.Fatalf("errText %q contains %q", got, f)
				}
			}
		})
	}
}

func TestLevelHelpers(t *testing.T) {
	if got := ctxErrLevel(fmt.Errorf("waiting for a database slot: %w", context.Canceled), slog.LevelError); got != slog.LevelDebug {
		t.Fatalf("canceled -> %v", got)
	}
	if got := ctxErrLevel(context.DeadlineExceeded, slog.LevelError); got != slog.LevelWarn {
		t.Fatalf("deadline -> %v", got)
	}
	if got := ctxErrLevel(errors.New("db down"), slog.LevelError); got != slog.LevelError {
		t.Fatalf("other -> %v", got)
	}
	for reason, want := range map[string]slog.Level{
		"blocked: you are blocked":     slog.LevelDebug,
		"rate-limited: slow down":      slog.LevelDebug,
		"invalid: bad filter":          slog.LevelDebug,
		"error: failed to save (x)":    slog.LevelError,
		"something without a prefix":   slog.LevelInfo,
		"unknownprefix: other wording": slog.LevelInfo,
	} {
		if got := reasonLevel(reason, slog.LevelInfo); got != want {
			t.Fatalf("reasonLevel(%q) = %v, want %v", reason, got, want)
		}
	}
	ce := clientErrorf("forbidden: requires admin of group %s", "g1")
	wrapped := fmt.Errorf("failed to decrypt: %w", ce)
	if !isClientError(wrapped) || wrapped.Error() != "failed to decrypt: forbidden: requires admin of group g1" {
		t.Fatalf("client error wrap: %v", wrapped)
	}
	if !errors.Is(clientError{errConversationKey}, errConversationKey) {
		t.Fatal("clientError must unwrap")
	}
	if errLevel(wrapped, slog.LevelInfo) != slog.LevelInfo || errLevel(errors.New("db"), slog.LevelInfo) != slog.LevelError {
		t.Fatal("errLevel")
	}
}

func TestLogLimiter(t *testing.T) {
	l := logLimiter{every: time.Minute}
	t0 := time.Unix(1000, 0)
	if ok, n := l.allow(t0); !ok || n != 0 {
		t.Fatalf("first: %v %d", ok, n)
	}
	for i := 0; i < 3; i++ {
		if ok, _ := l.allow(t0.Add(time.Second)); ok {
			t.Fatal("must be suppressed within the interval")
		}
	}
	if ok, n := l.allow(t0.Add(time.Minute)); !ok || n != 3 {
		t.Fatalf("after interval: %v %d, want true 3", ok, n)
	}
}

func TestHTTPErrorWriter(t *testing.T) {
	lg, records := newCaptureLogger()
	el := httpErrorLog(lg)
	el.Printf("http: TLS handshake error from 192.0.2.7:51234: EOF")
	el.Printf("http: panic serving [2001:db8::1]:443: boom\ngoroutine 1 [running]:")
	recs := records()
	if len(recs) != 2 {
		t.Fatalf("records = %+v", recs)
	}
	if recs[0].level != slog.LevelDebug || recs[1].level != slog.LevelError {
		t.Fatalf("levels = %v %v", recs[0].level, recs[1].level)
	}
	for _, r := range recs {
		if strings.Contains(r.attrs["error"], "192.0.2.7") || strings.Contains(r.attrs["error"], "2001:db8") {
			t.Fatalf("address not removed: %q", r.attrs["error"])
		}
	}
	if !strings.Contains(recs[1].attrs["error"], "goroutine 1") {
		t.Fatalf("panic stack lost: %q", recs[1].attrs["error"])
	}
}

func TestRecoverPanicLogsStack(t *testing.T) {
	lg, records := newCaptureLogger()
	prev := pkgLogger.Swap(lg)
	t.Cleanup(func() { pkgLogger.Store(prev) })
	func() {
		defer recoverPanic("test")
		panic("boom")
	}()
	recs := records()
	if len(recs) != 1 || recs[0].level != slog.LevelError || recs[0].attrs["panic"] != "boom" ||
		!strings.Contains(recs[0].attrs["stack"], "TestRecoverPanicLogsStack") {
		t.Fatalf("records = %+v", recs)
	}
}

// panicRelay panics on every message type the server does not know.
type panicRelay struct{ testRelay }

func (r *panicRelay) HandleUnknownType(ws *WebSocket, typ string, request []json.RawMessage) {
	panic("handler bug")
}

// A panic while handling one websocket message is logged at ERROR with the
// stack, closes that connection only, and the server keeps serving.
func TestMessagePanicClosesConnectionAndKeepsServing(t *testing.T) {
	for _, decouple := range []bool{false, true} {
		t.Run(fmt.Sprintf("decouple=%v", decouple), func(t *testing.T) {
			lg, records := newCaptureLogger()
			opts := []Option{WithLogger(lg)}
			if decouple {
				opts = append(opts, WithWSReadDecouple(WSReadDecoupleConfig{Enabled: true, QueueMax: 16, QueueMaxBytes: 1 << 20}))
			}
			s, err := NewServer(&panicRelay{testRelay{store: &fakeStore{}}}, opts...)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { pkgLogger.Store(nil) })
			srv := httptest.NewServer(s)
			t.Cleanup(srv.Close)
			wsURL := "ws" + strings.TrimPrefix(srv.URL, "http")

			c1, _, err := websocket.DefaultDialer.Dial(wsURL, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer c1.Close()
			if err := c1.WriteMessage(websocket.TextMessage, []byte(`["BOOM","x"]`)); err != nil {
				t.Fatal(err)
			}
			c1.SetReadDeadline(time.Now().Add(5 * time.Second))
			if _, _, err := c1.ReadMessage(); err == nil {
				t.Fatal("connection must be closed after the panic")
			}

			// the server still serves other connections
			c2, _, err := websocket.DefaultDialer.Dial(wsURL, nil)
			if err != nil {
				t.Fatalf("server gone after a message panic: %v", err)
			}
			c2.Close()

			found := false
			for _, r := range records() {
				if r.level == slog.LevelError && strings.HasPrefix(r.msg, "panic while handling a websocket message") {
					found = r.attrs["panic"] == "handler bug" && strings.Contains(r.attrs["stack"], "HandleUnknownType")
				}
			}
			if !found {
				t.Fatalf("no ERROR panic record with stack: %+v", records())
			}
			// let the server's connection goroutines finish before the next
			// test changes the package's timing variables
			waitFor(t, 5*time.Second, func() bool { return s.clientCount() == 0 })
		})
	}
}

// /query logs one line per request: a summary at DEBUG when all went well,
// a client error at DEBUG, never ERROR for either.
func TestHTTPQueryLogLevels(t *testing.T) {
	lg, records := newCaptureLogger()
	s, err := NewServer(&testRelay{store: &fakeStore{}}, WithLogger(lg))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pkgLogger.Store(nil) })

	post := func(body string) {
		req := httptest.NewRequest(http.MethodPost, "/query", strings.NewReader(body))
		req.Header.Set("pubkey", nostr.GeneratePrivateKey())
		s.HandleHttpReq(httptest.NewRecorder(), req, &fakeStore{})
	}
	post(`{"filters":[{"kinds":[1],"limit":5}]}`)
	post(`{"filters":`)

	var served, refused []capturedRecord
	for _, r := range records() {
		switch r.msg {
		case "HTTP query served":
			served = append(served, r)
		case "HTTP query answered with an error":
			refused = append(refused, r)
		}
		if r.level >= slog.LevelWarn {
			t.Fatalf("unexpected %v record: %+v", r.level, r)
		}
	}
	if len(served) != 1 || served[0].level != slog.LevelDebug || served[0].attrs["failed_filters"] != "0" {
		t.Fatalf("served = %+v", served)
	}
	if len(refused) != 1 || refused[0].level != slog.LevelDebug {
		t.Fatalf("refused = %+v", refused)
	}
	if p := served[0].attrs["pubkey"]; len(p) != 11 || !strings.Contains(p, "...") {
		t.Fatalf("pubkey not masked: %q", p)
	}
}

// A refused group management event is logged once at INFO, a server fault
// once at ERROR.
func TestLogGroupMgmtErrorLevels(t *testing.T) {
	lg, records := newCaptureLogger()
	s := &Server{options: &Options{logger: lg}}
	evt := &nostr.Event{ID: "e1", Kind: 3046, PubKey: strings.Repeat("ab", 32)}
	s.logGroupMgmtError(context.Background(), evt, fmt.Errorf("x: %w", clientErrorf("forbidden: requires admin of group g")))
	s.logGroupMgmtError(context.Background(), evt, fmt.Errorf("permission check failed: %w", errors.New("conn reset")))
	recs := records()
	if len(recs) != 2 || recs[0].level != slog.LevelInfo || recs[1].level != slog.LevelError {
		t.Fatalf("records = %+v", recs)
	}
	if strings.Contains(recs[0].attrs["pubkey"], strings.Repeat("ab", 32)) {
		t.Fatal("full pubkey logged")
	}
}

package relayer

import (
	"context"
	"errors"
	"fmt"
	"log"
	"log/slog"
	"net"
	"net/url"
	"regexp"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/fasthttp/websocket"
)

// Logging of this package.
//
// Every line goes through a *slog.Logger with a stable message and key/value
// fields. The logger is, in this order: the one given with WithLogger; an
// adapter to a custom Server.Log (printf Logger, INFO and above only); or
// slog.Default(). Package-level code (subscriptions and fan-out, which have
// no Server) uses the logger of the last server created with WithLogger,
// otherwise slog.Default().
//
// Levels: per-request / per-message / per-member lines are DEBUG; client
// errors (validation, refusals, disconnects) are DEBUG or INFO; server faults
// are ERROR, logged once where they are handled. Never logged: full pubkeys
// (logmask), client IPs, keys, signatures, event content, bodies.

// WithLogger sets the structured logger of the server (and of the
// package-level subscription and fan-out code).
func WithLogger(l *slog.Logger) Option {
	return func(o *Options) {
		o.logger = l
	}
}

var pkgLogger atomic.Pointer[slog.Logger]

// packageLogger is the logger of code that has no Server.
func packageLogger() *slog.Logger {
	if l := pkgLogger.Load(); l != nil {
		return l
	}
	return slog.Default()
}

// logger returns the structured logger of s.
func (s *Server) logger() *slog.Logger {
	if s == nil {
		return packageLogger()
	}
	if s.options != nil && s.options.logger != nil {
		return s.options.logger
	}
	if s.Log != nil {
		if _, isDefault := s.Log.(stdLogger); !isDefault {
			return slog.New(printfHandler{l: s.Log})
		}
	}
	return packageLogger()
}

// printfHandler writes slog records to a printf-style [Logger] (kept for
// library users that set Server.Log). DEBUG records are dropped; the trace
// ids of the context are appended like before.
type printfHandler struct {
	l      Logger
	attrs  []slog.Attr
	prefix string
}

func (h printfHandler) Enabled(_ context.Context, lvl slog.Level) bool {
	return lvl >= slog.LevelInfo
}

func (h printfHandler) Handle(ctx context.Context, r slog.Record) error {
	var b strings.Builder
	b.WriteString(r.Message)
	write := func(a slog.Attr) bool {
		if a.Equal(slog.Attr{}) {
			return true
		}
		b.WriteString(" ")
		b.WriteString(h.prefix)
		b.WriteString(a.Key)
		b.WriteString("=")
		b.WriteString(a.Value.String())
		return true
	}
	for _, a := range h.attrs {
		write(a)
	}
	r.Attrs(write)
	b.WriteString(traceSuffix(ctx))
	msg := b.String()
	switch {
	case r.Level >= slog.LevelError:
		h.l.Errorf("%s", msg)
	case r.Level >= slog.LevelWarn:
		h.l.Warningf("%s", msg)
	default:
		if cl, ok := h.l.(ContextLogger); ok && ctx != nil {
			cl.InfofContext(ctx, "%s", msg)
		} else {
			h.l.Infof("%s", msg)
		}
	}
	return nil
}

func (h printfHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	out := h
	out.attrs = make([]slog.Attr, 0, len(h.attrs)+len(attrs))
	out.attrs = append(out.attrs, h.attrs...)
	for _, a := range attrs {
		a.Key = h.prefix + a.Key
		out.attrs = append(out.attrs, a)
	}
	return out
}

func (h printfHandler) WithGroup(name string) slog.Handler {
	if name == "" {
		return h
	}
	out := h
	out.prefix = h.prefix + name + "."
	return out
}

// errText is the log form of an error: the address of a *net.OpError and the
// URL of a *url.Error (which can carry credentials or a query string) are
// removed, a websocket close error is reduced to its code (the close reason
// is client text). The rest of the message is kept.
func errText(err error) string {
	if err == nil {
		return ""
	}
	s := err.Error()
	var ce *websocket.CloseError
	if errors.As(err, &ce) {
		s = strings.ReplaceAll(s, ce.Error(), "close "+strconv.Itoa(ce.Code))
	}
	var ue *url.Error
	if errors.As(err, &ue) {
		inner := ""
		if ue.Err != nil {
			inner = ": " + errText(ue.Err)
		}
		s = strings.ReplaceAll(s, ue.Error(), ue.Op+" <url>"+inner)
	}
	var ne *net.OpError
	if errors.As(err, &ne) {
		inner := ""
		if ne.Err != nil {
			inner = ": " + ne.Err.Error()
		}
		s = strings.ReplaceAll(s, ne.Error(), ne.Op+inner)
	}
	return scrubText(s)
}

// Patterns removed from error text by scrubText: the user:password@ part of
// URLs, keyword/value DSN pairs that name a host, user, database or secret,
// and IP addresses (with an optional port).
var (
	urlUserinfoRe = regexp.MustCompile(`([a-zA-Z][a-zA-Z0-9+.-]*://)[^/@\s]*@`)
	dsnPairRe     = regexp.MustCompile(`(?i)\b(user|password|passfile|sslpassword|host|hostaddr|dbname)=('[^']*'|"[^"]*"|[^\s'"]+)`)
	ipv6Re        = regexp.MustCompile(`\[[0-9a-fA-F:.%]+\](:\d+)?`)
	ipv4Re        = regexp.MustCompile(`\b\d{1,3}(\.\d{1,3}){3}(:\d+)?\b`)
)

// scrubText removes credentials, connection parameters and addresses from
// the text of a driver error (database, Redis, HTTP).
func scrubText(s string) string {
	s = urlUserinfoRe.ReplaceAllString(s, "$1")
	s = dsnPairRe.ReplaceAllString(s, "$1=<redacted>")
	s = ipv6Re.ReplaceAllString(s, "<addr>")
	s = ipv4Re.ReplaceAllString(s, "<addr>")
	return s
}

// ctxErrLevel is the level of an error caused by a context: the client went
// away (Canceled) is DEBUG, a timeout is WARN; anything else is def.
func ctxErrLevel(err error, def slog.Level) slog.Level {
	switch {
	case errors.Is(err, context.Canceled):
		return slog.LevelDebug
	case errors.Is(err, context.DeadlineExceeded):
		return slog.LevelWarn
	}
	return def
}

// reasonLevel is the level of a refusal sent to a client, chosen from its
// NIP-01 machine-readable prefix: client-side classes ("invalid:",
// "blocked:", "rate-limited:", ...) are DEBUG, "error:" (a server fault) is
// ERROR, anything else is def.
func reasonLevel(reason string, def slog.Level) slog.Level {
	prefix, _, ok := strings.Cut(reason, ":")
	if !ok {
		return def
	}
	switch prefix {
	case "invalid", "blocked", "rate-limited", "restricted", "pow", "duplicate", "auth-required":
		return slog.LevelDebug
	case "error":
		return slog.LevelError
	}
	return def
}

// clientError marks an error caused by the client's input (validation,
// permission refusal, undecryptable or malformed content): the place that
// handles it logs it at INFO or DEBUG, never at ERROR. Its text is the text
// of the wrapped error.
type clientError struct{ err error }

func (e clientError) Error() string { return e.err.Error() }
func (e clientError) Unwrap() error { return e.err }

// clientErrorf is fmt.Errorf for client errors.
func clientErrorf(format string, args ...any) error {
	return clientError{err: fmt.Errorf(format, args...)}
}

// isClientError reports whether err (or an error it wraps) is a client error.
func isClientError(err error) bool {
	var ce clientError
	return errors.As(err, &ce)
}

// errLevel is the level of an error handled at the top of a request: client
// errors at clientLevel, everything else at ERROR.
func errLevel(err error, clientLevel slog.Level) slog.Level {
	if isClientError(err) {
		return clientLevel
	}
	return slog.LevelError
}

// slowQueryThreshold: a REQ or HTTP /query that takes longer is logged at
// INFO instead of DEBUG.
const slowQueryThreshold = 3 * time.Second

// Rate limits of WARN / ERROR lines that repeat during a database outage.
var (
	reqTimeoutLimiter = logLimiter{every: 10 * time.Second}
	storeWarnLimiter  = logLimiter{every: 10 * time.Second}
	storeErrLimiter   = logLimiter{every: 5 * time.Second}
	storeWriteLimiter = logLimiter{every: 5 * time.Second}
)

// logStoreError logs a failed store query once, where it is handled: the
// client went away (or the request was cut on purpose) is DEBUG, a timeout
// or no free database slot in time is WARN, any other error is ERROR. WARN
// and ERROR lines are rate-limited and carry the number suppressed.
func (s *Server) logStoreError(ctx context.Context, msg string, err error, attrs ...any) {
	level := ctxErrLevel(err, slog.LevelError)
	switch level {
	case slog.LevelWarn:
		ok, suppressed := storeWarnLimiter.allow(time.Now())
		if !ok {
			return
		}
		attrs = append(attrs, "suppressed", suppressed)
	case slog.LevelError:
		ok, suppressed := storeErrLimiter.allow(time.Now())
		if !ok {
			return
		}
		attrs = append(attrs, "suppressed", suppressed)
	}
	attrs = append(attrs, "path", GetQueryPath(ctx), "error", errText(err))
	s.logger().Log(ctx, level, msg, attrs...)
}

// logStoreFault logs a failed write of the store at ERROR (rate-limited
// during an outage; the error text is sanitised). Code without a Server uses it.
func logStoreFault(ctx context.Context, msg string, err error, attrs ...any) {
	ok, suppressed := storeWriteLimiter.allow(time.Now())
	if !ok {
		return
	}
	attrs = append(attrs, "suppressed", suppressed, "error", errText(err))
	packageLogger().ErrorContext(ctx, msg, attrs...)
}

// logReqDropped notes a REQ dropped because its connection is closing
// (counted in metricReqDroppedOnClosed).
func logReqDropped(ctx context.Context, lg *slog.Logger, ws *WebSocket, id string, closing bool) {
	reason := "conn-not-in-clients"
	if closing {
		reason = "closing"
	}
	lg.DebugContext(ctx, "REQ dropped: connection closing", "ws", fmt.Sprintf("%p", ws), "sub_id", id, "reason", reason)
}

// logMarkClosing is the diagnostic trace (NOSTR_RESOURCE_MONITOR_LOG) of a
// connection marked as closing.
func logMarkClosing(ctx context.Context, ws *WebSocket, reason string, err error) {
	conn := "nil"
	if ws != nil && ws.conn != nil {
		conn = fmt.Sprintf("%p", ws.conn)
	}
	packageLogger().DebugContext(ctx, "ws marked closing", "ws", fmt.Sprintf("%p", ws), "conn", conn,
		"reason", reason, "error", connErrText(err))
}

// logUnexpectedClose notes a read error that is not one of the ordinary
// close codes (1001, 1005, 1006). The close reason text is client text:
// only the code is logged. It is client behaviour, so DEBUG.
func logUnexpectedClose(ctx context.Context, lg *slog.Logger, ws *WebSocket, err error) {
	if !websocket.IsUnexpectedCloseError(err,
		websocket.CloseGoingAway,        // 1001
		websocket.CloseNoStatusReceived, // 1005
		websocket.CloseAbnormalClosure,  // 1006
	) {
		return
	}
	closeCode := 0
	if ce, ok := err.(*websocket.CloseError); ok {
		closeCode = ce.Code
	}
	lg.DebugContext(ctx, "ws closed with an unexpected close code", "ws", fmt.Sprintf("%p", ws), "code", closeCode)
}

// logLimiter lets one line through per interval and counts the rest.
type logLimiter struct {
	every time.Duration

	mu         sync.Mutex
	last       time.Time
	suppressed int64
}

// allow reports whether a line may be written now; suppressed is the number
// of lines dropped since the last one written.
func (l *logLimiter) allow(now time.Time) (ok bool, suppressed int64) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if !l.last.IsZero() && now.Sub(l.last) < l.every {
		l.suppressed++
		return false, 0
	}
	l.last = now
	suppressed, l.suppressed = l.suppressed, 0
	return true, suppressed
}

// recoverMessagePanic is deferred in every goroutine that handles a client
// message: a panic is logged at ERROR with the stack and the connection is
// closed (its state may be inconsistent); the process keeps running.
func (s *Server) recoverMessagePanic(ctx context.Context, ws *WebSocket) {
	v := recover()
	if v == nil {
		return
	}
	s.logger().ErrorContext(ctx, "panic while handling a websocket message; closing the connection",
		"ws", fmt.Sprintf("%p", ws), "panic", fmt.Sprint(v), "stack", string(debug.Stack()))
	if ws == nil || ws.conn == nil {
		return
	}
	listenersMutex.Lock()
	closingWS[ws] = struct{}{}
	listenersMutex.Unlock()
	ws.conn.Close()
}

// recoverPanic is deferred in background goroutines of the package: a panic
// is logged at ERROR with the stack and the goroutine's current unit of work
// is abandoned.
func recoverPanic(where string) {
	v := recover()
	if v == nil {
		return
	}
	packageLogger().Error("panic recovered", "where", where, "panic", fmt.Sprint(v), "stack", string(debug.Stack()))
}

// httpErrorLog returns the ErrorLog of the HTTP server: net/http writes
// handler panics (with the stack), accept errors and TLS handshake errors
// there. Peer addresses are removed; client noise (TLS handshake errors) is
// DEBUG, the rest ERROR.
func httpErrorLog(l *slog.Logger) *log.Logger {
	return log.New(httpErrorWriter{l: l}, "", 0)
}

type httpErrorWriter struct{ l *slog.Logger }

func (w httpErrorWriter) Write(p []byte) (int, error) {
	msg := scrubText(strings.TrimSpace(string(p)))
	level := slog.LevelError
	if strings.Contains(msg, "TLS handshake error") {
		level = slog.LevelDebug
	}
	w.l.Log(context.Background(), level, "http server error", "error", msg)
	return len(p), nil
}

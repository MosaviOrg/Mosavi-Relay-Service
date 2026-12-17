package main

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/nbd-wtf/go-nostr"
)

// resetLogLimiters clears the rate limits shared by the package so a test
// sees its own first line (called by captureLogs).
func resetLogLimiters() {
	for _, l := range []*logLimiter{&scopeWaitWarnLimiter, &exposureLookupWarnLimiter, &sendPermUnavailableLimiter,
		&sendPermRejectedLimiter, &fanoutBadMessageLimiter, &pubFailStreak.limiter, &xaddFailStreak.limiter} {
		l.mu.Lock()
		l.last, l.suppressed = time.Time{}, 0
		l.mu.Unlock()
	}
	refusalLogLimiter.mu.Lock()
	refusalLogLimiter.keys = nil
	refusalLogLimiter.mu.Unlock()
	pubFailStreak.succeed()
	xaddFailStreak.succeed()
}

func TestParseLogLevel(t *testing.T) {
	for in, want := range map[string]slog.Level{"": slog.LevelInfo, "info": slog.LevelInfo, " DEBUG ": slog.LevelDebug,
		"warn": slog.LevelWarn, "warning": slog.LevelWarn, "Error": slog.LevelError} {
		got, err := parseLogLevel(in)
		if err != nil || got != want {
			t.Fatalf("parseLogLevel(%q) = %v, %v; want %v", in, got, err, want)
		}
	}
	if got, err := parseLogLevel("verbose"); err == nil || got != slog.LevelInfo {
		t.Fatalf("invalid value: %v %v", got, err)
	}
	prev := logLevel.Level()
	t.Cleanup(func() { logLevel.Set(prev) })
	applyLogLevel("debug")
	if logLevel.Level() != slog.LevelDebug {
		t.Fatal("LOG_LEVEL=debug not applied")
	}
	applyLogLevel("nonsense")
	if logLevel.Level() != slog.LevelInfo {
		t.Fatal("an invalid LOG_LEVEL must fall back to info")
	}
}

func TestErrTextScrubsDriverErrors(t *testing.T) {
	opErr := &net.OpError{Op: "dial", Net: "tcp", Addr: &net.TCPAddr{IP: net.ParseIP("10.1.2.3"), Port: 6379},
		Err: errors.New("i/o timeout")}
	cases := []struct {
		err     error
		want    string
		forbids []string
	}{
		{fmt.Errorf("redis: %w", opErr), "redis: dial: i/o timeout", []string{"10.1.2.3"}},
		{fmt.Errorf("check: %w", &url.Error{Op: "Post", URL: "https://svc:pw@channel.internal/v1/x?token=t", Err: opErr}),
			"check: Post <url>: dial: i/o timeout", []string{"pw", "token", "channel.internal", "10.1.2.3"}},
		{errors.New(`pq: connection to postgres://relay:p%40ss@db.example:5432/nostr failed`),
			"pq: connection to postgres://db.example:5432/nostr failed", []string{"relay:", "p%40ss"}},
		{errors.New(`cannot connect: host=10.0.0.9 user=relay password='a b' dbname=nostr sslmode=require`),
			"cannot connect: host=<redacted> user=<redacted> password=<redacted> dbname=<redacted> sslmode=require",
			[]string{"10.0.0.9", "relay", "a b", "nostr"}},
		{errors.New("dial tcp [2001:db8::5]:5432: refused"), "dial tcp <addr>: refused", []string{"2001:db8"}},
		{nil, "", nil},
	}
	for _, tc := range cases {
		got := errText(tc.err)
		if got != tc.want {
			t.Fatalf("errText(%v) = %q, want %q", tc.err, got, tc.want)
		}
		for _, f := range tc.forbids {
			if strings.Contains(got, f) {
				t.Fatalf("errText %q contains %q", got, f)
			}
		}
	}
	if ctxErrLevel(context.Canceled, slog.LevelError) != slog.LevelDebug ||
		ctxErrLevel(fmt.Errorf("q: %w", context.DeadlineExceeded), slog.LevelError) != slog.LevelWarn ||
		ctxErrLevel(errors.New("x"), slog.LevelError) != slog.LevelError {
		t.Fatal("ctxErrLevel")
	}
}

func TestLogLimiters(t *testing.T) {
	t0 := time.Unix(5000, 0)
	l := logLimiter{every: 30 * time.Second}
	if ok, _ := l.allow(t0); !ok {
		t.Fatal("first line must pass")
	}
	l.allow(t0.Add(time.Second))
	l.allow(t0.Add(2 * time.Second))
	if ok, n := l.allow(t0.Add(30 * time.Second)); !ok || n != 2 {
		t.Fatalf("after interval: %v %d", ok, n)
	}

	k := keyedLogLimiter{every: time.Minute, maxKeys: 2}
	if ok, _ := k.allow("a", t0); !ok {
		t.Fatal("a first")
	}
	if ok, _ := k.allow("a", t0.Add(time.Second)); ok {
		t.Fatal("a again within the minute")
	}
	if ok, _ := k.allow("b", t0.Add(time.Second)); !ok {
		t.Fatal("b is its own key")
	}
	// the map is full: it starts over, so a key is never stuck
	if ok, _ := k.allow("c", t0.Add(2*time.Second)); !ok {
		t.Fatal("c after reset")
	}
	if ok, n := k.allow("c", t0.Add(2*time.Minute)); !ok || n != 0 {
		t.Fatalf("c later: %v %d", ok, n)
	}

	f := failStreak{limiter: logLimiter{every: 30 * time.Second}, escalateAfter: 5 * time.Minute}
	if ok, level, _, _ := f.fail(t0); !ok || level != slog.LevelWarn {
		t.Fatalf("first failure: %v %v", ok, level)
	}
	if ok, _, _, _ := f.fail(t0.Add(time.Second)); ok {
		t.Fatal("rate-limited")
	}
	if ok, level, n, runFor := f.fail(t0.Add(6 * time.Minute)); !ok || level != slog.LevelError || n != 1 || runFor != 6*time.Minute {
		t.Fatalf("persisting failure: %v %v %d %v", ok, level, n, runFor)
	}
	f.succeed()
	if _, level, _, _ := f.fail(t0.Add(7 * time.Minute)); level != slog.LevelWarn {
		t.Fatal("a new run starts at WARN")
	}
}

func TestEventCountsFlush(t *testing.T) {
	logs := captureLogs(t)
	c := &eventCounts{msg: "test_stats", warnAt: 3, warnKey: func(k string) bool { return strings.HasPrefix(k, "reject") }}
	c.flush(time.Minute) // nothing counted: nothing written
	if logs.String() != "" {
		t.Fatalf("empty flush wrote: %s", logs.String())
	}
	c.add("shadow.x")
	c.add("shadow.x")
	c.add("reject.y")
	c.flush(time.Minute)
	out := logs.String()
	if !strings.Contains(out, "level=INFO") || !strings.Contains(out, "shadow.x=2") || !strings.Contains(out, "reject.y=1") ||
		!strings.Contains(out, "interval_s=60") {
		t.Fatalf("stats line: %s", out)
	}
	for i := 0; i < 3; i++ {
		c.add("reject.y")
	}
	c.flush(time.Minute)
	if !strings.Contains(logs.String(), "level=WARN") {
		t.Fatalf("threshold must make the line WARN: %s", logs.String())
	}
}

// A refusal is INFO once a minute per key and DEBUG otherwise, and always
// counted.
func TestLogRefusal(t *testing.T) {
	logs := captureLogs(t)
	policyStats.flush(time.Minute) // drop counts of other tests
	logs.mu.Lock()
	logs.b.Reset()
	logs.mu.Unlock()
	for i := 0; i < 3; i++ {
		logRefusal(context.Background(), "query_policy.reject.blocklist", "blocklist/req/abcd...wxyz", "query_policy", "action", "reject")
	}
	out := logs.String()
	if strings.Count(out, "level=INFO") != 1 || strings.Count(out, "level=DEBUG") != 2 {
		t.Fatalf("levels: %s", out)
	}
	policyStats.flush(time.Minute)
	if !strings.Contains(logs.String(), "query_policy.reject.blocklist=3") {
		t.Fatalf("not counted: %s", logs.String())
	}
}

func TestFatalLogsErrorAndExits(t *testing.T) {
	logs := captureLogs(t)
	code := -1
	prev := exit
	exit = func(c int) { code = c }
	t.Cleanup(func() { exit = prev })
	fatal("create table failed", "table", "blocklist", "error", errText(errors.New("dial tcp 10.0.0.1:5432: refused")))
	out := logs.String()
	if code != 1 || !strings.Contains(out, "level=ERROR") || !strings.Contains(out, "create table failed") ||
		strings.Contains(out, "10.0.0.1") {
		t.Fatalf("code=%d log=%s", code, out)
	}
}

func TestRecoverAndLog(t *testing.T) {
	logs := captureLogs(t)
	func() {
		defer recoverAndLog("redis pubsub receive")
		var m map[string]int
		m["x"] = 1 // nil map write panics
	}()
	out := logs.String()
	if !strings.Contains(out, "level=ERROR") || !strings.Contains(out, "panic recovered") ||
		!strings.Contains(out, "where=\"redis pubsub receive\"") || !strings.Contains(out, "TestRecoverAndLog") {
		t.Fatalf("panic log: %s", out)
	}
}

// The usage text (printed for -h and for any bad flag) never shows the
// values of DATABASE_URL, RO_DATABASE_URL or BOT_PRIVATE_KEY; the values are
// still taken from the environment, and a flag still wins over it.
func TestParseCLISecretsNotInUsage(t *testing.T) {
	const dsn = "postgres://relay:Sup3r-secret" + "@db.internal/nostr" // split for the secret scanner
	const roDSN = "postgres://reader:R3ad-secret" + "@replica.internal/nostr"
	botKey := nostr.GeneratePrivateKey() // generated per run: no key-shaped literal in the source
	env := map[string]string{"DATABASE_URL": dsn, "RO_DATABASE_URL": roDSN, "BOT_PRIVATE_KEY": botKey, "DRIVER": "postgresql"}
	getenv := func(k string) string { return env[k] }

	for _, args := range [][]string{{"-h"}, {"-no-such-flag"}, {"-addr"}} {
		fs := flag.NewFlagSet("relay", flag.ContinueOnError)
		var usage bytes.Buffer
		fs.SetOutput(&usage)
		if _, err := parseCLI(fs, args, getenv); err == nil {
			t.Fatalf("%v: expected a parse error", args)
		}
		for _, secret := range []string{"Sup3r-secret", "R3ad-secret", botKey, "db.internal", "replica.internal"} {
			if strings.Contains(usage.String(), secret) {
				t.Fatalf("%v: usage output contains %q:\n%s", args, secret, usage.String())
			}
		}
		if !strings.Contains(usage.String(), "-database") {
			t.Fatalf("%v: usage not printed:\n%s", args, usage.String())
		}
	}

	c, err := parseCLI(flag.NewFlagSet("relay", flag.ContinueOnError), nil, getenv)
	if err != nil || c.databaseURL != dsn || c.roDatabaseURL != roDSN || c.botPrivateKey != botKey || c.addr != defaultListenAddr {
		t.Fatalf("env values not applied: %+v %v", c, err)
	}
	c, err = parseCLI(flag.NewFlagSet("relay", flag.ContinueOnError),
		[]string{"-database", "flag.sqlite", "-bot-private-key", "", "-group-mgmt-schema", "api"}, getenv)
	if err != nil || c.databaseURL != "flag.sqlite" || c.botPrivateKey != "" || c.roDatabaseURL != roDSN || c.groupSchema != "api" {
		t.Fatalf("flags must win over the environment: %+v %v", c, err)
	}
	c, _ = parseCLI(flag.NewFlagSet("relay", flag.ContinueOnError), nil, func(string) string { return "" })
	if c.databaseURL != "nostr-relay.sqlite" || c.driver != "postgresql" || c.groupSchema != "moss_api" || c.botPrivateKey != "" {
		t.Fatalf("built-in defaults: %+v", c)
	}
	env2 := map[string]string{"RELAY_GROUP_SCHEMA": "legacy"}
	c, _ = parseCLI(flag.NewFlagSet("relay", flag.ContinueOnError), nil, func(k string) string { return env2[k] })
	if c.groupSchema != "legacy" {
		t.Fatalf("RELAY_GROUP_SCHEMA fallback: %q", c.groupSchema)
	}
}

func TestDSNSummary(t *testing.T) {
	for in, want := range map[string]string{
		"": "",
		"postgres://relay:pw-1@db.example:5432/nostr?sslmode=require": "postgres:///nostr",
		"nostr-relay.sqlite":                        "nostr-relay.sqlite",
		"host=db user=u password=secretpw dbname=x": "(unparsable)",
		"https://search.example:9200":               "https:///",
	} {
		if got := dsnSummary(in); got != want {
			t.Fatalf("dsnSummary(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestFanoutSnapshotLevels(t *testing.T) {
	logs := captureLogs(t)
	var m fanoutMetrics
	if _, written := m.logSnapshot(); written {
		t.Fatal("an idle period must not be logged")
	}
	m.PubOK.Add(3)
	m.RecvTotal.Add(2)
	if level, written := m.logSnapshot(); !written || level != slog.LevelInfo {
		t.Fatalf("healthy period: %v %v", level, written)
	}
	m.PubFail.Add(1)
	if level, written := m.logSnapshot(); !written || level != slog.LevelWarn {
		t.Fatalf("failing period: %v %v", level, written)
	}
	m.DropQueueFull.Add(1)
	if level, _ := m.logSnapshot(); level != slog.LevelWarn {
		t.Fatal("drops must be WARN")
	}
	if !strings.Contains(logs.String(), "drop_queue_full=1") {
		t.Fatalf("snapshot: %s", logs.String())
	}
}

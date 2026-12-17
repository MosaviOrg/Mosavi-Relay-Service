package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nbd-wtf/go-nostr"
)

func envOf(m map[string]string) func(string) string {
	return func(k string) string { return m[k] }
}

func TestParseSendPermConfig(t *testing.T) {
	cases := []struct {
		name      string
		env       map[string]string
		mode      sendPermMode
		timeout   time.Duration
		allow     bool
		wantWarns int
	}{
		// Cases that end up enabled list an exempt key (envSendPermExempt: "aa") so that only the warning under test is counted.
		{"unset, no url = off with warning", nil, sendPermOff, time.Second, false, 1},
		{"unset + url = enforce", map[string]string{envSendPermURL: "http://cs", envSendPermExempt: "aa"}, sendPermEnforce, time.Second, false, 0},
		{"unset + url + allow on error", map[string]string{envSendPermURL: "http://cs", envSendPermOnError: "allow", envSendPermExempt: "aa"}, sendPermEnforce, time.Second, true, 0},
		{"off explicit warns", map[string]string{envSendPermMode: "off", envSendPermURL: "http://cs"}, sendPermOff, time.Second, false, 1},
		{"shadow", map[string]string{envSendPermMode: "shadow", envSendPermURL: "http://cs", envSendPermExempt: "aa"}, sendPermShadow, time.Second, false, 0},
		{"enforce defaults to deny on error", map[string]string{envSendPermMode: "enforce", envSendPermURL: "http://cs", envSendPermExempt: "aa"}, sendPermEnforce, time.Second, false, 0},
		{"enforce + options", map[string]string{envSendPermMode: "ENFORCE", envSendPermURL: "http://cs/", envSendPermTimeout: "500ms", envSendPermOnError: "allow", envSendPermExempt: "aa"}, sendPermEnforce, 500 * time.Millisecond, true, 0},
		{"enforce without url = off", map[string]string{envSendPermMode: "enforce"}, sendPermOff, time.Second, false, 1},
		// A typo must not turn the check off (fail-open): an unknown mode is treated as unset.
		{"unknown mode + url = enforce", map[string]string{envSendPermMode: "on", envSendPermURL: "http://cs", envSendPermExempt: "aa"}, sendPermEnforce, time.Second, false, 1},
		{"unknown mode, no url = off", map[string]string{envSendPermMode: "enfroce"}, sendPermOff, time.Second, false, 2},
		{"bad timeout = default", map[string]string{envSendPermMode: "enforce", envSendPermURL: "http://cs", envSendPermTimeout: "-1s", envSendPermExempt: "aa"}, sendPermEnforce, time.Second, false, 1},
		{"bad on_error = deny", map[string]string{envSendPermMode: "enforce", envSendPermURL: "http://cs", envSendPermOnError: "drop", envSendPermExempt: "aa"}, sendPermEnforce, time.Second, false, 1},
		// Enabled without any exempt key: the channel service's own notices would be refused.
		{"enabled, no exempt keys warns", map[string]string{envSendPermURL: "http://cs"}, sendPermEnforce, time.Second, false, 1},
		{"service pubkeys count as exempt", map[string]string{envSendPermURL: "http://cs", envServicePubkeys: "bb"}, sendPermEnforce, time.Second, false, 0},
		{"off without exempt keys: only the off warning", map[string]string{envSendPermMode: "off"}, sendPermOff, time.Second, false, 1},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			cfg, warns := parseSendPermConfig(envOf(c.env))
			if cfg.mode != c.mode || cfg.timeout != c.timeout || cfg.allowOnFail != c.allow || len(warns) != c.wantWarns {
				t.Fatalf("cfg=%+v warns=%v", cfg, warns)
			}
			if c.mode != sendPermOff && cfg.baseURL != "http://cs" {
				t.Errorf("baseURL = %q", cfg.baseURL)
			}
			if (newChannelSendPerm(cfg) == nil) != (c.mode == sendPermOff) {
				t.Errorf("newChannelSendPerm nil-ness does not match mode %s", c.mode)
			}
		})
	}
}

func TestParseSendPermExempt(t *testing.T) {
	cfg, _ := parseSendPermConfig(envOf(map[string]string{
		envServicePubkeys: " AA , bb", envSendPermExempt: "cc,",
	}))
	for _, k := range []string{"aa", "bb", "cc"} {
		if _, ok := cfg.exempt[k]; !ok {
			t.Errorf("exempt missing %q: %v", k, cfg.exempt)
		}
	}
	if len(cfg.exempt) != 3 {
		t.Errorf("exempt = %v", cfg.exempt)
	}
}

// The bot key is exempt as well (group management events are signed with it).
func TestLoadChannelSendPermExemptsBotKey(t *testing.T) {
	t.Setenv(envSendPermMode, "enforce")
	t.Setenv(envSendPermURL, "http://127.0.0.1:1")
	sk := nostr.GeneratePrivateKey()
	pk, _ := nostr.GetPublicKey(sk)
	r := &Relay{botPrivateKey: sk}
	r.loadChannelSendPermFromEnv()
	if r.sendPerm == nil {
		t.Fatal("enforce mode: sendPerm is nil")
	}
	if _, ok := r.sendPerm.exempt[pk]; !ok {
		t.Errorf("bot pubkey not exempt: %v", r.sendPerm.exempt)
	}
}

// Off (the default) answers allow without looking at the event at all.
func TestCheckEventPermissionOff(t *testing.T) {
	r := &Relay{}
	ev := &nostr.Event{Kind: 4001, PubKey: testAuthor, Tags: nostr.Tags{{"p", chanA}}}
	if ok, reason := r.CheckEventPermission(context.Background(), ev); !ok || reason != "" {
		t.Fatalf("off: (%v, %q)", ok, reason)
	}
}

// PermissionCheckApplies is true exactly for the events check would send to the channel service, so the ingest
// looks up only those before the check.
func TestPermissionCheckApplies(t *testing.T) {
	one := nostr.Tags{{"p", chanA}}
	cases := []struct {
		name   string
		off    bool
		exempt bool
		ev     *nostr.Event
		want   bool
	}{
		{"channel message", false, false, channelEvent(4001, one), true},
		{"check off", true, false, channelEvent(4001, one), false},
		{"exempt sender", false, true, channelEvent(4001, one), false},
		{"other kind", false, false, channelEvent(1, one), false},
		{"4001 without p tag", false, false, channelEvent(4001, nostr.Tags{{"e", "x"}}), false},
		{"no author", false, false, &nostr.Event{Kind: 4001, Tags: one}, false},
		{"nil event", false, false, nil, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			src := &fakeSource{allowed: true}
			r := &Relay{}
			if !c.off {
				r.sendPerm = &channelSendPerm{mode: sendPermEnforce, source: src, timeout: time.Second, exempt: map[string]struct{}{}}
				if c.exempt {
					r.sendPerm.exempt[testAuthor] = struct{}{}
				}
			}
			if got := r.PermissionCheckApplies(c.ev); got != c.want {
				t.Fatalf("PermissionCheckApplies = %v, want %v", got, c.want)
			}
			if c.ev == nil {
				return
			}
			// consistency with check: it asks the channel service exactly when applies says so
			r.CheckEventPermission(context.Background(), c.ev)
			if called := atomic.LoadInt32(&src.calls) > 0; called != c.want {
				t.Errorf("channel service called = %v, want %v", called, c.want)
			}
		})
	}
}

// Same contract case as the sendperm package of Mosavi-Go-Common.
func TestSendPermWireContract(t *testing.T) {
	if got, want := sendPermPath("chan/1", "pub key"), "/internal/v1/channels/chan%2F1/send-permission?pubkey=pub+key"; got != want {
		t.Fatalf("path drift:\n got %s\nwant %s", got, want)
	}
}

type fakeSource struct {
	allowed bool
	reason  string
	err     error
	calls   int32
	// perChannel overrides the answer for given channel ids ("" = allowed)
	perChannel map[string]string
}

func (f *fakeSource) CheckSend(ctx context.Context, channelID, pubkey string) (bool, string, error) {
	atomic.AddInt32(&f.calls, 1)
	if why, ok := f.perChannel[channelID]; ok {
		return why == "", why, nil
	}
	return f.allowed, f.reason, f.err
}

// Freshly generated test values (random hex).
const (
	testAuthor = "9893a134e828e8e82a86dd93e860e54e8fa636884de0ea6f444c0da398138c88"
	chanA      = "1c1b30bccde439757d89b73ef81e2744bb815bd44971c76f01a9498a568d009d"
	chanB      = "a9fb89a535a2cc52dfd218edd4d2d028f80087d4a1dcd3b386e285ae3a35c5bf"
)

func channelEvent(kind int, tags nostr.Tags) *nostr.Event {
	return &nostr.Event{ID: "evt", Kind: kind, PubKey: testAuthor, Tags: tags}
}

func TestChannelSendPermCheck(t *testing.T) {
	denied := func() *fakeSource { return &fakeSource{allowed: false, reason: "muted"} }
	unavailable := func() *fakeSource { return &fakeSource{err: errSendPermUnavailable} }
	rejected := func() *fakeSource { return &fakeSource{err: errSendPermRejected} }
	allowed := func() *fakeSource { return &fakeSource{allowed: true} }
	// first p allowed, second p denied (an attempt to reach a second channel)
	split := func() *fakeSource {
		return &fakeSource{perChannel: map[string]string{chanA: "", chanB: "not a channel member"}}
	}
	one := nostr.Tags{{"e", "x"}, {"p", chanA}}
	two := nostr.Tags{{"p", chanA}, {"p", chanB}}

	cases := []struct {
		name      string
		mode      sendPermMode
		allowFail bool
		exempt    bool
		src       *fakeSource
		ev        *nostr.Event
		wantOK    bool
		wantWhy   string
		wantCalls int32
	}{
		{"enforce denied", sendPermEnforce, false, false, denied(), channelEvent(4001, one), false, "blocked: muted", 1},
		{"enforce allowed", sendPermEnforce, false, false, allowed(), channelEvent(4001, one), true, "", 1},
		{"shadow denied is allowed", sendPermShadow, false, false, denied(), channelEvent(4001, one), true, "", 1},
		{"unavailable: enforce default denies", sendPermEnforce, false, false, unavailable(), channelEvent(4001, one), false, "blocked: channel permission check unavailable", 1},
		{"unavailable: ON_ERROR=allow", sendPermEnforce, true, false, unavailable(), channelEvent(4001, one), true, "", 1},
		{"unavailable: shadow never denies", sendPermShadow, false, false, unavailable(), channelEvent(4001, one), true, "", 1},
		{"rejected answer denies even with ON_ERROR=allow", sendPermEnforce, true, false, rejected(), channelEvent(4001, one), false, "blocked: channel permission check rejected", 1},
		{"second p tag denied -> denied", sendPermEnforce, false, false, split(), channelEvent(4001, two), false, "blocked: not a channel member", 2},
		{"duplicate p tags checked once", sendPermEnforce, false, false, allowed(), channelEvent(4001, nostr.Tags{{"p", chanA}, {"p", chanA}}), true, "", 1},
		{"upper-case channel id rejected without call", sendPermEnforce, true, false, allowed(), channelEvent(4001, nostr.Tags{{"p", strings.ToUpper(chanA)}}), false, "blocked: invalid channel id", 0},
		{"malformed second p rejected without call", sendPermEnforce, true, false, allowed(), channelEvent(4001, nostr.Tags{{"p", chanA}, {"p", "x/../y"}}), false, "blocked: invalid channel id", 1},
		{"malformed channel id in shadow only logs", sendPermShadow, false, false, allowed(), channelEvent(4001, nostr.Tags{{"p", "nope"}}), true, "", 0},
		{"exempt service author not checked", sendPermEnforce, false, true, denied(), channelEvent(4001, one), true, "", 0},
		{"other kind not checked", sendPermEnforce, false, false, denied(), channelEvent(1, one), true, "", 0},
		{"4001 without p tag not checked", sendPermEnforce, false, false, denied(), channelEvent(4001, nostr.Tags{{"e", "x"}}), true, "", 0},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			p := &channelSendPerm{mode: c.mode, source: c.src, timeout: time.Second, allowOnFail: c.allowFail, exempt: map[string]struct{}{}}
			if c.exempt {
				p.exempt[testAuthor] = struct{}{}
			}
			ok, why := p.check(context.Background(), c.ev)
			if ok != c.wantOK || why != c.wantWhy {
				t.Fatalf("check = (%v, %q), want (%v, %q)", ok, why, c.wantOK, c.wantWhy)
			}
			if n := atomic.LoadInt32(&c.src.calls); n != c.wantCalls {
				t.Errorf("calls = %d, want %d", n, c.wantCalls)
			}
		})
	}
}

// The request carries the p tag value as channel and the event author as pubkey.
func TestHTTPSendPermSource(t *testing.T) {
	var gotPath, gotQuery string
	body := `{"code":0,"msg":"ok","data":{"allowed":false,"reason":"not a channel member"}}`
	status := http.StatusOK
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath, gotQuery = r.URL.EscapedPath(), r.URL.RawQuery
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	defer srv.Close()

	p := newChannelSendPerm(sendPermConfig{mode: sendPermEnforce, baseURL: srv.URL, timeout: time.Second})
	ev := channelEvent(4001, nostr.Tags{{"p", chanB}})
	ok, why := p.check(context.Background(), ev)
	if ok || why != "blocked: not a channel member" {
		t.Fatalf("check = (%v, %q)", ok, why)
	}
	if gotPath != "/internal/v1/channels/"+chanB+"/send-permission" || gotQuery != "pubkey="+ev.PubKey {
		t.Errorf("request = %s?%s", gotPath, gotQuery)
	}

	src := newHTTPSendPermSource(srv.URL, time.Second)
	for _, c := range []struct {
		name   string
		status int
		body   string
		want   error
	}{
		{"5xx = unavailable", http.StatusBadGateway, body, errSendPermUnavailable},
		{"4xx = rejected", http.StatusNotFound, body, errSendPermRejected},
		{"system error code = rejected", http.StatusOK, `{"code":7501,"msg":"x","data":null}`, errSendPermRejected},
		{"param error code = rejected", http.StatusOK, `{"code":7400,"msg":"x","data":{}}`, errSendPermRejected},
		{"unknown code = rejected", http.StatusOK, `{"code":12345,"msg":"x"}`, errSendPermRejected},
		{"bad json = unavailable", http.StatusOK, `{`, errSendPermUnavailable},
		{"denied without reason = rejected", http.StatusOK, `{"code":0,"data":{"allowed":false,"reason":""}}`, errSendPermRejected},
	} {
		status, body = c.status, c.body
		if _, _, err := src.CheckSend(context.Background(), "c", "p"); !errors.Is(err, c.want) {
			t.Errorf("%s: err = %v, want %v", c.name, err, c.want)
		}
	}
}

func TestHTTPSendPermSourceTimeout(t *testing.T) {
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		<-release
	}))
	defer srv.Close()
	defer close(release)

	src := newHTTPSendPermSource(srv.URL, 50*time.Millisecond)
	start := time.Now()
	_, _, err := src.CheckSend(context.Background(), chanA, testAuthor)
	if !errors.Is(err, errSendPermUnavailable) {
		t.Fatalf("err = %v, want unavailable", err)
	}
	if d := time.Since(start); d > time.Second {
		t.Errorf("timeout took %s", d)
	}
	if strings.Contains(err.Error(), testAuthor) || strings.Contains(err.Error(), "pubkey=") {
		t.Errorf("error text (logged) contains the request URL: %v", err)
	}
}

// A network error must not carry the request URL (it contains the author's public key and is logged).
func TestHTTPSendPermSourceErrorWithoutURL(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close() // nothing listens there any more

	src := newHTTPSendPermSource("http://"+addr, time.Second)
	_, _, err = src.CheckSend(context.Background(), chanA, testAuthor)
	if !errors.Is(err, errSendPermUnavailable) {
		t.Fatalf("err = %v, want unavailable", err)
	}
	for _, s := range []string{testAuthor, chanA, "pubkey="} {
		if strings.Contains(err.Error(), s) {
			t.Errorf("error text contains %q: %v", s, err)
		}
	}
}

func author(i int) string { return fmt.Sprintf("%064x", i) }

func TestSendPermBreaker(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	inner := &fakeSource{err: errSendPermUnavailable}
	b := newSendPermBreaker(inner)
	b.now = func() time.Time { return now }

	for i := 0; i < sendPermBreakerFailThreshold; i++ {
		if _, _, err := b.CheckSend(context.Background(), "c", author(i)); err == nil || errors.Is(err, errSendPermBreakerOpen) {
			t.Fatalf("call %d: err = %v, want upstream error", i, err)
		}
	}
	if _, _, err := b.CheckSend(context.Background(), "c", author(99)); !errors.Is(err, errSendPermBreakerOpen) {
		t.Fatalf("after %d failures: err = %v, want breaker open", sendPermBreakerFailThreshold, err)
	}
	if !errors.Is(errSendPermBreakerOpen, errSendPermUnavailable) {
		t.Fatal("open breaker must count as unavailable (ON_ERROR applies, default deny)")
	}
	if n := atomic.LoadInt32(&inner.calls); n != sendPermBreakerFailThreshold {
		t.Errorf("upstream calls = %d, want %d (open breaker must not call)", n, sendPermBreakerFailThreshold)
	}

	// Cooldown elapsed: one probe; failure re-opens.
	now = now.Add(sendPermBreakerCooldown)
	if _, _, err := b.CheckSend(context.Background(), "c", author(1)); err == nil || errors.Is(err, errSendPermBreakerOpen) {
		t.Fatalf("probe: err = %v", err)
	}
	if _, _, err := b.CheckSend(context.Background(), "c", author(1)); !errors.Is(err, errSendPermBreakerOpen) {
		t.Fatalf("after failed probe: err = %v, want open", err)
	}

	// Next probe succeeds: closed again.
	now = now.Add(sendPermBreakerCooldown)
	inner.err, inner.allowed = nil, true
	if ok, _, err := b.CheckSend(context.Background(), "c", author(1)); err != nil || !ok {
		t.Fatalf("probe success: (%v, %v)", ok, err)
	}
	if ok, _, err := b.CheckSend(context.Background(), "c", author(1)); err != nil || !ok {
		t.Fatalf("closed: (%v, %v)", ok, err)
	}
}

// The count is of consecutive transport failures, whoever the authors are; any answer resets it.
func TestSendPermBreakerConsecutiveFailures(t *testing.T) {
	inner := &fakeSource{err: errSendPermUnavailable}
	b := newSendPermBreaker(inner)
	for round := 0; round < 3; round++ {
		inner.err = errSendPermUnavailable
		for i := 0; i < sendPermBreakerFailThreshold-1; i++ {
			if _, _, err := b.CheckSend(context.Background(), "c", author(7)); errors.Is(err, errSendPermBreakerOpen) {
				t.Fatalf("round %d: breaker open after %d failures", round, i)
			}
		}
		inner.err, inner.allowed = nil, false // a definite answer in between resets the count
		if _, _, err := b.CheckSend(context.Background(), "c", author(7)); err != nil {
			t.Fatalf("round %d: answer: %v", round, err)
		}
	}
	inner.err = errSendPermUnavailable
	for i := 0; i < sendPermBreakerFailThreshold; i++ {
		_, _, _ = b.CheckSend(context.Background(), "c", author(7)) // one author is enough
	}
	if _, _, err := b.CheckSend(context.Background(), "c", author(8)); !errors.Is(err, errSendPermBreakerOpen) {
		t.Fatalf("after %d consecutive failures: err = %v, want breaker open", sendPermBreakerFailThreshold, err)
	}
}

// A call the caller abandoned (context canceled) does not count as a failure of the channel service.
func TestSendPermBreakerIgnoresCanceledCalls(t *testing.T) {
	inner := &fakeSource{err: errSendPermUnavailable}
	b := newSendPermBreaker(inner)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	for i := 0; i < 50; i++ {
		if _, _, err := b.CheckSend(ctx, "c", author(i)); errors.Is(err, errSendPermBreakerOpen) {
			t.Fatalf("breaker opened by canceled calls after %d calls", i)
		}
	}
	if n := atomic.LoadInt32(&inner.calls); n != 50 {
		t.Errorf("upstream calls = %d, want 50", n)
	}
}

// Many senders posting to channel ids the channel service does not know (or getting any other well-formed answer)
// must not open the breaker: every answer is a denial, and every call still reaches the channel service.
func TestSendPermBreakerBusinessAnswersDoNotOpen(t *testing.T) {
	var hits int32
	answers := []string{
		`{"code":0,"msg":"ok","data":{"allowed":false,"reason":"not a channel member"}}`,
		`{"code":7400,"msg":"x","data":{}}`,
		`{"code":7501,"msg":"x","data":null}`,
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := atomic.AddInt32(&hits, 1)
		_, _ = w.Write([]byte(answers[int(n)%len(answers)]))
	}))
	defer srv.Close()

	for _, allowOnFail := range []bool{false, true} {
		atomic.StoreInt32(&hits, 0)
		p := newChannelSendPerm(sendPermConfig{mode: sendPermEnforce, baseURL: srv.URL, timeout: time.Second, allowOnFail: allowOnFail})
		const n = 60
		for i := 0; i < n; i++ {
			ev := &nostr.Event{ID: "evt", Kind: 4001, PubKey: author(1000 + i), Tags: nostr.Tags{{"p", fmt.Sprintf("%064x", 5000+i)}}}
			ok, why := p.check(context.Background(), ev)
			if ok || why == "blocked: "+sendPermUnavailableReason {
				t.Fatalf("allowOnFail=%v call %d: (%v, %q), want a definite denial", allowOnFail, i, ok, why)
			}
		}
		if got := atomic.LoadInt32(&hits); got != n {
			t.Errorf("allowOnFail=%v: channel service calls = %d, want %d (the breaker must stay closed)", allowOnFail, got, n)
		}
	}
}

// Real transport failures still open the breaker; while it is open, enforce mode with the default ON_ERROR=deny
// refuses channel messages without calling the channel service, and ON_ERROR=allow lets them through (opt-in).
func TestSendPermBreakerTransportFailuresOpen(t *testing.T) {
	var hits int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hits, 1)
		w.WriteHeader(http.StatusBadGateway)
	}))
	defer srv.Close()

	for _, c := range []struct {
		allowOnFail bool
		wantOK      bool
		wantWhy     string
	}{
		{false, false, "blocked: " + sendPermUnavailableReason},
		{true, true, ""},
	} {
		atomic.StoreInt32(&hits, 0)
		p := newChannelSendPerm(sendPermConfig{mode: sendPermEnforce, baseURL: srv.URL, timeout: time.Second, allowOnFail: c.allowOnFail})
		for i := 0; i < sendPermBreakerFailThreshold+10; i++ {
			ev := &nostr.Event{ID: "evt", Kind: 4001, PubKey: author(i), Tags: nostr.Tags{{"p", chanA}}}
			if ok, why := p.check(context.Background(), ev); ok != c.wantOK || why != c.wantWhy {
				t.Fatalf("allowOnFail=%v call %d: (%v, %q), want (%v, %q)", c.allowOnFail, i, ok, why, c.wantOK, c.wantWhy)
			}
		}
		if got := atomic.LoadInt32(&hits); got != sendPermBreakerFailThreshold {
			t.Errorf("allowOnFail=%v: channel service calls = %d, want %d (open breaker must not call)", c.allowOnFail, got, sendPermBreakerFailThreshold)
		}
	}
}

// Definite rejections (4xx, parameter error) never count as failures.
func TestSendPermBreakerIgnoresRejections(t *testing.T) {
	inner := &fakeSource{err: errSendPermRejected}
	b := newSendPermBreaker(inner)
	for i := 0; i < 50; i++ {
		if _, _, err := b.CheckSend(context.Background(), "c", author(i)); !errors.Is(err, errSendPermRejected) {
			t.Fatalf("call %d: err = %v, want rejected (breaker must stay closed)", i, err)
		}
	}
}

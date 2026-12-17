package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/MosaviOrg/Mosavi-Relay-Service/relayer/v2"
	"github.com/aws/aws-sdk-go-v2/aws"
	elbv2 "github.com/aws/aws-sdk-go-v2/service/elasticloadbalancingv2"
	elbv2types "github.com/aws/aws-sdk-go-v2/service/elasticloadbalancingv2/types"
	"github.com/aws/smithy-go"
)

const (
	testTGARN  = "arn:aws:elasticloadbalancing:us-east-1:000000000000:targetgroup/relay-example/0123456789abcdef"
	testTaskIP = "192.0.2.23"
)

// ---- fake task metadata endpoint ----

type fakeMetadata struct {
	srv      *httptest.Server
	requests atomic.Int64
	body     func(w http.ResponseWriter)
}

func newFakeMetadata(t *testing.T, body func(w http.ResponseWriter)) *fakeMetadata {
	t.Helper()
	f := &fakeMetadata{body: body}
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v4/abc/task" {
			http.NotFound(w, r)
			return
		}
		f.requests.Add(1)
		f.body(w)
	}))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeMetadata) uri() string { return f.srv.URL + "/v4/abc" }

// Task metadata as returned on Fargate (awsvpc): DesiredStatus stays RUNNING.
func taskWithIP(w http.ResponseWriter) {
	w.Write([]byte(`{"Cluster":"c","TaskARN":"arn:aws:ecs:x:1:task/c/abc","DesiredStatus":"RUNNING","KnownStatus":"RUNNING",` +
		`"Containers":[{"Name":"relay","Networks":[{"NetworkMode":"awsvpc","IPv4Addresses":["` + testTaskIP + `"]}]}]}`))
}

// ---- fake ELB ----

type fakeELB struct {
	calls   atomic.Int64
	mu      sync.Mutex
	inputs  []*elbv2.DescribeTargetHealthInput
	respond func(ctx context.Context, n int64, in *elbv2.DescribeTargetHealthInput) (*elbv2.DescribeTargetHealthOutput, error)
}

func (f *fakeELB) DescribeTargetHealth(ctx context.Context, in *elbv2.DescribeTargetHealthInput, _ ...func(*elbv2.Options)) (*elbv2.DescribeTargetHealthOutput, error) {
	n := f.calls.Add(1)
	f.mu.Lock()
	f.inputs = append(f.inputs, in)
	f.mu.Unlock()
	return f.respond(ctx, n, in)
}

func (f *fakeELB) lastInput() *elbv2.DescribeTargetHealthInput {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.inputs) == 0 {
		return nil
	}
	return f.inputs[len(f.inputs)-1]
}

// echo returns the requested target with the given state.
func echo(in *elbv2.DescribeTargetHealthInput, state elbv2types.TargetHealthStateEnum, reason elbv2types.TargetHealthReasonEnum) *elbv2.DescribeTargetHealthOutput {
	t := in.Targets[0]
	return &elbv2.DescribeTargetHealthOutput{TargetHealthDescriptions: []elbv2types.TargetHealthDescription{{
		Target:       &elbv2types.TargetDescription{Id: t.Id, Port: t.Port},
		TargetHealth: &elbv2types.TargetHealth{State: state, Reason: reason},
	}}}
}

// healthy for the first `healthy` calls, draining after.
func drainsAfter(healthy int64) *fakeELB {
	return &fakeELB{respond: func(_ context.Context, n int64, in *elbv2.DescribeTargetHealthInput) (*elbv2.DescribeTargetHealthOutput, error) {
		if n <= healthy {
			return echo(in, elbv2types.TargetHealthStateEnumHealthy, ""), nil
		}
		return echo(in, elbv2types.TargetHealthStateEnumDraining, elbv2types.TargetHealthReasonEnumDeregistrationInProgress), nil
	}}
}

type clientFactory struct {
	built  atomic.Int64
	region atomic.Value
	api    targetHealthAPI
	err    error
}

func (c *clientFactory) new(_ context.Context, region string) (targetHealthAPI, error) {
	c.built.Add(1)
	c.region.Store(region)
	return c.api, c.err
}

// ---- logs / drain ----

type logSink struct {
	mu    sync.Mutex
	infos []string
	warns []string
}

// line renders a message with its fields as "msg k=v k=v" for the checks.
func line(m string, args []any) string {
	var b strings.Builder
	b.WriteString(m)
	for i := 0; i+1 < len(args); i += 2 {
		fmt.Fprintf(&b, " %v=%v", args[i], args[i+1])
	}
	return b.String()
}

func (l *logSink) info(m string, args ...any) {
	l.mu.Lock()
	l.infos = append(l.infos, line(m, args))
	l.mu.Unlock()
}
func (l *logSink) warn(m string, args ...any) {
	l.mu.Lock()
	l.warns = append(l.warns, line(m, args))
	l.mu.Unlock()
}
func (l *logSink) count(list func(*logSink) []string, sub string) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	n := 0
	for _, m := range list(l) {
		if strings.Contains(m, sub) {
			n++
		}
	}
	return n
}
func infos(l *logSink) []string { return l.infos }
func warns(l *logSink) []string { return l.warns }

type drainCounter struct{ n atomic.Int64 }

func (d *drainCounter) drain(context.Context, relayer.GracefulShutdownConfig) relayer.GracefulShutdownResult {
	d.n.Add(1)
	return relayer.GracefulShutdownResult{}
}

func drainCfg(mode ecsDrainMode, metadataURI string, f *clientFactory) ecsDrainConfig {
	return ecsDrainConfig{
		mode: mode, poll: 10 * time.Millisecond, metadataURI: metadataURI, targetGroupARN: testTGARN,
		drain:     relayer.GracefulShutdownConfig{Window: time.Second, Batches: 2},
		newClient: f.new,
	}
}

// testPoller returns a poller that already passed setup (target resolved).
func testPoller(t *testing.T, mode ecsDrainMode, api targetHealthAPI, d *drainCounter, logs *logSink) *targetHealthPoller {
	t.Helper()
	md := newFakeMetadata(t, taskWithIP)
	p := newTargetHealthPoller(drainCfg(mode, md.uri(), &clientFactory{api: api}), 7447, d.drain)
	p.info, p.warn = logs.info, logs.warn
	p.start = time.Now()
	if !p.setup(t.Context()) {
		t.Fatalf("setup failed: %v", logs.warns)
	}
	return p
}

func waitUntil(t *testing.T, d time.Duration, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("condition not met in time")
}

// ---- config ----

func TestECSDrainConfigDefaultsOff(t *testing.T) {
	for _, k := range []string{"NOSTR_RELAY_DRAIN_ON_ECS_STOP", "NOSTR_RELAY_DRAIN_POLL_MS", "NOSTR_RELAY_DRAIN_WINDOW_SEC",
		"NOSTR_RELAY_GRACEFUL_SHUTDOWN_BATCHES", ecsMetadataEnv, drainTargetARNEnv, drainTargetPortEnv} {
		t.Setenv(k, "")
	}
	c := loadWSRuntimeConfig().ecsDrain
	if c.mode != ecsDrainOff || c.enabled() {
		t.Fatalf("must default to off: %+v", c)
	}
	if c.poll != 5*time.Second || c.drain.Window != 60*time.Second || c.drain.Batches != 10 ||
		c.metadataURI != "" || c.targetGroupARN != "" || c.targetPort != 0 || c.newClient != nil {
		t.Fatalf("unexpected defaults: %+v", c)
	}
}

func TestECSDrainConfigValues(t *testing.T) {
	cases := map[string]ecsDrainMode{"observe": ecsDrainObserve, "ON": ecsDrainOn, "off": ecsDrainOff, "bogus": ecsDrainOff}
	for v, want := range cases {
		t.Setenv("NOSTR_RELAY_DRAIN_ON_ECS_STOP", v)
		t.Setenv("NOSTR_RELAY_DRAIN_POLL_MS", "2000")
		t.Setenv("NOSTR_RELAY_DRAIN_WINDOW_SEC", "0") // invalid -> default
		t.Setenv(ecsMetadataEnv, "http://169.254.170.2/v4/abc")
		t.Setenv(drainTargetARNEnv, " "+testTGARN+" ")
		t.Setenv(drainTargetPortEnv, "8080")
		c := loadECSDrainConfig()
		if c.mode != want || c.poll != 2*time.Second || c.drain.Window != 60*time.Second || c.metadataURI == "" ||
			c.targetGroupARN != testTGARN || c.targetPort != 8080 {
			t.Fatalf("%q: %+v", v, c)
		}
	}
}

func TestECSDrainConfigBounds(t *testing.T) {
	t.Setenv("NOSTR_RELAY_DRAIN_POLL_MS", "200")
	t.Setenv(drainTargetPortEnv, "70000")
	c := loadECSDrainConfig()
	if c.poll != time.Second {
		t.Fatalf("poll below minimum must clamp to 1s: %s", c.poll)
	}
	if c.targetPort != 0 {
		t.Fatalf("out-of-range port must fall back to listen port: %d", c.targetPort)
	}
}

func TestRegionFromARN(t *testing.T) {
	if r := regionFromARN(testTGARN); r != "us-east-1" {
		t.Fatalf("region = %q", r)
	}
	for _, bad := range []string{"", "not-an-arn", "arn:aws:elasticloadbalancing"} {
		if r := regionFromARN(bad); r != "" {
			t.Fatalf("%q -> %q", bad, r)
		}
	}
}

// ---- setup ----

func TestTargetPoller_NoARNDoesNotStart(t *testing.T) {
	md := newFakeMetadata(t, taskWithIP)
	f := &clientFactory{api: drainsAfter(0)}
	cfg := drainCfg(ecsDrainOn, md.uri(), f)
	cfg.targetGroupARN = ""
	var d drainCounter
	logs := &logSink{}
	p := newTargetHealthPoller(cfg, 7447, d.drain)
	p.info, p.warn = logs.info, logs.warn
	done := make(chan struct{})
	go func() { p.run(context.Background()); close(done) }()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("run must return without a target group ARN")
	}
	if logs.count(infos, "not started reason="+drainTargetARNEnv) != 1 || len(logs.warns) != 0 {
		t.Fatalf("infos=%v warns=%v", logs.infos, logs.warns)
	}
	if md.requests.Load() != 0 || f.built.Load() != 0 || d.n.Load() != 0 {
		t.Fatalf("no ARN: metadata=%d clients=%d drains=%d", md.requests.Load(), f.built.Load(), d.n.Load())
	}
}

func TestTargetPoller_IPFailureDoesNotStart(t *testing.T) {
	closed := httptest.NewServer(http.NotFoundHandler())
	closedURI := closed.URL + "/v4/abc"
	closed.Close()
	cases := map[string]func(t *testing.T) string{
		"no endpoint variable": func(*testing.T) string { return "" },
		"unavailable":          func(*testing.T) string { return closedURI },
		"http 500": func(t *testing.T) string {
			return newFakeMetadata(t, func(w http.ResponseWriter) { w.WriteHeader(http.StatusInternalServerError) }).uri()
		},
		"invalid json": func(t *testing.T) string {
			return newFakeMetadata(t, func(w http.ResponseWriter) { w.Write([]byte(`{"Containers":`)) }).uri()
		},
		"no ipv4": func(t *testing.T) string {
			return newFakeMetadata(t, func(w http.ResponseWriter) {
				w.Write([]byte(`{"Containers":[{"Networks":[{"IPv4Addresses":[]}]},{"Networks":[]}]}`))
			}).uri()
		},
	}
	for name, uri := range cases {
		t.Run(name, func(t *testing.T) {
			f := &clientFactory{api: drainsAfter(0)}
			var d drainCounter
			logs := &logSink{}
			p := newTargetHealthPoller(drainCfg(ecsDrainOn, uri(t), f), 7447, d.drain)
			p.info, p.warn = logs.info, logs.warn
			p.run(t.Context()) // must return
			if len(logs.warns) != 1 || logs.count(warns, "poller not started") != 1 {
				t.Fatalf("warns = %v", logs.warns)
			}
			if f.built.Load() != 0 || d.n.Load() != 0 {
				t.Fatalf("clients=%d drains=%d", f.built.Load(), d.n.Load())
			}
		})
	}
}

func TestTargetPoller_ClientErrorDoesNotStart(t *testing.T) {
	md := newFakeMetadata(t, taskWithIP)
	f := &clientFactory{err: errors.New("no config")}
	logs := &logSink{}
	var d drainCounter
	p := newTargetHealthPoller(drainCfg(ecsDrainOn, md.uri(), f), 7447, d.drain)
	p.info, p.warn = logs.info, logs.warn
	p.run(t.Context())
	if logs.count(warns, "AWS config failed") != 1 || d.n.Load() != 0 {
		t.Fatalf("warns = %v", logs.warns)
	}
}

func TestTargetPoller_RequestTargetsTaskIPAndPort(t *testing.T) {
	for _, tc := range []struct {
		override, want int
	}{{0, 7447}, {8080, 8080}} {
		md := newFakeMetadata(t, taskWithIP)
		api := drainsAfter(100)
		f := &clientFactory{api: api}
		cfg := drainCfg(ecsDrainObserve, md.uri(), f)
		cfg.targetPort = tc.override
		var d drainCounter
		logs := &logSink{}
		p := newTargetHealthPoller(cfg, 7447, d.drain)
		p.info, p.warn = logs.info, logs.warn
		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan struct{})
		go func() { p.run(ctx); close(done) }()
		waitUntil(t, time.Second, func() bool { return api.calls.Load() >= 1 })
		cancel()
		<-done
		in := api.lastInput()
		if aws.ToString(in.TargetGroupArn) != testTGARN || len(in.Targets) != 1 ||
			aws.ToString(in.Targets[0].Id) != testTaskIP || aws.ToInt32(in.Targets[0].Port) != int32(tc.want) {
			t.Fatalf("override %d: input %+v targets %+v", tc.override, in, in.Targets)
		}
		if r, _ := f.region.Load().(string); r != "us-east-1" || f.built.Load() != 1 {
			t.Fatalf("region %q built %d", r, f.built.Load())
		}
		if logs.count(infos, fmt.Sprintf("poller started mode=observe target_port=%d", tc.want)) != 1 || logs.count(infos, testTaskIP) != 0 {
			t.Fatalf("infos: %v", logs.infos)
		}
	}
}

// ---- poller ----

func TestTargetPoller_ObserveLogsChangesOnlyAndNeverDrains(t *testing.T) {
	var d drainCounter
	logs := &logSink{}
	p := testPoller(t, ecsDrainObserve, drainsAfter(3), &d, logs)
	for i := 0; i < 6; i++ {
		p.pollOnce(t.Context())
	}
	if got := logs.count(infos, "NOSTR_TARGET_HEALTH state="); got != 2 {
		t.Fatalf("state lines = %d, want 2 (one per change): %v", got, logs.infos)
	}
	if logs.count(infos, "state=draining since_start_ms=") != 1 || logs.count(infos, "mode=observe event=change reason=Target.DeregistrationInProgress") != 1 {
		t.Fatalf("missing draining line: %v", logs.infos)
	}
	time.Sleep(50 * time.Millisecond)
	if d.n.Load() != 0 || logs.count(infos, "drain triggered") != 0 {
		t.Fatal("observe must not drain")
	}
}

func TestTargetPoller_Heartbeat(t *testing.T) {
	var d drainCounter
	logs := &logSink{}
	p := testPoller(t, ecsDrainObserve, drainsAfter(100), &d, logs)
	p.heartbeat = 0
	for i := 0; i < 3; i++ {
		p.pollOnce(t.Context())
	}
	if logs.count(infos, "event=change") != 1 || logs.count(infos, "event=heartbeat") != 2 {
		t.Fatalf("logs: %v", logs.infos)
	}
}

func TestTargetPoller_OnDrainsOnceOnDraining(t *testing.T) {
	var d drainCounter
	logs := &logSink{}
	p := testPoller(t, ecsDrainOn, drainsAfter(2), &d, logs)
	for i := 0; i < 2; i++ {
		p.pollOnce(t.Context())
	}
	time.Sleep(30 * time.Millisecond)
	if d.n.Load() != 0 {
		t.Fatal("drained while healthy")
	}
	for i := 0; i < 5; i++ {
		p.pollOnce(t.Context())
	}
	waitUntil(t, time.Second, func() bool { return d.n.Load() == 1 })
	time.Sleep(50 * time.Millisecond)
	if d.n.Load() != 1 || logs.count(infos, "drain triggered") != 1 {
		t.Fatalf("drains = %d, logs = %v", d.n.Load(), logs.infos)
	}
	// keeps logging after the trigger (heartbeat path still alive)
	if logs.count(infos, "state=draining") != 2 { // change line + trigger line
		t.Fatalf("logs: %v", logs.infos)
	}
}

// Other non-healthy states (initial, unhealthy, unused) never drain.
func TestTargetPoller_OnlyDrainingTriggers(t *testing.T) {
	states := []elbv2types.TargetHealthStateEnum{
		elbv2types.TargetHealthStateEnumInitial, elbv2types.TargetHealthStateEnumUnhealthy,
		elbv2types.TargetHealthStateEnumUnused, elbv2types.TargetHealthStateEnumUnavailable,
	}
	api := &fakeELB{respond: func(_ context.Context, n int64, in *elbv2.DescribeTargetHealthInput) (*elbv2.DescribeTargetHealthOutput, error) {
		return echo(in, states[(n-1)%int64(len(states))], ""), nil
	}}
	var d drainCounter
	logs := &logSink{}
	p := testPoller(t, ecsDrainOn, api, &d, logs)
	for i := 0; i < 8; i++ {
		p.pollOnce(t.Context())
	}
	time.Sleep(30 * time.Millisecond)
	if d.n.Load() != 0 {
		t.Fatal("non-draining state must not drain")
	}
}

func TestTargetPoller_FailuresNeverDrainAndWarnBounded(t *testing.T) {
	accessDenied := &smithy.OperationError{ServiceID: "Elastic Load Balancing v2", OperationName: "DescribeTargetHealth",
		Err: &smithy.GenericAPIError{Code: "AccessDenied", Message: "User is not authorized to perform: elasticloadbalancing:DescribeTargetHealth"}}
	cases := map[string]struct {
		respond func(ctx context.Context, n int64, in *elbv2.DescribeTargetHealthInput) (*elbv2.DescribeTargetHealthOutput, error)
		warnSub string
	}{
		"api error": {func(context.Context, int64, *elbv2.DescribeTargetHealthInput) (*elbv2.DescribeTargetHealthOutput, error) {
			return nil, &smithy.GenericAPIError{Code: "Throttling", Message: "Rate exceeded"}
		}, "Throttling"},
		"timeout": {func(ctx context.Context, _ int64, in *elbv2.DescribeTargetHealthInput) (*elbv2.DescribeTargetHealthOutput, error) {
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(2 * time.Second):
				return echo(in, elbv2types.TargetHealthStateEnumDraining, ""), nil
			}
		}, "deadline exceeded"},
		"target missing": {func(context.Context, int64, *elbv2.DescribeTargetHealthInput) (*elbv2.DescribeTargetHealthOutput, error) {
			return &elbv2.DescribeTargetHealthOutput{TargetHealthDescriptions: []elbv2types.TargetHealthDescription{{
				Target:       &elbv2types.TargetDescription{Id: aws.String("192.0.2.99"), Port: aws.Int32(7447)},
				TargetHealth: &elbv2types.TargetHealth{State: elbv2types.TargetHealthStateEnumDraining},
			}}}, nil
		}, "target not in DescribeTargetHealth result"},
		"wrong port": {func(_ context.Context, _ int64, in *elbv2.DescribeTargetHealthInput) (*elbv2.DescribeTargetHealthOutput, error) {
			return &elbv2.DescribeTargetHealthOutput{TargetHealthDescriptions: []elbv2types.TargetHealthDescription{{
				Target:       &elbv2types.TargetDescription{Id: in.Targets[0].Id, Port: aws.Int32(9999)},
				TargetHealth: &elbv2types.TargetHealth{State: elbv2types.TargetHealthStateEnumDraining},
			}}}, nil
		}, "target not in DescribeTargetHealth result"},
		"empty result": {func(context.Context, int64, *elbv2.DescribeTargetHealthInput) (*elbv2.DescribeTargetHealthOutput, error) {
			return &elbv2.DescribeTargetHealthOutput{}, nil
		}, "target not in DescribeTargetHealth result"},
		"access denied": {func(context.Context, int64, *elbv2.DescribeTargetHealthInput) (*elbv2.DescribeTargetHealthOutput, error) {
			return nil, accessDenied
		}, "task role needs elasticloadbalancing:DescribeTargetHealth"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			var d drainCounter
			logs := &logSink{}
			p := testPoller(t, ecsDrainOn, &fakeELB{respond: tc.respond}, &d, logs)
			p.reqTimeout = 30 * time.Millisecond
			for i := 0; i < 10; i++ {
				p.pollOnce(t.Context())
			}
			time.Sleep(30 * time.Millisecond)
			if d.n.Load() != 0 {
				t.Fatal("failure must not drain")
			}
			if len(logs.warns) != ecsPollWarnLimit+1 || logs.count(warns, "suppressed") != 1 {
				t.Fatalf("warns = %d: %v", len(logs.warns), logs.warns)
			}
			if logs.count(warns, tc.warnSub) != ecsPollWarnLimit {
				t.Fatalf("warn text must contain %q: %v", tc.warnSub, logs.warns)
			}
			if logs.count(infos, "state=") != 0 {
				t.Fatalf("no state must be logged: %v", logs.infos)
			}
		})
	}
}

// A successful poll ends a run of failures: the warnings of the next run are
// written again instead of staying suppressed for good.
func TestTargetPoller_WarnCountResetsAfterSuccess(t *testing.T) {
	var d drainCounter
	logs := &logSink{}
	var failing atomic.Bool
	failing.Store(true)
	api := &fakeELB{respond: func(_ context.Context, _ int64, in *elbv2.DescribeTargetHealthInput) (*elbv2.DescribeTargetHealthOutput, error) {
		if failing.Load() {
			return nil, errors.New("dial tcp 192.0.2.10:443: connect: connection refused")
		}
		return echo(in, elbv2types.TargetHealthStateEnumHealthy, ""), nil
	}}
	p := testPoller(t, ecsDrainObserve, api, &d, logs)
	for i := 0; i < ecsPollWarnLimit+3; i++ {
		p.pollOnce(t.Context())
	}
	if len(logs.warns) != ecsPollWarnLimit+1 {
		t.Fatalf("first run: warns = %v", logs.warns)
	}
	failing.Store(false)
	p.pollOnce(t.Context())
	failing.Store(true)
	p.pollOnce(t.Context())
	if len(logs.warns) != ecsPollWarnLimit+2 {
		t.Fatalf("second run must warn again: %v", logs.warns)
	}
	for _, w := range logs.warns {
		if strings.Contains(w, "192.0.2.10") {
			t.Fatalf("address logged: %q", w)
		}
	}
}

func TestIsAccessDenied(t *testing.T) {
	for _, code := range []string{"AccessDenied", "AccessDeniedException", "UnauthorizedOperation"} {
		if !isAccessDenied(fmt.Errorf("wrapped: %w", &smithy.GenericAPIError{Code: code})) {
			t.Fatalf("%s not detected", code)
		}
	}
	if isAccessDenied(&smithy.GenericAPIError{Code: "Throttling"}) || isAccessDenied(errors.New("x")) {
		t.Fatal("false positive")
	}
}

// ---- serve ----

func freePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	ln.Close()
	return port
}

func newRuntimeServer(t *testing.T) *relayer.Server {
	t.Helper()
	srv, err := relayer.NewServer(nopRelay{})
	if err != nil {
		t.Fatal(err)
	}
	srv.Router().HandleFunc("/query", func(w http.ResponseWriter, _ *http.Request) { w.Write([]byte("[]")) })
	srv.Router().HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) { w.Write([]byte("ok")) })
	return srv
}

func upgradeStatus(t *testing.T, addr string) int {
	t.Helper()
	req, _ := http.NewRequest(http.MethodGet, "http://"+addr+"/", nil)
	req.Header.Set("Upgrade", "websocket")
	req.Header.Set("Connection", "Upgrade")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return -1
	}
	resp.Body.Close()
	return resp.StatusCode
}

func getStatus(addr, path string) int {
	resp, err := http.Get("http://" + addr + path)
	if err != nil {
		return -1
	}
	resp.Body.Close()
	return resp.StatusCode
}

func runServe(t *testing.T, srv *relayer.Server, port int, c wsRuntimeConfig) (chan os.Signal, chan error) {
	t.Helper()
	sigs := make(chan os.Signal, 1)
	done := make(chan error, 1)
	go func() { done <- serve(srv, "127.0.0.1", port, c, sigs) }()
	addr := "127.0.0.1:" + strconv.Itoa(port)
	waitUntil(t, 3*time.Second, func() bool { return getStatus(addr, "/") == http.StatusOK })
	return sigs, done
}

func stopServe(t *testing.T, sigs chan os.Signal, done chan error) {
	t.Helper()
	sigs <- syscall.SIGTERM
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("serve: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("serve did not return after SIGTERM")
	}
}

var testShutdown = relayer.GracefulShutdownConfig{Window: 300 * time.Millisecond, Batches: 1}

func serveDrainCfg(mode ecsDrainMode, md *fakeMetadata, f *clientFactory, window time.Duration) ecsDrainConfig {
	c := drainCfg(mode, md.uri(), f)
	c.drain = relayer.GracefulShutdownConfig{Window: window, Batches: 1}
	return c
}

// off: no poller, no SDK client, no request even with ARN and metadata set.
func TestServe_ECSDrainOffSendsNoRequest(t *testing.T) {
	md := newFakeMetadata(t, taskWithIP)
	api := drainsAfter(0)
	f := &clientFactory{api: api}
	port := freePort(t)
	c := wsRuntimeConfig{graceful: true, shutdown: testShutdown, ecsDrain: serveDrainCfg(ecsDrainOff, md, f, 200*time.Millisecond)}
	sigs, done := runServe(t, newRuntimeServer(t), port, c)
	time.Sleep(200 * time.Millisecond)
	if md.requests.Load() != 0 || f.built.Load() != 0 || api.calls.Load() != 0 {
		t.Fatalf("off: metadata=%d clients=%d elb=%d", md.requests.Load(), f.built.Load(), api.calls.Load())
	}
	if st := upgradeStatus(t, "127.0.0.1:"+strconv.Itoa(port)); st == http.StatusServiceUnavailable {
		t.Fatal("off must not drain")
	}
	stopServe(t, sigs, done)
}

// off with graceful off is plain server.Start: a failing Start returns its
// error and nothing is polled.
func TestServe_AllOffIsPlainStart(t *testing.T) {
	md := newFakeMetadata(t, taskWithIP)
	api := drainsAfter(0)
	f := &clientFactory{api: api}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	c := wsRuntimeConfig{ecsDrain: serveDrainCfg(ecsDrainOff, md, f, 100*time.Millisecond)}
	if err := serve(newRuntimeServer(t), "127.0.0.1", ln.Addr().(*net.TCPAddr).Port, c, nil); err == nil {
		t.Fatal("expected listen error")
	}
	time.Sleep(100 * time.Millisecond)
	if md.requests.Load() != 0 || f.built.Load() != 0 || api.calls.Load() != 0 {
		t.Fatal("off must not poll")
	}
}

// observe: polls and keeps serving websocket upgrades even while draining.
func TestServe_ECSDrainObserveDoesNotDrain(t *testing.T) {
	md := newFakeMetadata(t, taskWithIP)
	api := drainsAfter(1)
	f := &clientFactory{api: api}
	port := freePort(t)
	addr := "127.0.0.1:" + strconv.Itoa(port)
	c := wsRuntimeConfig{graceful: true, shutdown: testShutdown, ecsDrain: serveDrainCfg(ecsDrainObserve, md, f, 200*time.Millisecond)}
	sigs, done := runServe(t, newRuntimeServer(t), port, c)
	waitUntil(t, 2*time.Second, func() bool { return api.calls.Load() >= 5 })
	if st := upgradeStatus(t, addr); st == http.StatusServiceUnavailable || st == -1 {
		t.Fatalf("observe: upgrade status %d", st)
	}
	if aws.ToInt32(api.lastInput().Targets[0].Port) != int32(port) {
		t.Fatalf("target port must default to the listen port %d", port)
	}
	stopServe(t, sigs, done)
}

// on: draining starts the drain; new upgrades get 503 while the health check
// path and /query keep answering; SIGTERM still shuts down normally.
func TestServe_ECSDrainOnKeepsHTTP(t *testing.T) {
	md := newFakeMetadata(t, taskWithIP)
	var draining atomic.Bool
	api := &fakeELB{respond: func(_ context.Context, _ int64, in *elbv2.DescribeTargetHealthInput) (*elbv2.DescribeTargetHealthOutput, error) {
		if draining.Load() {
			return echo(in, elbv2types.TargetHealthStateEnumDraining, elbv2types.TargetHealthReasonEnumDeregistrationInProgress), nil
		}
		return echo(in, elbv2types.TargetHealthStateEnumHealthy, ""), nil
	}}
	f := &clientFactory{api: api}
	port := freePort(t)
	addr := "127.0.0.1:" + strconv.Itoa(port)
	c := wsRuntimeConfig{graceful: true, shutdown: testShutdown, ecsDrain: serveDrainCfg(ecsDrainOn, md, f, 200*time.Millisecond)}
	sigs, done := runServe(t, newRuntimeServer(t), port, c)
	waitUntil(t, 2*time.Second, func() bool { return api.calls.Load() >= 3 })
	if st := upgradeStatus(t, addr); st == http.StatusServiceUnavailable {
		t.Fatal("drained while healthy")
	}
	draining.Store(true)
	waitUntil(t, 3*time.Second, func() bool { return upgradeStatus(t, addr) == http.StatusServiceUnavailable })
	time.Sleep(300 * time.Millisecond) // past the drain window
	if st := getStatus(addr, "/"); st != http.StatusOK {
		t.Fatalf("health check after drain: %d", st)
	}
	if st := getStatus(addr, "/query"); st != http.StatusOK {
		t.Fatalf("/query after drain: %d", st)
	}
	stopServe(t, sigs, done)
	if getStatus(addr, "/") != -1 {
		t.Fatal("listener still open after SIGTERM")
	}
}

// on without graceful shutdown: drain still works, serve keeps running.
func TestServe_ECSDrainOnWithoutGraceful(t *testing.T) {
	md := newFakeMetadata(t, taskWithIP)
	f := &clientFactory{api: drainsAfter(0)}
	port := freePort(t)
	addr := "127.0.0.1:" + strconv.Itoa(port)
	srv := newRuntimeServer(t)
	c := wsRuntimeConfig{ecsDrain: serveDrainCfg(ecsDrainOn, md, f, 100*time.Millisecond)}
	done := make(chan error, 1)
	go func() { done <- serve(srv, "127.0.0.1", port, c, nil) }()
	waitUntil(t, 3*time.Second, func() bool { return upgradeStatus(t, addr) == http.StatusServiceUnavailable })
	if st := getStatus(addr, "/query"); st != http.StatusOK {
		t.Fatalf("/query after drain: %d", st)
	}
	select {
	case err := <-done:
		t.Fatalf("serve returned during drain: %v", err)
	default:
	}
	srv.Shutdown(context.Background())
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("serve did not return after Shutdown")
	}
}

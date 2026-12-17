package main

// Integration tests for the Redis Stream fanout transport against a throwaway
// local redis-server (same pattern as go-common/shardlease). TestMain starts
// the server when redis-server is installed and always runs the package's
// tests; the tests that need Redis call requireRedis, which skips them (with
// the reason) when the binary is not on PATH.

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/nbd-wtf/go-nostr"
	"github.com/redis/go-redis/v9"
)

var (
	rdb       *redis.Client
	redisPort int
	redisCmd  *exec.Cmd
	redisBin  string

	// redisSkip is why the Redis tests skip (redis-server not installed);
	// redisErr is why they fail (installed, but it did not start or answer).
	// Both empty: the throwaway server is up.
	redisSkip string
	redisErr  error
)

// requireRedis skips the calling test when redis-server is not installed and
// fails it when the throwaway server is not usable. Tests that do not use
// Redis do not call it and run either way.
func requireRedis(t *testing.T) {
	t.Helper()
	if redisSkip != "" {
		t.Skip(redisSkip)
	}
	if redisErr != nil {
		t.Fatalf("local redis-server not usable: %v", redisErr)
	}
}

func startRedisServer() error {
	redisCmd = exec.Command(redisBin, "--port", fmt.Sprint(redisPort), "--save", "", "--appendonly", "no")
	return redisCmd.Start()
}

// restartRedisServer kills the test server and brings it back on the SAME
// port, so reader-resume tests can exercise a real connection cut.
func restartRedisServer() error {
	_ = redisCmd.Process.Kill()
	_, _ = redisCmd.Process.Wait()
	if err := startRedisServer(); err != nil {
		return err
	}
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if rdb.Ping(context.Background()).Err() == nil {
			return nil
		}
		time.Sleep(50 * time.Millisecond)
	}
	return fmt.Errorf("redis-server did not come back on port %d", redisPort)
}

func TestMain(m *testing.M) {
	os.Exit(runWithRedis(m))
}

// runWithRedis starts a throwaway redis-server when one is installed, runs
// every test of the package (whatever happened to Redis) and stops the
// server again.
func runWithRedis(m *testing.M) int {
	var err error
	redisBin, err = exec.LookPath("redis-server")
	if err != nil {
		redisSkip = "redis-server not found on PATH: Redis integration test skipped"
		fmt.Println(redisSkip)
		return m.Run()
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		redisErr = fmt.Errorf("pick a free port: %w", err)
		return m.Run()
	}
	redisPort = l.Addr().(*net.TCPAddr).Port
	l.Close()
	if err := startRedisServer(); err != nil {
		redisErr = fmt.Errorf("start redis-server: %w", err)
		return m.Run()
	}
	// restartRedisServer replaces redisCmd: stop whichever process runs last
	defer func() {
		_ = redisCmd.Process.Kill()
		_, _ = redisCmd.Process.Wait()
	}()
	rdb = redis.NewClient(&redis.Options{Addr: fmt.Sprintf("127.0.0.1:%d", redisPort)})
	redisErr = fmt.Errorf("redis-server did not answer on port %d within 5s", redisPort)
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if rdb.Ping(context.Background()).Err() == nil {
			redisErr = nil
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	return m.Run()
}

// uniqStream namespaces keys per test so repeated runs (-count>1) never see
// a previous run's entries. Only Redis tests use it.
func uniqStream(t *testing.T) string {
	requireRedis(t)
	return fmt.Sprintf("t:%s:%d", t.Name(), time.Now().UnixNano())
}

func TestPublishStreamAddsEntryWithMaxLen(t *testing.T) {
	requireRedis(t)
	r := &Relay{redisClient: rdb, instanceID: "pub-1", fanoutMode: fanoutStream,
		streamName: uniqStream(t), streamMaxLen: 5, redisOpTimeout: time.Second}
	evt := nostr.Event{ID: "e1", Kind: 1, Content: "hi"}
	// MAXLEN~ trims whole internal nodes (~100 entries each), so trimming only
	// engages past the first node: publish enough to prove the cap is applied.
	const total = 300
	for i := 0; i < total; i++ {
		r.BroadcastEvent(&evt)
	}
	n, err := rdb.XLen(context.Background(), r.streamName).Result()
	if err != nil {
		t.Fatal(err)
	}
	if n < 5 || n >= total { // trimmed, but never below the cap
		t.Fatalf("XLen = %d, want trimmed into [5, %d)", n, total)
	}
	// Envelope must round-trip with the instance field intact.
	msgs, err := rdb.XRange(context.Background(), r.streamName, "-", "+").Result()
	if err != nil || len(msgs) == 0 {
		t.Fatalf("XRange: %v (%d msgs)", err, len(msgs))
	}
	var env redisEventEnvelope
	if err := json.Unmarshal([]byte(msgs[0].Values["env"].(string)), &env); err != nil {
		t.Fatal(err)
	}
	if env.Instance != "pub-1" || env.Event.ID != "e1" {
		t.Fatalf("bad envelope: %+v", env)
	}
	if got := r.fanout.XAddOK.Load(); got != total {
		t.Fatalf("XAddOK = %d, want %d", got, total)
	}
}

func TestMigratePublishesBothAndSurvivesStreamFailure(t *testing.T) {
	requireRedis(t)
	ctx := context.Background()
	r := &Relay{redisClient: rdb, instanceID: "pub-2", fanoutMode: fanoutMigrate,
		redisChannel: uniqStream(t), streamName: uniqStream(t), streamMaxLen: 100,
		redisOpTimeout: time.Second}
	sub := rdb.Subscribe(ctx, r.redisChannel)
	defer sub.Close()
	if _, err := sub.Receive(ctx); err != nil { // wait for subscription confirmation
		t.Fatal(err)
	}
	r.BroadcastEvent(&nostr.Event{ID: "e2"})
	// Both legs must carry the event.
	if _, err := sub.ReceiveTimeout(ctx, 2*time.Second); err != nil {
		t.Fatalf("pubsub leg missing: %v", err)
	}
	if n, _ := rdb.XLen(ctx, r.streamName).Result(); n != 1 {
		t.Fatalf("stream leg XLen = %d, want 1", n)
	}
	// Stream leg failing (wrong-type key) must not kill the pubsub leg.
	bad := uniqStream(t)
	if err := rdb.Set(ctx, bad, "not-a-stream", 0).Err(); err != nil {
		t.Fatal(err)
	}
	r.streamName = bad
	r.BroadcastEvent(&nostr.Event{ID: "e3"})
	if _, err := sub.ReceiveTimeout(ctx, 2*time.Second); err != nil {
		t.Fatalf("pubsub leg must survive stream failure: %v", err)
	}
	if got := r.fanout.XAddFail.Load(); got != 1 {
		t.Fatalf("XAddFail = %d, want 1", got)
	}
}

// addEnv XADDs one envelope (or raw values) to the stream.
func addEnv(t *testing.T, stream string, vals map[string]any) {
	t.Helper()
	if err := rdb.XAdd(context.Background(), &redis.XAddArgs{Stream: stream, Values: vals}).Err(); err != nil {
		t.Fatal(err)
	}
}

// waitReaderLive proves the reader passed its first XREAD: entries added
// before that are invisible to a "$" cursor, so probe one at a time until
// one comes back. Sequential add-then-wait means at most one probe lands.
func waitReaderLive(t *testing.T, stream string, queue chan injectedEvent) {
	t.Helper()
	for i := 0; i < 50; i++ {
		env, _ := json.Marshal(redisEventEnvelope{Instance: "peer", Event: nostr.Event{ID: fmt.Sprintf("probe%d", i)}})
		addEnv(t, stream, map[string]any{"env": env})
		select {
		case <-queue:
			return
		case <-time.After(100 * time.Millisecond):
		}
	}
	t.Fatal("stream reader never started delivering")
}

func collectIDs(t *testing.T, queue chan injectedEvent, n int) []string {
	t.Helper()
	got := []string{}
	deadline := time.After(10 * time.Second)
	for len(got) < n {
		select {
		case ie := <-queue:
			got = append(got, ie.evt.ID)
		case <-deadline:
			t.Fatalf("timeout; got %v, want %d entries", got, n)
		}
	}
	return got
}

func TestStreamReaderTailsAndSkipsMalformed(t *testing.T) {
	requireRedis(t)
	r := &Relay{redisClient: rdb, instanceID: "me", streamName: uniqStream(t),
		redisOpTimeout: time.Second}
	r.injectQueue = make(chan injectedEvent, 16)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go r.runStreamReader(ctx)
	waitReaderLive(t, r.streamName, r.injectQueue)

	good, _ := json.Marshal(redisEventEnvelope{Instance: "peer", Event: nostr.Event{ID: "g1"}})
	addEnv(t, r.streamName, map[string]any{"env": good})
	addEnv(t, r.streamName, map[string]any{"wrong": "no env field"})
	addEnv(t, r.streamName, map[string]any{"env": "{broken"})
	good2, _ := json.Marshal(redisEventEnvelope{Instance: "peer", Event: nostr.Event{ID: "g2"}})
	addEnv(t, r.streamName, map[string]any{"env": good2})

	got := collectIDs(t, r.injectQueue, 2)
	if got[0] != "g1" || got[1] != "g2" {
		t.Fatalf("order = %v, want [g1 g2] (malformed entries must be skipped, not wedge the loop)", got)
	}
	if n := r.fanout.UnmarshalFail.Load(); n != 2 { // missing field + broken JSON
		t.Fatalf("UnmarshalFail = %d, want 2", n)
	}
}

func TestStreamReaderResumeAfterRestartFromLastID(t *testing.T) {
	requireRedis(t)
	stream := uniqStream(t)
	r1 := &Relay{redisClient: rdb, instanceID: "me", streamName: stream, redisOpTimeout: time.Second}
	r1.injectQueue = make(chan injectedEvent, 16)
	ctx1, cancel1 := context.WithCancel(context.Background())
	done1 := make(chan struct{})
	go func() { defer close(done1); r1.runStreamReader(ctx1) }()
	waitReaderLive(t, stream, r1.injectQueue)
	e1, _ := json.Marshal(redisEventEnvelope{Instance: "peer", Event: nostr.Event{ID: "e1"}})
	addEnv(t, stream, map[string]any{"env": e1})
	_ = collectIDs(t, r1.injectQueue, 1)
	cancel1()
	<-done1 // reader stopped; lastStreamID now stable

	// Entries land while no reader is running.
	for _, id := range []string{"e2", "e3"} {
		env, _ := json.Marshal(redisEventEnvelope{Instance: "peer", Event: nostr.Event{ID: id}})
		addEnv(t, stream, map[string]any{"env": env})
	}

	r2 := &Relay{redisClient: rdb, instanceID: "me", streamName: stream,
		redisOpTimeout: time.Second, lastStreamID: r1.lastStreamID}
	r2.injectQueue = make(chan injectedEvent, 16)
	ctx2, cancel2 := context.WithCancel(context.Background())
	defer cancel2()
	go r2.runStreamReader(ctx2)
	got := collectIDs(t, r2.injectQueue, 2)
	if got[0] != "e2" || got[1] != "e3" {
		t.Fatalf("resumed read = %v, want [e2 e3] (the gap while no reader ran)", got)
	}
}

// newRelayFromEnv builds a Relay through the real assembly path
// (initRedisPubSubFromEnv) with the test server and the given mode/instance.
func newRelayFromEnv(t *testing.T, mode, instance, stream string) *Relay {
	t.Helper()
	t.Setenv("NOSTR_RELAY_REDIS_ADDR", fmt.Sprintf("127.0.0.1:%d", redisPort))
	t.Setenv("NOSTR_RELAY_FANOUT_MODE", mode)
	t.Setenv("NOSTR_RELAY_INSTANCE_ID", instance)
	t.Setenv("NOSTR_RELAY_STREAM_NAME", stream)
	t.Setenv("NOSTR_RELAY_STREAM_MAXLEN", "1000")
	r := &Relay{}
	r.initRedisPubSubFromEnv()
	return r
}

func TestTwoInstancesOverStreamWithSelfFilter(t *testing.T) {
	requireRedis(t)
	stream := uniqStream(t)
	a := newRelayFromEnv(t, "stream", "inst-A", stream)
	b := newRelayFromEnv(t, "stream", "inst-B", stream)
	chA, chB := a.InjectEvents(), b.InjectEvents()

	// Prove both readers are live: a third-party probe must reach BOTH.
	probeLive := func() bool {
		env, _ := json.Marshal(redisEventEnvelope{Instance: "peer", Event: nostr.Event{ID: "probe"}})
		addEnv(t, stream, map[string]any{"env": env})
		gotA, gotB := false, false
		deadline := time.After(300 * time.Millisecond)
		for !(gotA && gotB) {
			select {
			case <-chA:
				gotA = true
			case <-chB:
				gotB = true
			case <-deadline:
				return false
			}
		}
		return true
	}
	live := false
	for i := 0; i < 50 && !live; i++ {
		live = probeLive()
	}
	if !live {
		t.Fatal("stream readers never started via initRedisPubSubFromEnv assembly")
	}

	// A and B each publish one event; each must receive ONLY the other's.
	a.BroadcastEvent(&nostr.Event{ID: "from-A"})
	b.BroadcastEvent(&nostr.Event{ID: "from-B"})
	// Late probes from probeLive can still be in flight; skip them wherever
	// they surface instead of mistaking them for business events.
	expectOnly := func(name string, ch chan nostr.Event, want string) {
		deadline := time.After(5 * time.Second)
		for {
			select {
			case evt := <-ch:
				if strings.HasPrefix(evt.ID, "probe") {
					continue
				}
				if evt.ID != want {
					t.Fatalf("%s received %q, want only %q (self filter broken)", name, evt.ID, want)
				}
			case <-deadline:
				t.Fatalf("%s timed out waiting for %q", name, want)
			}
			break
		}
		for {
			select {
			case evt := <-ch:
				if strings.HasPrefix(evt.ID, "probe") {
					continue
				}
				t.Fatalf("%s received extra event %q (own publish must be filtered)", name, evt.ID)
			case <-time.After(300 * time.Millisecond):
			}
			break
		}
	}
	expectOnly("A", chA, "from-B")
	expectOnly("B", chB, "from-A")
}

func TestStreamReaderSurvivesServerRestart(t *testing.T) {
	requireRedis(t)
	stream := uniqStream(t)
	// A client WITHOUT internal command retries: go-redis absorbs short
	// outages by retrying commands itself (MaxRetries=3), which is fine in
	// production but hides the reader's own resume path from this test.
	noRetry := redis.NewClient(&redis.Options{Addr: fmt.Sprintf("127.0.0.1:%d", redisPort), MaxRetries: -1})
	defer noRetry.Close()
	r := &Relay{redisClient: noRetry, instanceID: "me", streamName: stream, redisOpTimeout: time.Second}
	r.injectQueue = make(chan injectedEvent, 16)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go r.runStreamReader(ctx)
	waitReaderLive(t, stream, r.injectQueue)

	if err := restartRedisServer(); err != nil {
		t.Fatal(err)
	}
	// Entries published after the outage must arrive without any manual
	// intervention (the reader reconnects and resumes on its own).
	env, _ := json.Marshal(redisEventEnvelope{Instance: "peer", Event: nostr.Event{ID: "after-restart"}})
	deadline := time.After(15 * time.Second)
	for {
		addEnv(t, stream, map[string]any{"env": env})
		select {
		case ie := <-r.injectQueue:
			if ie.evt.ID != "after-restart" {
				t.Fatalf("got %q, want after-restart", ie.evt.ID)
			}
			// The counter is bumped after the batch is processed; the channel
			// receive can win that race, so poll briefly.
			for end := time.Now().Add(2 * time.Second); r.fanout.ResumeRecovered.Load() < 1; {
				if time.Now().After(end) {
					t.Fatalf("ResumeRecovered = %d, want >=1 (resume path must be counted)", r.fanout.ResumeRecovered.Load())
				}
				time.Sleep(20 * time.Millisecond)
			}
			return
		case <-deadline:
			t.Fatal("reader did not resume after server restart")
		case <-time.After(300 * time.Millisecond):
		}
	}
}

// An idle reader (nothing read yet) must not lose
// entries published while it was disconnected — a literal "$" cursor
// re-snapshots the tail on every reconnect and silently drops that window.
func TestReaderIdleCursorSurvivesOutage(t *testing.T) {
	requireRedis(t)
	stream := uniqStream(t)
	noRetry := redis.NewClient(&redis.Options{Addr: fmt.Sprintf("127.0.0.1:%d", redisPort), MaxRetries: -1})
	defer noRetry.Close()
	r := &Relay{redisClient: noRetry, instanceID: "me", streamName: stream, redisOpTimeout: time.Second}
	r.injectQueue = make(chan injectedEvent, 16)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go r.runStreamReader(ctx)
	time.Sleep(500 * time.Millisecond) // reader is now idle-blocking on the empty stream

	if err := restartRedisServer(); err != nil {
		t.Fatal(err)
	}
	// Published right after the outage, almost certainly before the reader's
	// backoff expires: a tail-snapshot cursor would never see it.
	env, _ := json.Marshal(redisEventEnvelope{Instance: "peer", Event: nostr.Event{ID: "during-gap"}})
	addEnv(t, stream, map[string]any{"env": env})
	select {
	case ie := <-r.injectQueue:
		if ie.evt.ID != "during-gap" {
			t.Fatalf("got %q, want during-gap", ie.evt.ID)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("entry published during the reconnect window was lost (idle $ cursor)")
	}
}

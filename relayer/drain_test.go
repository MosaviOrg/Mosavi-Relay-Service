package relayer

import (
	"context"
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/fasthttp/websocket"
)

// requireDropped checks that a client saw the TCP connection go away without
// a websocket Close frame. The library maps a bare EOF to a locally made
// CloseError 1006 (abnormal closure); a received Close frame would carry the
// server's code (e.g. 1001).
func requireDropped(t *testing.T, i int, err error) {
	t.Helper()
	if err == nil {
		t.Fatalf("client %d: no read error", i)
	}
	var ce *websocket.CloseError
	if errors.As(err, &ce) && ce.Code != websocket.CloseAbnormalClosure {
		t.Fatalf("client %d: err = %v, want a dropped connection (no Close frame)", i, err)
	}
}

// DrainWebsockets: batched TCP close (no Close frame) within the window, also
// for peers that never read, listener kept open (plain HTTP still served),
// new upgrades refused with 503.
func TestDrainWebsockets_KeepsListenerAndRefusesUpgrade(t *testing.T) {
	s := startWSServer(t)
	s.Router().HandleFunc("/ok", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })

	const readers = 4
	clients := make([]*wsClient, readers)
	for i := range clients {
		clients[i] = dialWS(t, s, true)
	}
	dialWS(t, s, false) // never reads: closed like the others, not forced
	waitFor(t, 2*time.Second, func() bool { return s.clientCount() == readers+1 })

	window := 1200 * time.Millisecond
	start := time.Now()
	res := s.DrainWebsockets(t.Context(), GracefulShutdownConfig{Window: window, Batches: 3})
	if res.Conns != readers+1 || res.Closed != readers+1 || res.Forced != 0 {
		t.Fatalf("result = %+v", res)
	}
	if res.Elapsed > window {
		t.Fatalf("elapsed %s exceeds window %s", res.Elapsed, window)
	}
	for i, c := range clients {
		<-c.finished
		requireDropped(t, i, c.err)
		if d := c.errAt.Sub(start); d > window {
			t.Fatalf("client %d disconnected after %s, window %s", i, d, window)
		}
	}
	waitFor(t, 2*time.Second, func() bool { return s.clientCount() == 0 })

	// listener still open: plain HTTP (health check, /query) keeps working
	resp, err := http.Get("http://" + s.Addr + "/ok")
	if err != nil {
		t.Fatalf("plain HTTP after drain: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("plain HTTP after drain: status %d", resp.StatusCode)
	}
	// new websocket upgrades are refused with 503
	_, wsResp, err := websocket.DefaultDialer.Dial("ws://"+s.Addr, nil)
	if err == nil {
		t.Fatal("new websocket accepted while draining")
	}
	if wsResp == nil || wsResp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("upgrade while draining: resp = %v err = %v, want 503", wsResp, err)
	}
}

// Batches are spread: with one connection per batch the disconnects must
// not all happen at once.
func TestDrainWebsockets_SpreadsBatches(t *testing.T) {
	s := startWSServer(t)
	const n = 3
	clients := make([]*wsClient, n)
	for i := range clients {
		clients[i] = dialWS(t, s, true)
	}
	waitFor(t, 2*time.Second, func() bool { return s.clientCount() == n })

	window := 1500 * time.Millisecond
	res := s.DrainWebsockets(t.Context(), GracefulShutdownConfig{Window: window, Batches: n})
	if res.Conns != n || res.Closed != n || res.Forced != 0 {
		t.Fatalf("result = %+v", res)
	}
	var first, last time.Time
	for i, c := range clients {
		<-c.finished
		requireDropped(t, i, c.err)
		if first.IsZero() || c.errAt.Before(first) {
			first = c.errAt
		}
		if c.errAt.After(last) {
			last = c.errAt
		}
	}
	// 3 slots of 300ms: batch 0 before 300ms, batch 2 from 600ms.
	if spread := last.Sub(first); spread < 250*time.Millisecond {
		t.Fatalf("disconnects not spread: %s", spread)
	}
}

// If the context ends before every batch went out, the rest is closed
// right away (counted as forced) so that nothing outlives the window.
func TestDrainWebsockets_ContextEndClosesRest(t *testing.T) {
	s := startWSServer(t)
	const n = 4
	clients := make([]*wsClient, n)
	for i := range clients {
		clients[i] = dialWS(t, s, true)
	}
	waitFor(t, 2*time.Second, func() bool { return s.clientCount() == n })

	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	res := s.DrainWebsockets(ctx, GracefulShutdownConfig{Window: 10 * time.Second, Batches: n})
	if res.Conns != n || res.Closed+res.Forced != n || res.Forced == 0 {
		t.Fatalf("result = %+v", res)
	}
	if res.Elapsed > time.Second {
		t.Fatalf("elapsed %s, want an immediate return", res.Elapsed)
	}
	for i, c := range clients {
		<-c.finished
		requireDropped(t, i, c.err)
	}
	waitFor(t, 2*time.Second, func() bool { return s.clientCount() == 0 })
}

// A SIGTERM after a load-balancer-triggered drain still runs the full shutdown
// (listener closed, OnShutdown) with nothing left to close.
func TestGracefulShutdown_AfterDrain(t *testing.T) {
	s := startWSServer(t)
	c := dialWS(t, s, true)
	waitFor(t, 2*time.Second, func() bool { return s.clientCount() == 1 })
	s.DrainWebsockets(t.Context(), GracefulShutdownConfig{Window: 500 * time.Millisecond, Batches: 1})
	<-c.finished
	requireDropped(t, 0, c.err)
	waitFor(t, 2*time.Second, func() bool { return s.clientCount() == 0 })

	res := s.GracefulShutdown(t.Context(), GracefulShutdownConfig{Window: 500 * time.Millisecond, Batches: 1})
	if res.Conns != 0 || res.Closed != 0 || res.Forced != 0 {
		t.Fatalf("result = %+v", res)
	}
	if _, err := http.Get("http://" + s.Addr + "/"); err == nil {
		t.Fatal("listener still open after GracefulShutdown")
	}
}

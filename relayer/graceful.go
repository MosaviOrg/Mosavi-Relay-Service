package relayer

// Graceful shutdown (NOSTR_RELAY_GRACEFUL_SHUTDOWN=on; the caller wires it to
// SIGTERM). Without it the process dies with every websocket at once and all
// clients reconnect in the same second. GracefulShutdown instead:
//
//  1. refuses new websocket upgrades (503) and closes the listener,
//  2. closes the existing connections' TCP sockets in batches (no websocket
//     Close frame, see below), each batch at a random offset inside its
//     slot, spread over the first 60% of the window,
//  3. closes whatever is still open when the window ends (only possible if
//     the context ends before all batches went out), and calls the relay's
//     OnShutdown hook.
//
// Why no Close frame: the current Android client (OkHttp 5.x) stops reading
// after a Close frame but does not answer it, onClosed never fires and the
// app only reconnects from onFailure. After a Close 1001 it therefore notices
// the disconnect only through its 45s ping timeout (v1.9.4), and v1.9.2 and
// older, which have no ping, keep a dead "connected" socket indefinitely.
// A plain TCP close (EOF) hits onFailure at once and the app reconnects in
// about 1s. iOS (GatewayWebSocket) and mosavi-rn reconnect immediately in
// both cases, so dropping the socket is the path that works for all three.
//
// Steps 2-3 (plus the 503 refusal) are DrainWebsockets, which can also run on
// its own while the process keeps serving plain HTTP: behind a load balancer the target group
// deregistration (and the load balancer cutting websockets at its end) happens before
// SIGTERM, so the caller may start the drain earlier (see ws_runtime.go,
// NOSTR_RELAY_DRAIN_ON_ECS_STOP). DrainWebsockets never closes the listener,
// so container health checks and HTTP /query keep working.

import (
	"context"
	mrand "math/rand"
	"time"

	"github.com/fasthttp/websocket"
)

const (
	DefaultGracefulWindow  = 20 * time.Second
	DefaultGracefulBatches = 10

	gracefulSpreadNum = 6 // batches are closed within window*6/10
	gracefulSpreadDen = 10
)

type GracefulShutdownConfig struct {
	// Window is the total time budget; must stay below the container platform stop timeout.
	Window time.Duration
	// Batches is the number of close batches.
	Batches int
}

type GracefulShutdownResult struct {
	Conns   int // websocket connections at start
	Closed  int // closed by the batches (TCP close, no Close frame)
	Forced  int // still open when the window ended, closed then
	Elapsed time.Duration
}

func (s *Server) isDraining() bool { return s.draining.Load() }

func (s *Server) GracefulShutdown(ctx context.Context, cfg GracefulShutdownConfig) GracefulShutdownResult {
	if cfg.Window <= 0 {
		cfg.Window = DefaultGracefulWindow
	}
	if cfg.Batches <= 0 {
		cfg.Batches = DefaultGracefulBatches
	}
	start := time.Now()
	deadline := start.Add(cfg.Window)
	ctx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()

	s.draining.Store(true)

	// Stop accepting. http.Server.Shutdown closes the listener immediately
	// and waits for in-flight plain HTTP requests (e.g. /query) until the
	// deadline; hijacked websocket connections are not tracked by it.
	httpDone := make(chan struct{})
	if s.httpServer != nil {
		go func() {
			defer close(httpDone)
			s.httpServer.Shutdown(ctx)
		}()
	} else {
		close(httpDone)
	}

	res := s.drainWebsockets(ctx, cfg, start, "NOSTR_GRACEFUL_SHUTDOWN")

	<-httpDone
	if f, ok := s.relay.(ShutdownAware); ok {
		f.OnShutdown(context.Background())
	}

	res.Elapsed = time.Since(start)
	s.logger().Info("NOSTR_GRACEFUL_SHUTDOWN", "phase", "done", "conns", res.Conns, "closed", res.Closed,
		"forced", res.Forced, "elapsed", res.Elapsed.Round(time.Millisecond).String())
	return res
}

// DrainWebsockets refuses new websocket upgrades (503) from now on, closes
// the existing connections' TCP sockets (no Close frame, see the file
// comment) in shuffled, jittered batches over the first 60% of cfg.Window,
// and closes whatever is left when the window ends. Unlike GracefulShutdown
// it leaves the HTTP server and its listener running and does not call
// OnShutdown.
func (s *Server) DrainWebsockets(ctx context.Context, cfg GracefulShutdownConfig) GracefulShutdownResult {
	if cfg.Window <= 0 {
		cfg.Window = DefaultGracefulWindow
	}
	if cfg.Batches <= 0 {
		cfg.Batches = DefaultGracefulBatches
	}
	start := time.Now()
	ctx, cancel := context.WithDeadline(ctx, start.Add(cfg.Window))
	defer cancel()

	s.draining.Store(true)
	res := s.drainWebsockets(ctx, cfg, start, "NOSTR_WS_DRAIN")
	res.Elapsed = time.Since(start)
	s.logger().Info("NOSTR_WS_DRAIN", "phase", "done", "conns", res.Conns, "closed", res.Closed,
		"forced", res.Forced, "elapsed", res.Elapsed.Round(time.Millisecond).String())
	return res
}

// drainWebsockets is the shared part of GracefulShutdown and DrainWebsockets:
// the caller has already set draining and put the window deadline on ctx.
func (s *Server) drainWebsockets(ctx context.Context, cfg GracefulShutdownConfig, start time.Time, tag string) GracefulShutdownResult {
	s.clientsMu.Lock()
	conns := make([]*websocket.Conn, 0, len(s.clients))
	for c := range s.clients {
		conns = append(conns, c)
	}
	s.clientsMu.Unlock()
	mrand.Shuffle(len(conns), func(i, j int) { conns[i], conns[j] = conns[j], conns[i] })

	res := GracefulShutdownResult{Conns: len(conns)}
	closed := make(map[*websocket.Conn]struct{}, len(conns))
	s.logger().Info(tag, "phase", "start", "conns", len(conns), "window", cfg.Window.String(), "batches", cfg.Batches)

	if n := len(conns); n > 0 {
		batches := cfg.Batches
		if batches > n {
			batches = n
		}
		slot := cfg.Window * gracefulSpreadNum / gracefulSpreadDen / time.Duration(batches)
	send:
		for b := 0; b < batches; b++ {
			at := start.Add(time.Duration(b) * slot)
			if slot > 0 {
				at = at.Add(time.Duration(mrand.Int63n(int64(slot))))
			}
			if d := time.Until(at); d > 0 {
				select {
				case <-time.After(d):
				case <-ctx.Done():
					break send
				}
			}
			// Close the TCP socket directly, without a websocket Close frame
			// (Conn.Close does not send one): OkHttp on Android does not
			// answer a Close frame and would only notice the disconnect via
			// its ping timeout, while EOF makes every client reconnect at
			// once (see the file comment). The reader goroutine then gets a
			// read error and runs its own cleanup (listener removal, client
			// map, counters); the writer exits on ctx cancel / write error.
			s.clientsMu.Lock()
			for _, c := range conns[b*n/batches : (b+1)*n/batches] {
				if _, ok := s.clients[c]; ok {
					c.Close()
					closed[c] = struct{}{}
					res.Closed++
				}
			}
			s.clientsMu.Unlock()
		}
	}

	// Wait until the reader goroutines have removed the closed connections
	// from s.clients (normally milliseconds) or the window ends.
	tick := time.NewTicker(50 * time.Millisecond)
	defer tick.Stop()
wait:
	for s.clientCount() > 0 {
		select {
		case <-tick.C:
		case <-ctx.Done():
			break wait
		}
	}

	// Whatever is still registered gets closed now so that nothing outlives
	// the window: batches the context cut short, or a connection whose
	// upgrade raced with the draining flag. Already-closed sockets whose
	// reader has not finished its cleanup yet are not counted as forced.
	s.clientsMu.Lock()
	for c := range s.clients {
		c.Close()
		if _, ok := closed[c]; !ok {
			res.Forced++
		}
	}
	s.clientsMu.Unlock()
	return res
}

func (s *Server) clientCount() int {
	s.clientsMu.Lock()
	defer s.clientsMu.Unlock()
	return len(s.clients)
}

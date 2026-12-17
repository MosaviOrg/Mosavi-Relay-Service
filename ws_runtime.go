package main

// Runtime switches for the websocket read path and graceful shutdown.
// Both default to off; off keeps the previous behaviour (rate-limited reader,
// no signal handling: SIGTERM terminates the process immediately).
//
//   NOSTR_RELAY_WS_READ_DECOUPLE=on|off                 (off)
//   NOSTR_RELAY_WS_QUEUE_MAX=<n>                        (64)
//   NOSTR_RELAY_WS_QUEUE_MAX_BYTES=<n>                  (4194304 = 4 MiB)
//   NOSTR_RELAY_WS_MAX_MESSAGE_BYTES=<n>                (16777216 = 16 MiB; the read limit with and
//                                                        without decoupling, see limits.go)
//   NOSTR_RELAY_WS_OVERFLOW_DISCONNECT_PER_MIN=<n>      (600, 0 = never)
//   NOSTR_RELAY_GRACEFUL_SHUTDOWN=on|off                (off)
//   NOSTR_RELAY_GRACEFUL_SHUTDOWN_WINDOW_SEC=<n>        (20, keep < container platform stop timeout)
//   NOSTR_RELAY_GRACEFUL_SHUTDOWN_BATCHES=<n>           (10)
//   NOSTR_RELAY_DRAIN_ON_ECS_STOP=off|observe|on        (off; see ecs_drain.go)
//   NOSTR_RELAY_DRAIN_TARGET_GROUP_ARN=<arn>            (unset = poller not started)
//   NOSTR_RELAY_DRAIN_TARGET_PORT=<n>                   (0 = relay listen port)
//   NOSTR_RELAY_DRAIN_POLL_MS=<n>                       (5000, minimum 1000)
//   NOSTR_RELAY_DRAIN_WINDOW_SEC=<n>                    (60, must stay < target group
//                                                        deregistration delay)

import (
	"context"
	"log/slog"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/MosaviOrg/Mosavi-Relay-Service/relayer/v2"
)

type wsRuntimeConfig struct {
	decouple relayer.WSReadDecoupleConfig
	graceful bool
	shutdown relayer.GracefulShutdownConfig
	ecsDrain ecsDrainConfig
}

func envOn(name string) bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv(name))) {
	case "on", "1", "true", "yes":
		return true
	}
	return false
}

func envPositiveInt(name string, def int, allowZero bool) int {
	v := strings.TrimSpace(os.Getenv(name))
	if v == "" {
		return def
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < 0 || (n == 0 && !allowZero) {
		slog.Warn("invalid env value, using default", "name", name, "value", v, "default", def)
		return def
	}
	return n
}

func loadWSRuntimeConfig() wsRuntimeConfig {
	return wsRuntimeConfig{
		decouple: relayer.WSReadDecoupleConfig{
			Enabled:       envOn("NOSTR_RELAY_WS_READ_DECOUPLE"),
			QueueMax:      envPositiveInt("NOSTR_RELAY_WS_QUEUE_MAX", relayer.DefaultWSQueueMax, false),
			QueueMaxBytes: envPositiveInt("NOSTR_RELAY_WS_QUEUE_MAX_BYTES", relayer.DefaultWSQueueMaxBytes, false),
			// The same setting as the server-wide read limit (limits.go), which
			// NIP-11 advertises as max_message_length.
			MaxMessageBytes:          int64(envPositiveInt("NOSTR_RELAY_WS_MAX_MESSAGE_BYTES", relayer.DefaultMaxMessageBytes, false)),
			OverflowDisconnectPerMin: envPositiveInt("NOSTR_RELAY_WS_OVERFLOW_DISCONNECT_PER_MIN", relayer.DefaultWSOverflowDisconnectPerMin, true),
		},
		graceful: envOn("NOSTR_RELAY_GRACEFUL_SHUTDOWN"),
		shutdown: relayer.GracefulShutdownConfig{
			Window:  time.Duration(envPositiveInt("NOSTR_RELAY_GRACEFUL_SHUTDOWN_WINDOW_SEC", int(relayer.DefaultGracefulWindow/time.Second), false)) * time.Second,
			Batches: envPositiveInt("NOSTR_RELAY_GRACEFUL_SHUTDOWN_BATCHES", relayer.DefaultGracefulBatches, false),
		},
		ecsDrain: loadECSDrainConfig(),
	}
}

func (c wsRuntimeConfig) logStartup() {
	slog.Info("websocket runtime switches",
		"ws_read_decouple", c.decouple.Enabled,
		"ws_queue_max", c.decouple.QueueMax,
		"ws_queue_max_bytes", c.decouple.QueueMaxBytes,
		"ws_max_message_bytes", c.decouple.MaxMessageBytes,
		"ws_overflow_disconnect_per_min", c.decouple.OverflowDisconnectPerMin,
		"graceful_shutdown", c.graceful,
		"graceful_shutdown_window", c.shutdown.Window.String(),
		"graceful_shutdown_batches", c.shutdown.Batches,
		"drain_on_ecs_stop", string(c.ecsDrain.mode),
		"drain_poll", c.ecsDrain.poll.String(),
		"drain_window", c.ecsDrain.drain.Window.String(),
		"drain_target_group_set", c.ecsDrain.targetGroupARN != "",
		"drain_target_group_arn", c.ecsDrain.targetGroupARN,
		"drain_target_port_override", c.ecsDrain.targetPort,
		"ecs_metadata_v4_present", c.ecsDrain.metadataURI != "",
	)
}

func (c wsRuntimeConfig) serverOptions() []relayer.Option {
	if !c.decouple.Enabled {
		return nil
	}
	return []relayer.Option{relayer.WithWSReadDecouple(c.decouple)}
}

// serve runs server.Start. With graceful shutdown on, SIGTERM/SIGINT trigger
// GracefulShutdown and serve returns only after it finished; with it off no
// signal handler is installed (unchanged behaviour). With
// NOSTR_RELAY_DRAIN_ON_ECS_STOP=observe|on the target health poller runs
// next to it once the listener exists; with both off, serve is exactly
// server.Start.
func serve(server *relayer.Server, host string, port int, c wsRuntimeConfig, sigs chan os.Signal) error {
	if !c.graceful && !c.ecsDrain.enabled() {
		return server.Start(host, port)
	}
	started := make(chan bool)
	pollCtx, stopPoll := context.WithCancel(context.Background())
	defer stopPoll()
	if c.ecsDrain.enabled() {
		go func() {
			select {
			case <-started:
			case <-pollCtx.Done():
				return
			}
			newTargetHealthPoller(c.ecsDrain, port, server.DrainWebsockets).run(pollCtx)
		}()
	}
	if !c.graceful {
		return server.Start(host, port, started)
	}
	if sigs == nil {
		sigs = make(chan os.Signal, 1)
		signal.Notify(sigs, syscall.SIGTERM, syscall.SIGINT)
	}
	done := make(chan struct{})
	go func() {
		sig := <-sigs
		// a signal that arrives during startup waits until the listener exists
		<-started
		slog.Info("graceful shutdown triggered", "signal", sig.String())
		server.GracefulShutdown(context.Background(), c.shutdown)
		close(done)
	}()
	err := server.Start(host, port, started)
	if err != nil {
		return err
	}
	// Start returns as soon as the listener closes; wait for the drain.
	<-done
	return nil
}

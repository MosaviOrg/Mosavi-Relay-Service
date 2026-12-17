package main

import (
	"context"
	"os"
	"syscall"
	"testing"
	"time"

	"github.com/MosaviOrg/Mosavi-Eventstore"
	"github.com/MosaviOrg/Mosavi-Relay-Service/relayer/v2"
	"github.com/nbd-wtf/go-nostr"
)

func TestWSRuntimeConfigDefaultsOff(t *testing.T) {
	for _, k := range []string{
		"NOSTR_RELAY_WS_READ_DECOUPLE", "NOSTR_RELAY_WS_QUEUE_MAX", "NOSTR_RELAY_WS_QUEUE_MAX_BYTES", "NOSTR_RELAY_WS_MAX_MESSAGE_BYTES", "NOSTR_RELAY_WS_OVERFLOW_DISCONNECT_PER_MIN",
		"NOSTR_RELAY_GRACEFUL_SHUTDOWN", "NOSTR_RELAY_GRACEFUL_SHUTDOWN_WINDOW_SEC", "NOSTR_RELAY_GRACEFUL_SHUTDOWN_BATCHES",
	} {
		t.Setenv(k, "")
	}
	c := loadWSRuntimeConfig()
	if c.decouple.Enabled || c.graceful {
		t.Fatalf("both switches must default to off: %+v", c)
	}
	if opts := c.serverOptions(); opts != nil {
		t.Fatalf("off must add no server options, got %d", len(opts))
	}
	if c.decouple.QueueMax != 64 || c.decouple.OverflowDisconnectPerMin != 600 ||
		c.decouple.QueueMaxBytes != 4<<20 || c.decouple.MaxMessageBytes != relayer.DefaultMaxMessageBytes ||
		c.shutdown.Window != 20*time.Second || c.shutdown.Batches != 10 {
		t.Fatalf("unexpected defaults: %+v", c)
	}
}

func TestWSRuntimeConfigOn(t *testing.T) {
	t.Setenv("NOSTR_RELAY_WS_READ_DECOUPLE", "on")
	t.Setenv("NOSTR_RELAY_WS_QUEUE_MAX", "32")
	t.Setenv("NOSTR_RELAY_WS_OVERFLOW_DISCONNECT_PER_MIN", "0")
	t.Setenv("NOSTR_RELAY_GRACEFUL_SHUTDOWN", "on")
	t.Setenv("NOSTR_RELAY_GRACEFUL_SHUTDOWN_WINDOW_SEC", "15")
	t.Setenv("NOSTR_RELAY_GRACEFUL_SHUTDOWN_BATCHES", "abc") // invalid -> default
	c := loadWSRuntimeConfig()
	if !c.decouple.Enabled || c.decouple.QueueMax != 32 || c.decouple.OverflowDisconnectPerMin != 0 {
		t.Fatalf("decouple: %+v", c.decouple)
	}
	if !c.graceful || c.shutdown.Window != 15*time.Second || c.shutdown.Batches != 10 {
		t.Fatalf("graceful: %+v", c.shutdown)
	}
	if len(c.serverOptions()) != 1 {
		t.Fatal("on must add the decouple option")
	}
}

type nopRelay struct{}

func (nopRelay) Name() string                                             { return "runtime-test" }
func (nopRelay) Init() error                                              { return nil }
func (nopRelay) AcceptEvent(context.Context, *nostr.Event) (bool, string) { return true, "" }
func (nopRelay) Storage(context.Context) eventstore.Store                 { return nil }
func (nopRelay) ReaderStorage(context.Context) eventstore.Store           { return nil }

func TestServeGracefulOnSIGTERM(t *testing.T) {
	srv, err := relayer.NewServer(nopRelay{})
	if err != nil {
		t.Fatal(err)
	}
	c := wsRuntimeConfig{graceful: true, shutdown: relayer.GracefulShutdownConfig{Window: 500 * time.Millisecond, Batches: 2}}
	sigs := make(chan os.Signal, 1)
	sigs <- syscall.SIGTERM // delivered before Start: must wait for the listener
	done := make(chan error, 1)
	go func() { done <- serve(srv, "127.0.0.1", 0, c, sigs) }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("serve: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("serve did not return after SIGTERM")
	}
}

package main

import (
	"encoding/json"
	"testing"

	"github.com/nbd-wtf/go-nostr"
)

func TestParseFanoutMode(t *testing.T) {
	cases := []struct {
		in      string
		want    fanoutMode
		wantErr bool
	}{
		{"", fanoutPubSub, false},
		{"pubsub", fanoutPubSub, false},
		{"dual", fanoutDual, false},
		{"migrate", fanoutMigrate, false},
		{"stream", fanoutStream, false},
		{"Stream", 0, true}, // strict: no case folding, misconfig must fail
		{"both", 0, true},
	}
	for _, c := range cases {
		got, err := parseFanoutMode(c.in)
		if c.wantErr != (err != nil) || (!c.wantErr && got != c.want) {
			t.Fatalf("parseFanoutMode(%q) = %v, %v; want %v, err=%v", c.in, got, err, c.want, c.wantErr)
		}
	}
}

func TestIngestEnvelopeFiltersOwnAndQueues(t *testing.T) {
	r := &Relay{instanceID: "me"}
	r.injectQueue = make(chan injectedEvent, 1)
	own, _ := json.Marshal(redisEventEnvelope{Instance: "me", Event: nostr.Event{ID: "a"}})
	other, _ := json.Marshal(redisEventEnvelope{Instance: "peer", Event: nostr.Event{ID: "b"}, TsUS: 42})
	r.ingestEnvelope(own)
	r.ingestEnvelope(other)
	r.ingestEnvelope([]byte("{broken"))
	if got := r.fanout.RecvTotal.Load(); got != 1 {
		t.Fatalf("RecvTotal = %d, want 1 (own filtered, broken not counted)", got)
	}
	if got := r.fanout.UnmarshalFail.Load(); got != 1 {
		t.Fatalf("UnmarshalFail = %d, want 1", got)
	}
	ie := <-r.injectQueue
	if ie.evt.ID != "b" || ie.publishedUS != 42 {
		t.Fatalf("queued = %+v, want event b with ts 42", ie)
	}
}

func TestStreamIDLess(t *testing.T) {
	cases := []struct {
		a, b string
		want bool
	}{
		{"1-1", "1-2", true},
		{"1-2", "1-1", false},
		{"1-1", "1-1", false},
		{"1-9", "2-0", true},
		{"10-0", "9-99", false}, // numeric, not lexicographic
		{"5", "5-1", true},      // bare ms means seq 0
	}
	for _, c := range cases {
		if got := streamIDLess(c.a, c.b); got != c.want {
			t.Fatalf("streamIDLess(%q,%q) = %v, want %v", c.a, c.b, got, c.want)
		}
	}
}

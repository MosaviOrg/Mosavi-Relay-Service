package main

import (
	"context"
	"strings"
	"testing"

	"github.com/nbd-wtf/go-nostr"
)

func TestParseBlockedPubkeys(t *testing.T) {
	full := strings.Repeat("ab", 32)
	set, invalid := parseBlockedPubkeys(" " + strings.ToUpper(full) + " ,,deadbeef," + strings.Repeat("g", 64) + "," + full + "0")
	if len(set) != 1 || invalid != 3 {
		t.Fatalf("set=%v invalid=%d", set, invalid)
	}
	if _, ok := set[full]; !ok {
		t.Fatalf("upper-case key not normalised: %v", set)
	}
	if set, invalid := parseBlockedPubkeys(""); len(set) != 0 || invalid != 0 {
		t.Fatalf("empty env: set=%v invalid=%d", set, invalid)
	}
}

func envBlockedRelay(t *testing.T, keys string) *Relay {
	t.Helper()
	t.Setenv(envBlockedPubkeys, keys)
	r := newTestRelay(policyModeOff, 1000, 500)
	r.loadBlockedPubkeysFromEnv()
	return r
}

func signed(t *testing.T, sk string) *nostr.Event {
	t.Helper()
	ev := &nostr.Event{Kind: 1, CreatedAt: nostr.Now(), Content: "x", Tags: nostr.Tags{}}
	if err := ev.Sign(sk); err != nil {
		t.Fatal(err)
	}
	return ev
}

func TestEnvBlocklistEvent(t *testing.T) {
	badSK := nostr.GeneratePrivateKey()
	badPK, _ := nostr.GetPublicKey(badSK)
	r := envBlockedRelay(t, strings.ToUpper(badPK))

	if ok, _ := r.AcceptEvent(context.Background(), signed(t, badSK)); ok {
		t.Fatalf("event signed by blocked pubkey was accepted")
	}
	if ok, _ := r.AcceptEvent(context.Background(), signed(t, nostr.GeneratePrivateKey())); !ok {
		t.Fatalf("event from another pubkey was rejected")
	}
}

func TestEnvBlocklistReqAndAuth(t *testing.T) {
	bad := strings.Repeat("f2", 32)
	other := strings.Repeat("0a", 32)
	r := envBlockedRelay(t, bad)
	f := nostr.Filters{{Kinds: []int{1}, Authors: authors(1)}}

	cases := []struct {
		name, header, authed string
		want                 bool
	}{
		{"header", bad, "", false},
		{"header upper-case", strings.ToUpper(bad), "", false},
		{"authed", "", bad, false},
		{"authed other, header blocked", bad, other, false},
		{"authed blocked, header other", other, bad, false},
		{"prefix only is not a match", bad[:8], "", true},
		{"other", other, "", true},
		{"anonymous", "", "", true},
	}
	for _, c := range cases {
		for _, path := range []string{"ws", "http", "count"} {
			ok, reason := r.AcceptReqWithReason(policyCtx(path, c.header), "sub", f, c.authed)
			if ok != c.want {
				t.Fatalf("%s/%s: ok=%v reason=%q", c.name, path, ok, reason)
			}
			if !ok && reason != policyReasonBlocked {
				t.Fatalf("%s/%s: reason=%q", c.name, path, reason)
			}
		}
	}

	if ok, reason := r.AcceptAuth(context.Background(), bad); ok || reason != policyReasonBlocked {
		t.Fatalf("AUTH by blocked pubkey: ok=%v reason=%q", ok, reason)
	}
	if ok, _ := r.AcceptAuth(context.Background(), other); !ok {
		t.Fatalf("AUTH by other pubkey was refused")
	}
}

// Unset env keeps the previous behaviour, and the DB blocklist still works.
func TestEnvBlocklistUnset(t *testing.T) {
	r := envBlockedRelay(t, "")
	if r.envBlockset != nil {
		t.Fatalf("envBlockset set with empty env: %v", r.envBlockset)
	}
	sk := nostr.GeneratePrivateKey()
	pk, _ := nostr.GetPublicKey(sk)
	if ok, _ := r.AcceptEvent(context.Background(), signed(t, sk)); !ok {
		t.Fatalf("event rejected with empty blocklists")
	}
	if ok, _ := r.AcceptAuth(context.Background(), pk); !ok {
		t.Fatalf("AUTH refused with empty blocklists")
	}
	r.blockset[pk] = struct{}{}
	if ok, _ := r.AcceptEvent(context.Background(), signed(t, sk)); ok {
		t.Fatalf("DB blocklist no longer rejects events")
	}
}

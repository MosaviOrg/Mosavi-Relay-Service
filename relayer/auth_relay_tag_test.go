package relayer

import (
	"testing"

	"github.com/nbd-wtf/go-nostr"
)

// resolverRelay accepts relay tags listed in allowed (as the expected URL)
// and refuses everything else.
type resolverRelay struct {
	authOnlyRelay
	allowed map[string]bool
}

func (r *resolverRelay) ExpectedAuthRelayURL(tag string) (string, bool) {
	if r.allowed[tag] {
		return tag, true
	}
	return "", false
}

func signedAuth(t *testing.T, sk string, tags nostr.Tags) nostr.Event {
	t.Helper()
	ev := nostr.Event{Kind: nostr.KindClientAuthentication, CreatedAt: nostr.Now(), Tags: tags}
	if err := ev.Sign(sk); err != nil {
		t.Fatal(err)
	}
	return ev
}

func TestDoAuthRelayTag(t *testing.T) {
	sk := nostr.GeneratePrivateKey()
	pk, _ := nostr.GetPublicKey(sk)
	ch := nostr.Tag{"challenge", authTestChallenge}
	const other = "wss://other.example.com"

	cases := []struct {
		name   string
		relay  Relay
		tags   nostr.Tags
		wantOK bool
	}{
		// SERVICE_URL unset: an empty relay tag used to pass.
		{"empty tag, empty service url", &authOnlyRelay{url: ""}, nostr.Tags{{"relay", ""}, ch}, false},
		{"slash tag, empty service url", &authOnlyRelay{url: ""}, nostr.Tags{{"relay", "/"}, ch}, false},
		// A missing relay tag used to panic inside nip42.ValidateAuthEvent.
		{"missing tag, empty service url", &authOnlyRelay{url: ""}, nostr.Tags{ch}, false},
		{"missing tag, service url set", &authOnlyRelay{url: authTestURL}, nostr.Tags{ch}, false},
		{"relay tag without value", &authOnlyRelay{url: authTestURL}, nostr.Tags{{"relay"}, ch}, false},
		{"real tag, empty service url", &authOnlyRelay{url: ""}, nostr.Tags{{"relay", authTestURL}, ch}, false},
		// unchanged: exact SERVICE_URL comparison
		{"tag matches service url", &authOnlyRelay{url: authTestURL}, nostr.Tags{{"relay", authTestURL}, ch}, true},
		{"tag differs from service url", &authOnlyRelay{url: authTestURL}, nostr.Tags{{"relay", other}, ch}, false},
		// resolver (NOSTR_RELAY_AUTH_RELAY_HOSTS) decides the expected URL
		{"resolver allows", &resolverRelay{allowed: map[string]bool{other: true}}, nostr.Tags{{"relay", other}, ch}, true},
		{"resolver refuses", &resolverRelay{allowed: map[string]bool{}}, nostr.Tags{{"relay", other}, ch}, false},
		{"resolver never sees empty tag", &resolverRelay{allowed: map[string]bool{"": true}}, nostr.Tags{{"relay", ""}, ch}, false},
		// the challenge is still checked after the relay tag is accepted
		{"resolver allows, wrong challenge", &resolverRelay{allowed: map[string]bool{other: true}}, nostr.Tags{{"relay", other}, {"challenge", "nope"}}, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			s, err := NewServer(c.relay)
			if err != nil {
				t.Fatal(err)
			}
			env, authed := runAuth(t, s, signedAuth(t, sk, c.tags))
			if env.OK != c.wantOK {
				t.Fatalf("ok=%v want %v (reason %q)", env.OK, c.wantOK, env.Reason)
			}
			if c.wantOK && authed != pk {
				t.Fatalf("authed=%q want %q", authed, pk)
			}
			if !c.wantOK && (authed != "" || env.Reason != "error: failed to authenticate") {
				t.Fatalf("refused AUTH: authed=%q reason=%q", authed, env.Reason)
			}
		})
	}
}

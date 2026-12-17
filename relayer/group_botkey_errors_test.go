package relayer

import (
	"context"
	"errors"
	"regexp"
	"strings"
	"testing"

	"github.com/nbd-wtf/go-nostr"
)

// go-nostr's key errors contain the private key ("invalid private key: x
// coordinate <key> ..."), characters of it (hex errors) or full public keys.
// The group management code returns fixed errors instead, so neither the
// returned error nor the log line built from it carries key material.
func TestGroupBotKeyErrorsCarryNoKeyMaterial(t *testing.T) {
	s, _ := newTestServer(t, &fakeStore{})
	peer, err := nostr.GetPublicKey(nostr.GeneratePrivateKey())
	if err != nil {
		t.Fatal(err)
	}
	hexRun := regexp.MustCompile(`[0-9a-fA-F]{16,}`)
	badKeys := map[string]string{
		"zero":       strings.Repeat("0", 64),
		"at order n": "fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141",
		"all f":      strings.Repeat("f", 64),
		"not hex":    "q" + strings.Repeat("7", 63),
	}
	check := func(t *testing.T, key string, err, want error) {
		t.Helper()
		if !errors.Is(err, want) {
			t.Fatalf("err = %v, want %v", err, want)
		}
		msg := err.Error()
		if strings.Contains(msg, key) || strings.Contains(msg, peer) || hexRun.MatchString(msg) || strings.Contains(msg, "'q'") {
			t.Fatalf("error carries key material: %q", msg)
		}
	}
	for name, key := range badKeys {
		t.Run(name, func(t *testing.T) {
			_, err := s.decryptMessageWithNIP44("payload", key, peer)
			check(t, key, err, errConversationKey)
			_, err = s.decryptMessage("nip44_payload", key, peer)
			check(t, key, err, errConversationKey)
			_, err = s.encryptContentWithNIP44("content", key, peer)
			check(t, key, err, errConversationKey)
			if name == "not hex" {
				// nip04 decodes the key as hex first
				_, err = s.decryptMessage("abc?iv=def", key, peer)
				check(t, key, err, errConversationKey)
				err = s.publishShareableStatusEvent(context.Background(), "group-x", true, key)
				check(t, key, err, errBotPubkey)
			}
		})
	}
	// an invalid peer key: the go-nostr error would quote it in full
	_, err = s.decryptMessageWithNIP44("payload", nostr.GeneratePrivateKey(), "zz"+peer[2:])
	if !errors.Is(err, errConversationKey) || strings.Contains(err.Error(), peer[2:]) {
		t.Fatalf("invalid peer key: err = %v", err)
	}
}

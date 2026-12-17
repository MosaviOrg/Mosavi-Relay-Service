package main

import (
	"regexp"
	"strings"
	"testing"

	"github.com/nbd-wtf/go-nostr"
)

// The group bot key is checked at start-up; an invalid key is refused with
// an error that contains nothing of the key.
func TestNormalizeBotPrivateKey(t *testing.T) {
	valid := nostr.GeneratePrivateKey()
	got, err := normalizeBotPrivateKey("  " + strings.ToUpper(valid) + "\n")
	if err != nil || got != valid {
		t.Fatalf("valid key: got %q err %v, want the lower-case key", got, err)
	}

	hex64 := regexp.MustCompile(`[0-9a-fA-F]{16,}`)
	invalid := map[string]string{
		"zero":          strings.Repeat("0", 64),
		"order n":       "fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141",
		"above n":       "fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364142",
		"all f":         strings.Repeat("f", 64),
		"too short":     valid[:63],
		"too long":      valid + "0",
		"not hex":       "g" + valid[1:],
		"npub-like":     "nsec1" + valid[:59],
		"unicode digit": "\u0661" + valid[2:],
	}
	for name, key := range invalid {
		t.Run(name, func(t *testing.T) {
			_, err := normalizeBotPrivateKey(key)
			if err != errBotKeyInvalid {
				t.Fatalf("err = %v, want errBotKeyInvalid", err)
			}
			msg := err.Error()
			if strings.Contains(msg, key) || hex64.MatchString(msg) || strings.Contains(msg, "'g'") {
				t.Fatalf("error leaks key material: %q", msg)
			}
		})
	}
}

package main

import (
	"encoding/hex"
	"errors"
	"math/big"
	"strings"
)

// secp256k1N is the order of the secp256k1 group: a private key k must
// satisfy 0 < k < n.
var secp256k1N, _ = new(big.Int).SetString("fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141", 16)

// errBotKeyInvalid never contains the configured value or characters of it.
var errBotKeyInvalid = errors.New("BOT_PRIVATE_KEY (-bot-private-key) must be 64 hex characters encoding a secp256k1 private key (0 < k < n)")

// normalizeBotPrivateKey checks the group bot key at start-up and returns it
// in lower case. An invalid key stops the relay instead of failing later in
// go-nostr, whose errors for such keys contain the key itself.
func normalizeBotPrivateKey(key string) (string, error) {
	key = strings.TrimSpace(key)
	if len(key) != 64 {
		return "", errBotKeyInvalid
	}
	b, err := hex.DecodeString(key)
	if err != nil {
		// err is not used: hex errors quote the offending character
		return "", errBotKeyInvalid
	}
	k := new(big.Int).SetBytes(b)
	if k.Sign() == 0 || k.Cmp(secp256k1N) >= 0 {
		return "", errBotKeyInvalid
	}
	return strings.ToLower(key), nil
}

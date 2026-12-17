// Package logmask shortens user identifiers before they are written to a log.
//
// Logging rule of this project: user content, keys, tokens, signatures, IP addresses and contact
// details are never logged; a user public key is logged only in the shortened form returned by Pubkey.
package logmask

// Pubkey returns the form of a user public key (hex or bech32) that may appear in a log:
// its first 4 and last 4 characters. Empty input stays empty; anything of 8 characters or fewer,
// or anything that is not plain ASCII, is fully masked.
func Pubkey(s string) string {
	if s == "" {
		return ""
	}
	if len(s) <= 8 {
		return "****"
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 0x21 || s[i] > 0x7e {
			return "****"
		}
	}
	return s[:4] + "..." + s[len(s)-4:]
}

// Pubkeys applies Pubkey to every element of list.
func Pubkeys(list []string) []string {
	if list == nil {
		return nil
	}
	out := make([]string, len(list))
	for i, s := range list {
		out[i] = Pubkey(s)
	}
	return out
}

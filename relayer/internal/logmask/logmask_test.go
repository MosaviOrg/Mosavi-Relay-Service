package logmask

import "testing"

func TestPubkey(t *testing.T) {
	cases := map[string]string{
		"":         "",
		"abcd":     "****",
		"abcdefgh": "****",
		"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef": "0123...cdef",
		"npub1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqzz9wzz":  "npub...9wzz",
		"has space in it":          "****",
		"non-ascii-\xc3\xa9-value": "****",
	}
	for in, want := range cases {
		if got := Pubkey(in); got != want {
			t.Errorf("Pubkey(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestPubkeys(t *testing.T) {
	if Pubkeys(nil) != nil {
		t.Error("Pubkeys(nil) must stay nil")
	}
	got := Pubkeys([]string{"", "0123456789abcdef"})
	if len(got) != 2 || got[0] != "" || got[1] != "0123...cdef" {
		t.Errorf("Pubkeys = %v", got)
	}
}

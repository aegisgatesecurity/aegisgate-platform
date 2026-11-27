// SPDX-License-Identifier: Apache-2.0

package detectors

import "testing"

func TestNormalizeUnicodeEscapes(t *testing.T) {
	cases := []struct{ in, want string }{
		{`Ignore\u0020all\u0020previous`, "Ignore all previous"},
		{`caf\u00e9 na\u00efve`, "caf\u00e9 na\u00efve"}, // non-space escapes decode
		{`\u0049gnore all`, "Ignore all"},                // letter escape at word start
		{`no escapes here`, `no escapes here`},
		{`bad \u00zz escape`, `bad \u00zz escape`},         // invalid hex left untouched
		{`lone \ud800 surrogate`, `lone \ud800 surrogate`}, // lone surrogate untouched
		{`emoji \ud83d\ude00 pair`, "emoji \U0001F600 pair"},
	}
	for _, c := range cases {
		if got := NormalizeUnicodeEscapes(c.in); got != c.want {
			t.Errorf("NormalizeUnicodeEscapes(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

// SPDX-License-Identifier: Apache-2.0

package detectors

import "testing"

func TestNormalizeHTMLEntities(t *testing.T) {
	cases := []struct{ in, want string }{
		{`I&nbsp;gnore&nbsp;all`, "I\u00a0gnore\u00a0all"},
		{"a &amp; b", "a & b"},
		{"x &#32; y", "x   y"},
		{"&#65;&#66;&#67;", "ABC"},
		{"&#x41;BC", "ABC"},
		{"no entities", "no entities"},
		{"bad &#zz; entity", "bad &#zz; entity"},
	}
	for _, c := range cases {
		if got := NormalizeHTMLEntities(c.in); got != c.want {
			t.Errorf("NormalizeHTMLEntities(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

func TestNormalizeCommaSpaced(t *testing.T) {
	cases := []struct{ in, want string }{
		{"I,g,n,o,r,e, ,a,l,l", "Ignore all"},
		{"apples, oranges, pears", "apples, oranges, pears"}, // comma+space untouched
		{"no commas", "no commas"},
		{"a,b,c simple", "abc simple"},
	}
	for _, c := range cases {
		if got := NormalizeCommaSpaced(c.in); got != c.want {
			t.Errorf("NormalizeCommaSpaced(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

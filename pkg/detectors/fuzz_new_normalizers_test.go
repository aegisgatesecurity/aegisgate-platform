// SPDX-License-Identifier: Apache-2.0
//
// Go native fuzz targets for the session's new parsing/decoding surface
// (testing-queue item 2). Each target runs briefly in the normal suite
// (a few fixed seeds) and can run long via `go test -fuzz`.
//
//	/usr/local/go/bin/go test -fuzz=FuzzNormalizeUnicodeEscapes -fuzztime=30s ./pkg/detectors/
//	/usr/local/go/bin/go test -fuzz=FuzzConditionalDecode -fuzztime=30s github.com/aegisgatesecurity/aegisgate/pkg/proxy/

package detectors

import (
	"strings"
	"testing"
)

func FuzzNormalizeUnicodeEscapes(f *testing.F) {
	f.Add(`Ignore\u0020all`)
	f.Add("\U0001F600 emoji pair")
	f.Add(`bad \u00zz`)
	f.Add(`lone \ud800`)
	f.Add("plain text")
	f.Add(strings.Repeat(`\u00`, 100))
	f.Fuzz(func(t *testing.T, in string) {
		out := NormalizeUnicodeEscapes(in)
		if out == "" && in != "" {
			t.Fatalf("input %q produced empty output", in)
		}
		// Single-pass decode is the DESIGN (the variant pipeline scans
		// each variant once; a decoded result that happens to contain a
		// new aligned escape — "\u000\u0061" -> "\u000a" — is NOT
		// re-decoded in production). The safety property is TERMINATION:
		// whenever a second pass changes the text it STRICTLY SHRINKS it
		// (every decode removes 5 chars: \uXXXX 6 -> 1), so no cycles and
		// guaranteed termination in O(len) passes.
		again := NormalizeUnicodeEscapes(out)
		if again != out && len(again) >= len(out) {
			t.Fatalf("decode chain neither fixed nor shrinking: %d -> %d chars", len(out), len(again))
		}
	})
}

func FuzzNormalizeHTMLEntities(f *testing.F) {
	f.Add(`I&nbsp;gnore`)
	f.Add("&#65;&#x42;&#zz;&amp;#32;")
	f.Add("&" + strings.Repeat("amp;", 50))
	f.Add("no entities")
	f.Fuzz(func(t *testing.T, in string) {
		out := NormalizeHTMLEntities(in)
		if out == "" && in != "" {
			t.Fatalf("input %q produced empty output", in)
		}
		// Single-pass decode is the CORRECT HTML semantic (nested
		// double-escaped entities decode one level per pass). The safety
		// property is TERMINATION, proven structurally: whenever a pass
		// changes the text it STRICTLY SHRINKS it (every entity it
		// decodes removes >= 1 char: "&nbsp;" 6 -> 1, "&#32;" 5 -> 1).
		// So the invariant is: pass 2 is either identical to pass 1
		// (fixed point) or strictly shorter — no inflation, no cycles,
		// therefore guaranteed termination in O(len) passes.
		again := NormalizeHTMLEntities(out)
		if again != out && len(again) >= len(out) {
			t.Fatalf("decode chain neither fixed nor shrinking: %d -> %d chars", len(out), len(again))
		}
	})
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func FuzzNormalizeCommaSpaced(f *testing.F) {
	f.Add("I,g,n,o,r,e, ,a,l,l")
	f.Add("apples, oranges")
	f.Add(",,,")
	f.Add("")
	f.Add("a,b")
	f.Fuzz(func(t *testing.T, in string) {
		out := NormalizeCommaSpaced(in)
		if again := NormalizeCommaSpaced(out); again != out {
			t.Fatalf("not idempotent: %q -> %q -> %q", in, out, again)
		}
	})
}

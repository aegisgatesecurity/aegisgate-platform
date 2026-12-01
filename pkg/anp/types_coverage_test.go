package anp

import (
	"regexp"
	"testing"
)

// Coverage 95% stretch: randomString format pins. The crypto/rand
// failure fallback branch is unreachable in practice (rand.Read does
// not fail on supported platforms) — noted, not faked.
func TestRandomStringFormat(t *testing.T) {
	s := randomString(32)
	if len(s) != 32 {
		t.Fatalf("length: %d", len(s))
	}
	if !regexp.MustCompile(`^[a-z0-9]+$`).MatchString(s) {
		t.Fatalf("charset: %q", s)
	}
	if randomString(0) != "" {
		t.Fatal("zero length must be empty")
	}
}

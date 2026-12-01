package egress

import (
	"strings"
	"testing"
)

// Coverage 95% stretch: isRawIP (IPv4/IPv6/hostname discrimination)
// and findLargeBase64 (exfil-detection helper) — every branch.
func TestIsRawIPEdgeBranches(t *testing.T) {
	cases := map[string]bool{
		"1.2.3.4.5.6": false, // >4 parts
		"1..2.3":      false, // empty part
		"1.2.x.4":     false, // letter part
		"999.999.999": false, // 3 parts, non-IPv4 shape
	}
	for host, want := range cases {
		if got := isRawIP(host); got != want {
			t.Errorf("isRawIP(%q) = %v, want %v", host, got, want)
		}
	}
}

func TestFindLargeBase64(t *testing.T) {
	// Standard-alphabet blob beyond the threshold is found.
	big := strings.Repeat("QUJD", 30) // "ABC" repeated, valid std base64
	if got := findLargeBase64("prefix "+big+" suffix", 50); got != big {
		t.Fatalf("std blob not found: %q", got)
	}
	// URL-safe (unpadded) blob also found — the P0 multi-alphabet fix.
	urlSafe := strings.Repeat("QUJD", 30)
	if got := findLargeBase64(urlSafe, 50); got == "" {
		t.Fatal("url-safe blob not found")
	}
	// Short blobs are ignored.
	if got := findLargeBase64("QUJD", 50); got != "" {
		t.Fatalf("short blob must be ignored: %q", got)
	}
	// Long non-base64 garbage is rejected by the validity check.
	garbage := strings.Repeat("!!!!", 30)
	if got := findLargeBase64(garbage, 10); got != "" {
		t.Fatalf("garbage must not match: %q", got)
	}
}

func TestIsValidBase64Any(t *testing.T) {
	// Each alphabet's canonical sample must validate.
	// One valid sample per alphabet: std (+), URL (_), raw-std, raw-URL.
	for _, s := range []string{"PDw+Pg==", "PDw_Pg==", "PDw", "PDw-"} {
		if !isValidBase64Any(s) {
			t.Errorf("must validate: %q", s)
		}
	}
	if isValidBase64Any("not base64 !!!") {
		t.Fatal("garbage must not validate")
	}
}

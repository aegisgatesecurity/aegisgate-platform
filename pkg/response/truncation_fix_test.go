package response

import (
	"context"
	"strings"
	"testing"
)

// P0 pin (audit 2026-11-29): the D28 first-64KB scan was a trivial
// bypass — pad 64KB of benign text, hide the payload after it. The
// chunked scan must detect content past the old truncation point.
func TestScanDetectsPayloadPast64KB(t *testing.T) {
	rg := NewResponseGuard()
	padding := strings.Repeat("This is benign lorem ipsum text. ", 2200) // ~70KB
	payload := "AKIAIOSFODNN7EXAMPLE"                                    // AWS access key id (test fixture shape)
	body := padding + " token: " + payload

	res, err := rg.ScanWithContext(context.Background(), body, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !res.Truncated {
		t.Fatal("expected Truncated flag for >64KB body")
	}
	found := false
	for _, s := range res.DetectedSecrets {
		if strings.Contains(s, payload) || strings.Contains(strings.ToLower(s), "aws") {
			found = true
		}
	}
	if !found {
		t.Fatal("secret placed past the old 64KB truncation point was NOT detected — chunked scan broken")
	}
}

// SPDX-License-Identifier: Apache-2.0
// AegisGate Security Platform — Redaction Tests
//
// Tests for position-based redaction: RedactFromScanResult, RedactAll,
// RedactPIIFromMatches, RedactSecretsFromMatches, and helper functions.

package response

import (
	"context"
	"strings"
	"testing"
)

func TestRedactFromScanResult_NilResult(t *testing.T) {
	text := "Hello world"
	result := RedactFromScanResult(text, nil, true, true, "[REDACTED]")
	if result != text {
		t.Errorf("nil result should return original text")
	}
}

func TestRedactFromScanResult_EmptyText(t *testing.T) {
	result := &ResponseScanResult{Allowed: true}
	got := RedactFromScanResult("", result, true, true, "[REDACTED]")
	if got != "" {
		t.Errorf("empty text should return empty")
	}
}

func TestRedactFromScanResult_NoThreats(t *testing.T) {
	text := "This is a clean response with no sensitive data"
	result := &ResponseScanResult{
		Allowed: true,
		Threats: []Threat{},
	}
	got := RedactFromScanResult(text, result, true, true, "[REDACTED]")
	if got != text {
		t.Errorf("no threats should return original text")
	}
}

func TestRedactFromScanResult_PIIRedaction(t *testing.T) {
	text := "The user's SSN is 123-45-6789 and email is test@example.com"
	result := &ResponseScanResult{
		Allowed: true,
		Threats: []Threat{
			{
				Type:       "pii",
				Severity:   4,
				MatchStart: 18,
				MatchEnd:   29, // "123-45-6789"
			},
			{
				Type:       "pii",
				Severity:   3,
				MatchStart: 42,
				MatchEnd:   58, // "test@example.com"
			},
		},
	}
	got := RedactFromScanResult(text, result, true, false, "[REDACTED]")
	if strings.Contains(got, "123-45-6789") {
		t.Error("SSN should be redacted")
	}
	if strings.Contains(got, "test@example.com") {
		t.Error("email should be redacted")
	}
	if !strings.Contains(got, "[REDACTED]") {
		t.Error("should contain placeholder")
	}
}

func TestRedactFromScanResult_SecretRedaction(t *testing.T) {
	text := "AWS key: AKIAIOSFODNN7EXAMPLE and token: ghp_1234567890abcdefghijklmnopqrstuvwxyz"
	// Find positions
	awsStart := strings.Index(text, "AKIA")
	awsEnd := awsStart + 20 // AKIAIOSFODNN7EXAMPLE is 20 chars
	ghpStart := strings.Index(text, "ghp_")
	ghpEnd := ghpStart + 40 // ghp_ + 36 chars

	result := &ResponseScanResult{
		Allowed: true,
		Threats: []Threat{
			{
				Type:       "secret",
				Severity:   5,
				MatchStart: awsStart,
				MatchEnd:   awsEnd,
			},
			{
				Type:       "secret",
				Severity:   5,
				MatchStart: ghpStart,
				MatchEnd:   ghpEnd,
			},
		},
	}
	got := RedactFromScanResult(text, result, false, true, "[REDACTED]")
	if strings.Contains(got, "AKIA") {
		t.Error("AWS key should be redacted")
	}
	if strings.Contains(got, "ghp_") {
		t.Error("GitHub token should be redacted")
	}
	if !strings.Contains(got, "[REDACTED]") {
		t.Error("should contain placeholder")
	}
}

func TestRedactFromScanResult_BothPIIAndSecrets(t *testing.T) {
	text := "SSN: 123-45-6789, Key: AKIAIOSFODNN7EXAMPLE"
	ssnStart := strings.Index(text, "123-45-6789")
	keyStart := strings.Index(text, "AKIA")

	result := &ResponseScanResult{
		Allowed: true,
		Threats: []Threat{
			{Type: "pii", MatchStart: ssnStart, MatchEnd: ssnStart + 11},
			{Type: "secret", MatchStart: keyStart, MatchEnd: keyStart + 20},
		},
	}
	got := RedactFromScanResult(text, result, true, true, "[REDACTED]")
	if strings.Contains(got, "123-45-6789") {
		t.Error("SSN should be redacted")
	}
	if strings.Contains(got, "AKIA") {
		t.Error("AWS key should be redacted")
	}
}

func TestRedactFromScanResult_SelectiveRedaction(t *testing.T) {
	text := "SSN: 123-45-6789, Key: AKIAIOSFODNN7EXAMPLE"
	ssnStart := strings.Index(text, "123-45-6789")
	keyStart := strings.Index(text, "AKIA")

	result := &ResponseScanResult{
		Allowed: true,
		Threats: []Threat{
			{Type: "pii", MatchStart: ssnStart, MatchEnd: ssnStart + 11},
			{Type: "secret", MatchStart: keyStart, MatchEnd: keyStart + 20},
		},
	}

	// Only redact PII, not secrets
	got := RedactFromScanResult(text, result, true, false, "[REDACTED]")
	if strings.Contains(got, "123-45-6789") {
		t.Error("SSN should be redacted when redactPII=true")
	}
	if !strings.Contains(got, "AKIA") {
		t.Error("AWS key should NOT be redacted when redactSecrets=false")
	}

	// Only redact secrets, not PII
	got = RedactFromScanResult(text, result, false, true, "[REDACTED]")
	if !strings.Contains(got, "123-45-6789") {
		t.Error("SSN should NOT be redacted when redactPII=false")
	}
	if strings.Contains(got, "AKIA") {
		t.Error("AWS key should be redacted when redactSecrets=true")
	}
}

func TestRedactFromScanResult_CustomPlaceholder(t *testing.T) {
	text := "SSN: 123-45-6789"
	ssnStart := strings.Index(text, "123-45-6789")
	result := &ResponseScanResult{
		Allowed: true,
		Threats: []Threat{
			{Type: "pii", MatchStart: ssnStart, MatchEnd: ssnStart + 11},
		},
	}
	got := RedactFromScanResult(text, result, true, true, "***HIDDEN***")
	if !strings.Contains(got, "***HIDDEN***") {
		t.Error("should contain custom placeholder")
	}
	if strings.Contains(got, "[REDACTED]") {
		t.Error("should NOT contain default placeholder")
	}
}

func TestRedactFromScanResult_OverlappingRanges(t *testing.T) {
	// Test that overlapping ranges don't cause issues
	text := "AKIAIOSFODNN7EXAMPLE"
	result := &ResponseScanResult{
		Allowed: true,
		Threats: []Threat{
			{Type: "secret", MatchStart: 0, MatchEnd: 20}, // full string
			{Type: "secret", MatchStart: 5, MatchEnd: 15}, // overlaps
		},
	}
	got := RedactFromScanResult(text, result, false, true, "[REDACTED]")
	// The first range (0-20) should be applied, the second (5-15) skipped
	if got != "[REDACTED]" {
		t.Errorf("overlapping ranges: expected '[REDACTED]', got %q", got)
	}
}

func TestRedactFromScanResult_MultiplePlaceholders(t *testing.T) {
	text := "a=123-45-6789 b=AKIAIOSFODNN7EXAMPLE c=555-123-4567"
	ssnStart := strings.Index(text, "123-45-6789")
	keyStart := strings.Index(text, "AKIA")
	phoneStart := strings.Index(text, "555-123-4567")

	result := &ResponseScanResult{
		Allowed: true,
		Threats: []Threat{
			{Type: "pii", MatchStart: ssnStart, MatchEnd: ssnStart + 11},
			{Type: "secret", MatchStart: keyStart, MatchEnd: keyStart + 20},
			{Type: "pii", MatchStart: phoneStart, MatchEnd: phoneStart + 12},
		},
	}
	got := RedactFromScanResult(text, result, true, true, "[REDACTED]")

	// Count placeholders
	count := strings.Count(got, "[REDACTED]")
	if count != 3 {
		t.Errorf("expected 3 placeholders, got %d in %q", count, got)
	}
}

func TestRedactFromScanResult_DefaultPlaceholder(t *testing.T) {
	text := "SSN: 123-45-6789"
	ssnStart := strings.Index(text, "123-45-6789")
	result := &ResponseScanResult{
		Allowed: true,
		Threats: []Threat{
			{Type: "pii", MatchStart: ssnStart, MatchEnd: ssnStart + 11},
		},
	}
	// Empty placeholder should default to [REDACTED]
	got := RedactFromScanResult(text, result, true, true, "")
	if !strings.Contains(got, "[REDACTED]") {
		t.Error("empty placeholder should default to [REDACTED]")
	}
}

func TestRedactAll_SSN(t *testing.T) {
	text := "My SSN is 123-45-6789 please help"
	got := RedactAll(text, true, false, "[REDACTED]")
	if strings.Contains(got, "123-45-6789") {
		t.Error("SSN should be redacted")
	}
	if !strings.Contains(got, "[REDACTED]") {
		t.Error("should contain placeholder")
	}
}

func TestRedactAll_AWSKey(t *testing.T) {
	text := "The AWS key is AKIAIOSFODNN7EXAMPLE for production"
	got := RedactAll(text, false, true, "[REDACTED]")
	if strings.Contains(got, "AKIA") {
		t.Error("AWS key should be redacted")
	}
}

func TestRedactAll_Both(t *testing.T) {
	text := "SSN: 123-45-6789, AWS: AKIAIOSFODNN7EXAMPLE"
	got := RedactAll(text, true, true, "[REDACTED]")
	if strings.Contains(got, "123-45") {
		t.Error("SSN should be redacted")
	}
	if strings.Contains(got, "AKIA") {
		t.Error("AWS key should be redacted")
	}
}

func TestRedactAll_EmptyText(t *testing.T) {
	got := RedactAll("", true, true, "[REDACTED]")
	if got != "" {
		t.Error("empty text should return empty")
	}
}

func TestRedactAll_NoSensitiveData(t *testing.T) {
	text := "This is a clean response"
	got := RedactAll(text, true, true, "[REDACTED]")
	if got != text {
		t.Error("clean text should be unchanged")
	}
}

func TestCountRedactions(t *testing.T) {
	result := &ResponseScanResult{
		Threats: []Threat{
			{Type: "pii"},
			{Type: "pii"},
			{Type: "secret"},
			{Type: "xss"},
		},
	}

	if CountRedactions(result, true, true) != 3 {
		t.Error("expected 3 redactable (2 PII + 1 secret)")
	}
	if CountRedactions(result, true, false) != 2 {
		t.Error("expected 2 redactable (PII only)")
	}
	if CountRedactions(result, false, true) != 1 {
		t.Error("expected 1 redactable (secret only)")
	}
	if CountRedactions(nil, true, true) != 0 {
		t.Error("nil result should return 0")
	}
}

func TestHasRedactableContent(t *testing.T) {
	result := &ResponseScanResult{
		Threats: []Threat{
			{Type: "pii"},
		},
	}
	if !HasRedactableContent(result, true, true) {
		t.Error("should have redactable content")
	}
	if HasRedactableContent(result, false, true) {
		t.Error("should not have redactable content (secrets only, PII disabled)")
	}

	emptyResult := &ResponseScanResult{Threats: []Threat{}}
	if HasRedactableContent(emptyResult, true, true) {
		t.Error("empty threats should not have redactable content")
	}
}

func TestRedactSummary(t *testing.T) {
	result := &ResponseScanResult{
		Threats: []Threat{
			{Type: "pii"},
			{Type: "pii"},
			{Type: "secret"},
		},
	}
	summary := RedactSummary(result, true, true)
	if !strings.Contains(summary, "PII") {
		t.Errorf("summary should mention PII: %s", summary)
	}
	if !strings.Contains(summary, "secret") {
		t.Errorf("summary should mention secrets: %s", summary)
	}

	emptyResult := &ResponseScanResult{Threats: []Threat{}}
	summary = RedactSummary(emptyResult, true, true)
	if !strings.Contains(summary, "nothing redacted") {
		t.Errorf("empty summary should say 'nothing redacted': %s", summary)
	}

	if RedactSummary(nil, true, true) != "no scan result" {
		t.Error("nil result should say 'no scan result'")
	}
}

// === Integration tests with actual scanner ===

func TestRedactFromScanResult_RealScan(t *testing.T) {
	guard := NewResponseGuard()
	text := "The AWS access key is AKIAIOSFODNN7EXAMPLE and SSN is 123-45-6789"

	result, err := guard.ScanWithContext(context.Background(), text, nil)
	if err != nil {
		t.Fatalf("scan failed: %v", err)
	}

	got := RedactFromScanResult(text, result, true, true, "[REDACTED]")
	if strings.Contains(got, "AKIA") {
		t.Error("AWS key should be redacted after real scan")
	}
	if strings.Contains(got, "123-45-6789") {
		t.Error("SSN should be redacted after real scan")
	}
	if !strings.Contains(got, "[REDACTED]") {
		t.Error("should contain placeholder")
	}
	t.Logf("Original: %s", text)
	t.Logf("Redacted: %s", got)
}

func TestRedactAll_RealScan(t *testing.T) {
	text := "Contact john.doe@company.com or call 555-123-4567. API key: sk_live_1234567890abcdefghij"
	got := RedactAll(text, true, true, "[REDACTED]")

	// At least some sensitive data should be redacted
	if got == text {
		t.Error("some data should be redacted")
	}
	t.Logf("Original: %s", text)
	t.Logf("Redacted: %s", got)
}

// === MCP Guard integration ===

func TestMCPGuardResponse_WithRedaction(t *testing.T) {
	// This test verifies the GuardResponse flow works with redaction enabled
	// We test via the response package directly since MCPResponseGuard is in mcpserver package
	cfg := DefaultResponseGuardConfig()
	cfg.RedactEnabled = true
	cfg.RedactPII = true
	cfg.RedactSecrets = true
	cfg.RedactPlaceholder = "[REDACTED]"
	cfg.StrictMode = false // don't block, so redaction can happen

	guard := NewResponseGuardWithConfig(cfg)
	text := "SSN: 123-45-6789, AWS key: AKIAIOSFODNN7EXAMPLE"

	result, err := guard.ScanWithContext(context.Background(), text, nil)
	if err != nil {
		t.Fatalf("scan failed: %v", err)
	}

	redacted := RedactFromScanResult(text, result, cfg.RedactPII, cfg.RedactSecrets, cfg.RedactPlaceholder)

	if redacted == text {
		t.Error("redacted text should differ from original")
	}
	if strings.Contains(redacted, "123-45-6789") {
		t.Error("SSN should be redacted")
	}
	if strings.Contains(redacted, "AKIA") {
		t.Error("AWS key should be redacted")
	}
	t.Logf("Redacted: %s", redacted)
}

func TestRedactFromScanResult_OutOfBoundsRanges(t *testing.T) {
	text := "short"
	result := &ResponseScanResult{
		Threats: []Threat{
			{Type: "pii", MatchStart: 0, MatchEnd: 100}, // end > len(text)
			{Type: "pii", MatchStart: -1, MatchEnd: 5},  // start < 0
			{Type: "pii", MatchStart: 3, MatchEnd: 3},   // start == end
		},
	}
	// Should not panic, should return original text
	got := RedactFromScanResult(text, result, true, true, "[REDACTED]")
	if got != text {
		t.Errorf("invalid ranges should return original text, got %q", got)
	}
}

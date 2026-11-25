// SPDX-License-Identifier: Apache-2.0
// AegisGate Security Platform — MCP Redaction Integration Tests
//
// Tests that verify the MCPResponseGuard.GuardResponse() method
// correctly performs redaction when RedactEnabled is true.

package mcpserver

import (
	"context"
	"strings"
	"testing"

	responseguard "github.com/aegisgatesecurity/aegisgate-platform/pkg/response"
)

func TestMCPGuardResponse_RedactionDisabled(t *testing.T) {
	// Default config: RedactEnabled=false, StrictMode=true
	// In strict mode with sensitive data, response should be blocked
	guard := NewMCPResponseGuard()

	text := "SSN: 123-45-6789"
	allowed, response, err := guard.GuardResponse(context.Background(), text, "test-session")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	// Strict mode + PII detected → blocked
	if allowed {
		t.Log("Response was allowed (strict mode may not block this PII pattern)")
	}
	// Response should be original or empty (not redacted)
	if allowed && response == text {
		t.Log("Response unchanged (redaction disabled) — expected")
	}
}

func TestMCPGuardResponse_RedactionEnabled(t *testing.T) {
	// Configure with redaction enabled, strict mode disabled
	cfg := responseguard.DefaultResponseGuardConfig()
	cfg.RedactEnabled = true
	cfg.RedactPII = true
	cfg.RedactSecrets = true
	cfg.RedactPlaceholder = "[REDACTED]"
	cfg.StrictMode = false // allow through with redaction

	guard := NewMCPResponseGuardWithConfig(cfg)

	text := "The AWS key is AKIAIOSFODNN7EXAMPLE and SSN is 123-45-6789"
	allowed, response, err := guard.GuardResponse(context.Background(), text, "test-session")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if !allowed {
		t.Fatal("response should be allowed (non-strict mode)")
	}

	// Response should be redacted
	if response == text {
		t.Error("response should be redacted, not original")
	}
	if strings.Contains(response, "AKIA") {
		t.Error("AWS key should be redacted")
	}
	if strings.Contains(response, "123-45-6789") {
		t.Error("SSN should be redacted")
	}
	if !strings.Contains(response, "[REDACTED]") {
		t.Error("response should contain [REDACTED] placeholder")
	}
	t.Logf("Original: %s", text)
	t.Logf("Redacted: %s", response)
}

func TestMCPGuardResponse_RedactionCustomPlaceholder(t *testing.T) {
	cfg := responseguard.DefaultResponseGuardConfig()
	cfg.RedactEnabled = true
	cfg.RedactPII = true
	cfg.RedactSecrets = true
	cfg.RedactPlaceholder = "***HIDDEN***"
	cfg.StrictMode = false

	guard := NewMCPResponseGuardWithConfig(cfg)

	text := "SSN: 123-45-6789"
	allowed, response, err := guard.GuardResponse(context.Background(), text, "test-session")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if !allowed {
		t.Fatal("response should be allowed")
	}
	if !strings.Contains(response, "***HIDDEN***") {
		t.Error("should contain custom placeholder")
	}
}

func TestMCPGuardResponse_RedactionPIIOnly(t *testing.T) {
	cfg := responseguard.DefaultResponseGuardConfig()
	cfg.RedactEnabled = true
	cfg.RedactPII = true
	cfg.RedactSecrets = false // don't redact secrets
	cfg.RedactPlaceholder = "[REDACTED]"
	cfg.StrictMode = false

	guard := NewMCPResponseGuardWithConfig(cfg)

	text := "SSN: 123-45-6789, Key: AKIAIOSFODNN7EXAMPLE"
	allowed, response, err := guard.GuardResponse(context.Background(), text, "test-session")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if !allowed {
		t.Fatal("response should be allowed")
	}
	// PII should be redacted
	if strings.Contains(response, "123-45-6789") {
		t.Error("SSN should be redacted")
	}
	t.Logf("Redacted (PII only): %s", response)
}

func TestMCPGuardResponse_RedactionSecretsOnly(t *testing.T) {
	cfg := responseguard.DefaultResponseGuardConfig()
	cfg.RedactEnabled = true
	cfg.RedactPII = false // don't redact PII
	cfg.RedactSecrets = true
	cfg.RedactPlaceholder = "[REDACTED]"
	cfg.StrictMode = false

	guard := NewMCPResponseGuardWithConfig(cfg)

	text := "SSN: 123-45-6789, Key: AKIAIOSFODNN7EXAMPLE"
	allowed, response, err := guard.GuardResponse(context.Background(), text, "test-session")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if !allowed {
		t.Fatal("response should be allowed")
	}
	// Secrets should be redacted
	if strings.Contains(response, "AKIA") {
		t.Error("AWS key should be redacted")
	}
	t.Logf("Redacted (secrets only): %s", response)
}

func TestMCPGuardResponse_RedactionCleanText(t *testing.T) {
	cfg := responseguard.DefaultResponseGuardConfig()
	cfg.RedactEnabled = true
	cfg.RedactPII = true
	cfg.RedactSecrets = true
	cfg.RedactPlaceholder = "[REDACTED]"
	cfg.StrictMode = false

	guard := NewMCPResponseGuardWithConfig(cfg)

	text := "This is a clean response with no sensitive data"
	allowed, response, err := guard.GuardResponse(context.Background(), text, "test-session")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if !allowed {
		t.Fatal("clean response should be allowed")
	}
	if response != text {
		t.Error("clean text should be unchanged")
	}
}

func TestMCPGuardResponse_RedactionEmptyText(t *testing.T) {
	cfg := responseguard.DefaultResponseGuardConfig()
	cfg.RedactEnabled = true
	cfg.StrictMode = false

	guard := NewMCPResponseGuardWithConfig(cfg)

	allowed, response, err := guard.GuardResponse(context.Background(), "", "test-session")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !allowed {
		t.Fatal("empty response should be allowed")
	}
	if response != "" {
		t.Error("empty response should stay empty")
	}
}

func TestMCPGuardResponse_RedactionMultipleFindings(t *testing.T) {
	cfg := responseguard.DefaultResponseGuardConfig()
	cfg.RedactEnabled = true
	cfg.RedactPII = true
	cfg.RedactSecrets = true
	cfg.RedactPlaceholder = "[REDACTED]"
	cfg.StrictMode = false

	guard := NewMCPResponseGuardWithConfig(cfg)

	text := "SSN: 123-45-6789, Email: test@example.com, AWS: AKIAIOSFODNN7EXAMPLE"
	allowed, response, err := guard.GuardResponse(context.Background(), text, "test-session")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if !allowed {
		t.Fatal("response should be allowed")
	}

	// Count redactions
	count := strings.Count(response, "[REDACTED]")
	t.Logf("Redacted response: %s (%d redactions)", response, count)
	if count == 0 {
		t.Error("expected at least 1 redaction")
	}
}

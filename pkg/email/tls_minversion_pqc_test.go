// SPDX-License-Identifier: Apache-2.0
// =========================================================================
// Email Package — PQC Phase C TLS floor tests
// =========================================================================
// Default minimum TLS version for the implicit-TLS (port 465) leg is TLS 1.3
// so the hybrid X25519MLKEM768 key exchange negotiates by default. TLS 1.2 is
// reachable only via the explicit TLSMinVersion "1.2" escape hatch.
// =========================================================================

package email

import (
	"crypto/tls"
	"strings"
	"testing"
)

// TestResolveTLSMinVersion pins the knob mapping: unset and "1.3" resolve to
// the TLS 1.3 floor, "1.2" is the documented legacy escape hatch, and any
// other value fails fast (no silent downgrades or upgrades).
func TestResolveTLSMinVersion(t *testing.T) {
	tests := []struct {
		in      string
		want    uint16
		wantErr bool
	}{
		{"", tls.VersionTLS13, false},
		{"1.3", tls.VersionTLS13, false},
		{"1.2", tls.VersionTLS12, false},
		{"1.1", 0, true},
		{"1.0", 0, true},
		{"tls12", 0, true},
		{"TLS1.3", 0, true},
	}
	for _, tc := range tests {
		got, err := resolveTLSMinVersion(tc.in)
		if tc.wantErr {
			if err == nil {
				t.Errorf("resolveTLSMinVersion(%q): expected error, got %d", tc.in, got)
			}
			continue
		}
		if err != nil {
			t.Errorf("resolveTLSMinVersion(%q): unexpected error: %v", tc.in, err)
			continue
		}
		if got != tc.want {
			t.Errorf("resolveTLSMinVersion(%q) = %d, want %d", tc.in, got, tc.want)
		}
	}
}

// TestValidateConfig_TLSMinVersion asserts the knob is validated at config
// load so an invalid value fails fast instead of at first send.
func TestValidateConfig_TLSMinVersion(t *testing.T) {
	ok := Config{Host: "smtp.test.com", Port: 465, From: "noreply@test.com"}
	if err := ValidateConfig(ok); err != nil {
		t.Fatalf("ValidateConfig with default TLSMinVersion: unexpected error: %v", err)
	}
	ok.TLSMinVersion = "1.3"
	if err := ValidateConfig(ok); err != nil {
		t.Fatalf("ValidateConfig with TLSMinVersion 1.3: unexpected error: %v", err)
	}
	ok.TLSMinVersion = "1.2"
	if err := ValidateConfig(ok); err != nil {
		t.Fatalf("ValidateConfig with TLSMinVersion 1.2 (escape hatch): unexpected error: %v", err)
	}
	ok.TLSMinVersion = "1.1"
	err := ValidateConfig(ok)
	if err == nil {
		t.Fatal("ValidateConfig with TLSMinVersion 1.1: expected error, got nil")
	}
	if !strings.Contains(err.Error(), "unsupported TLS min_version") {
		t.Errorf("ValidateConfig error should name the bad knob, got: %v", err)
	}
}

// TestSend_RejectsInvalidTLSMinVersion asserts send fails fast (before any
// dial) on an invalid knob value.
func TestSend_RejectsInvalidTLSMinVersion(t *testing.T) {
	c := NewEmailClient(Config{
		Host:          "smtp.test.com",
		Port:          465,
		From:          "noreply@test.com",
		UseTLS:        false, // implicit-TLS leg
		TLSMinVersion: "1.1",
	})
	err := c.send("dest@test.com", []byte("body"))
	if err == nil {
		t.Fatal("send with invalid TLSMinVersion: expected error, got nil")
	}
	if !strings.Contains(err.Error(), "unsupported TLS min_version") {
		t.Errorf("send error should name the bad knob, got: %v", err)
	}
}

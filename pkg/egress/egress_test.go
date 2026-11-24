// SPDX-License-Identifier: Apache-2.0

package egress

import (
	"strings"
	"testing"
)

func TestCheckDestination_DenyList(t *testing.T) {
	checker := NewEgressChecker(DefaultPolicy())

	tests := []struct {
		url      string
		blocked  bool
	}{
		{"https://pastebin.com/api/post", true},
		{"https://webhook.site/abc-123", true},
		{"https://transfer.sh/upload", true},
		{"https://discord.com/api/webhooks/123", true},
		{"https://example.com/api", false},
		{"https://api.github.com/repos", false},
	}

	for _, tt := range tests {
		result := checker.CheckDestination(tt.url)
		if result.Blocked != tt.blocked {
			t.Errorf("CheckDestination(%s): blocked=%v, want %v, reason=%s",
				tt.url, result.Blocked, tt.blocked, result.Reason)
		}
	}
}

func TestCheckDestination_RawIP(t *testing.T) {
	checker := NewEgressChecker(DefaultPolicy())

	tests := []struct {
		url     string
		blocked bool
	}{
		{"http://192.168.1.1:8080/data", true},
		{"http://10.0.0.1/exfil", true},
		{"http://203.0.113.5/collect", true},
		{"https://example.com/api", false},
	}

	for _, tt := range tests {
		result := checker.CheckDestination(tt.url)
		if result.Blocked != tt.blocked {
			t.Errorf("CheckDestination(%s): blocked=%v, want %v",
				tt.url, result.Blocked, tt.blocked)
		}
	}
}

func TestCheckDestination_Onion(t *testing.T) {
	checker := NewEgressChecker(DefaultPolicy())

	result := checker.CheckDestination("http://somesecret.onion/upload")
	if !result.Blocked {
		t.Fatal("onion domain should be blocked")
	}
	if !strings.Contains(result.Reason, "onion") {
		t.Fatalf("reason should mention onion, got: %s", result.Reason)
	}
}

func TestCheckDestination_IMDS(t *testing.T) {
	checker := NewEgressChecker(DefaultPolicy())

	result := checker.CheckDestination("http://169.254.169.254/latest/meta-data/")
	if !result.Blocked {
		t.Fatal("IMDS endpoint should be blocked")
	}
	if !contains(result.Flags, "imds") {
		t.Fatalf("flags should include 'imds', got: %v", result.Flags)
	}
}

func TestCheckDestination_AllowOverridesDeny(t *testing.T) {
	policy := DefaultPolicy()
	policy.AddAllow("pastebin.com") // explicitly allow

	checker := NewEgressChecker(policy)

	result := checker.CheckDestination("https://pastebin.com/api/post")
	if result.Blocked {
		t.Fatal("allow list should override deny list")
	}
}

func TestCheckDestination_AddDeny(t *testing.T) {
	policy := DefaultPolicy()
	policy.AddDeny("evil-c2-server.com")

	checker := NewEgressChecker(policy)

	result := checker.CheckDestination("https://evil-c2-server.com/exfil")
	if !result.Blocked {
		t.Fatal("custom deny entry should block")
	}
}

func TestCheckContent_Base64Blob(t *testing.T) {
	checker := NewEgressChecker(DefaultPolicy())

	// Generate a large base64 string (>200 chars)
	largeBlob := strings.Repeat("QUJD", 60) // 240 chars of valid base64

	result := checker.CheckContent(largeBlob)
	if !result.Blocked {
		t.Fatal("large base64 blob should be blocked")
	}
	if !contains(result.Flags, "base64_blob") {
		t.Fatalf("flags should include 'base64_blob', got: %v", result.Flags)
	}
}

func TestCheckContent_ShortBase64(t *testing.T) {
	checker := NewEgressChecker(DefaultPolicy())

	// Short base64 string (<200 chars) — should pass
	result := checker.CheckContent("SGVsbG8gV29ybGQ=") // "Hello World"
	if result.Blocked {
		t.Fatal("short base64 should not be blocked")
	}
}

func TestCheckContent_DNSExfil(t *testing.T) {
	checker := NewEgressChecker(DefaultPolicy())

	// Long hex subdomain (DNS exfil pattern)
	hexData := strings.Repeat("a1b2", 20) // 80 chars of hex
	result := checker.CheckContent(hexData + ".evil.com")
	if !result.Blocked {
		t.Fatal("DNS exfil pattern should be blocked")
	}
	if !contains(result.Flags, "dns_exfil") {
		t.Fatalf("flags should include 'dns_exfil', got: %v", result.Flags)
	}
}

func TestCheckContent_CleanContent(t *testing.T) {
	checker := NewEgressChecker(DefaultPolicy())

	result := checker.CheckContent("Hello, this is a normal message with no exfil patterns.")
	if result.Blocked {
		t.Fatal("clean content should not be blocked")
	}
}

func TestCheck_CombinedDestinationAndContent(t *testing.T) {
	checker := NewEgressChecker(DefaultPolicy())

	// Blocked by destination
	result := checker.Check("https://pastebin.com/api", "normal content")
	if !result.Blocked {
		t.Fatal("should be blocked by destination")
	}
	if !contains(result.Flags, "deny_list") {
		t.Fatalf("flags should include 'deny_list', got: %v", result.Flags)
	}

	// Blocked by content (clean destination)
	largeBlob := strings.Repeat("QUJD", 60)
	result = checker.Check("https://example.com/api", largeBlob)
	if !result.Blocked {
		t.Fatal("should be blocked by content pattern")
	}
	if !contains(result.Flags, "base64_blob") {
		t.Fatalf("flags should include 'base64_blob', got: %v", result.Flags)
	}

	// Clean request
	result = checker.Check("https://api.github.com/repos", "fetch user repos")
	if result.Blocked {
		t.Fatal("clean request should not be blocked")
	}
}

func TestCheck_EmptyInputs(t *testing.T) {
	checker := NewEgressChecker(DefaultPolicy())

	// Empty destination and content
	result := checker.Check("", "")
	if result.Blocked {
		t.Fatal("empty inputs should not be blocked")
	}

	// Only destination
	result = checker.Check("https://example.com", "")
	if result.Blocked {
		t.Fatal("clean destination with empty content should not be blocked")
	}
}

func TestStats(t *testing.T) {
	checker := NewEgressChecker(DefaultPolicy())

	// Make some calls
	checker.CheckDestination("https://pastebin.com/api") // blocked
	checker.CheckDestination("https://example.com")      // allowed
	checker.CheckContent(strings.Repeat("QUJD", 60))      // blocked

	stats := checker.Stats()
	if stats.TotalChecked != 3 {
		t.Fatalf("TotalChecked = %d, want 3", stats.TotalChecked)
	}
	if stats.TotalBlocked != 2 {
		t.Fatalf("TotalBlocked = %d, want 2", stats.TotalBlocked)
	}
	if stats.DestBlocked != 1 {
		t.Fatalf("DestBlocked = %d, want 1", stats.DestBlocked)
	}
	if stats.PatternBlocked != 1 {
		t.Fatalf("PatternBlocked = %d, want 1", stats.PatternBlocked)
	}
}

func TestNormalizeHost(t *testing.T) {
	tests := []struct {
		input string
		want  string
	}{
		{"Pastebin.com", "pastebin.com"},
		{"EXAMPLE.COM", "example.com"},
		{"pastebin.com:443", "pastebin.com"},
		{"[::1]:8080", "::1"},
		{"  example.com  ", "example.com"},
	}
	for _, tt := range tests {
		got := normalizeHost(tt.input)
		if got != tt.want {
			t.Errorf("normalizeHost(%q) = %q, want %q", tt.input, got, tt.want)
		}
	}
}

func TestIsRawIP(t *testing.T) {
	tests := []struct {
		host string
		want bool
	}{
		{"192.168.1.1", true},
		{"10.0.0.1", true},
		{"example.com", false},
		{"::1", true},
		{"fd00:ec2::254", true},
		{"not-an-ip", false},
		{"300.400.500.600", true}, // digits + dots, still detected as IP-like
	}
	for _, tt := range tests {
		got := isRawIP(tt.host)
		if got != tt.want {
			t.Errorf("isRawIP(%q) = %v, want %v", tt.host, got, tt.want)
		}
	}
}

// contains checks if a string is in a slice.
func contains(slice []string, s string) bool {
	for _, v := range slice {
		if v == s {
			return true
		}
	}
	return false
}

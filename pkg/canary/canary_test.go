// SPDX-License-Identifier: Apache-2.0

package canary

import (
	"strings"
	"testing"
)

func TestGenerateAWSKey(t *testing.T) {
	c, err := GenerateAWSKey("prod-aws")
	if err != nil {
		t.Fatalf("GenerateAWSKey failed: %v", err)
	}
	if c.ID == "" {
		t.Fatal("canary ID is empty")
	}
	if len(c.Token) != 32 {
		t.Fatalf("token length = %d, want 32", len(c.Token))
	}
	if c.Type != CanaryTypeAWSSecret {
		t.Fatalf("type = %s, want %s", c.Type, CanaryTypeAWSSecret)
	}
	if !strings.Contains(c.FullValue, "AKIA") {
		t.Fatal("FullValue doesn't contain AKIA prefix")
	}
	if !strings.Contains(c.FullValue, c.Token) {
		t.Fatal("FullValue doesn't contain the canary token — detection would fail")
	}
}

func TestGenerateGitHubToken(t *testing.T) {
	c, err := GenerateGitHubToken("ci-token")
	if err != nil {
		t.Fatalf("GenerateGitHubToken failed: %v", err)
	}
	if !strings.HasPrefix(c.FullValue, "ghp_") {
		t.Fatal("GitHub token doesn't have ghp_ prefix")
	}
	if !strings.Contains(c.FullValue, c.Token) {
		t.Fatal("FullValue doesn't contain canary token")
	}
}

func TestGenerateEnvVar(t *testing.T) {
	c, err := GenerateEnvVar("db-url", "DATABASE_URL")
	if err != nil {
		t.Fatalf("GenerateEnvVar failed: %v", err)
	}
	if !strings.Contains(c.FullValue, "DATABASE_URL") {
		t.Fatal("env var doesn't contain variable name")
	}
	if !strings.Contains(c.FullValue, c.Token) {
		t.Fatal("FullValue doesn't contain canary token")
	}
}

func TestGeneratePrivateKey(t *testing.T) {
	c, err := GeneratePrivateKey("signing-key")
	if err != nil {
		t.Fatalf("GeneratePrivateKey failed: %v", err)
	}
	if !strings.Contains(c.FullValue, "-----BEGIN RSA PRIVATE KEY-----") {
		t.Fatal("private key doesn't have PEM header")
	}
	if !strings.Contains(c.FullValue, c.Token) {
		t.Fatal("FullValue doesn't contain canary token")
	}
}

func TestGenerateKubeconfig(t *testing.T) {
	c, err := GenerateKubeconfig("k8s-prod")
	if err != nil {
		t.Fatalf("GenerateKubeconfig failed: %v", err)
	}
	if !strings.Contains(c.FullValue, "apiVersion: v1") {
		t.Fatal("kubeconfig doesn't have apiVersion")
	}
	if !strings.Contains(c.FullValue, c.Token) {
		t.Fatal("FullValue doesn't contain canary token")
	}
}

func TestGenerateGenericToken(t *testing.T) {
	template := "SECRET_API_KEY={TOKEN}"
	c, err := GenerateGenericToken("custom", template)
	if err != nil {
		t.Fatalf("GenerateGenericToken failed: %v", err)
	}
	if !strings.Contains(c.FullValue, "SECRET_API_KEY=") {
		t.Fatal("generic token doesn't contain template prefix")
	}
	if !strings.Contains(c.FullValue, c.Token) {
		t.Fatal("FullValue doesn't contain canary token")
	}
}

func TestRegistryRegisterAndDetect(t *testing.T) {
	reg := NewRegistry()
	c, err := GenerateAWSKey("prod-aws")
	if err != nil {
		t.Fatalf("GenerateAWSKey failed: %v", err)
	}
	if err := reg.Register(c); err != nil {
		t.Fatalf("Register failed: %v", err)
	}
	if reg.Count() != 1 {
		t.Fatalf("Count = %d, want 1", reg.Count())
	}

	// Detect the canary in content that contains the full value
	result := reg.Detect(c.FullValue, "test")
	if !result.Found {
		t.Fatal("canary not detected in its own FullValue")
	}
	if len(result.Alerts) != 1 {
		t.Fatalf("expected 1 alert, got %d", len(result.Alerts))
	}
	if result.Alerts[0].CanaryID != c.ID {
		t.Fatalf("alert canary ID = %s, want %s", result.Alerts[0].CanaryID, c.ID)
	}
}

func TestRegistryDetectNegative(t *testing.T) {
	reg := NewRegistry()
	c, _ := GenerateAWSKey("prod-aws")
	reg.Register(c)

	// Content that doesn't contain the canary
	result := reg.Detect("this is benign content with no secrets", "test")
	if result.Found {
		t.Fatal("false positive — canary detected in benign content")
	}
}

func TestRegistryDetectPartialToken(t *testing.T) {
	reg := NewRegistry()
	c, _ := GenerateAWSKey("prod-aws")
	reg.Register(c)

	// A partial token should NOT match
	partial := c.Token[:16]
	result := reg.Detect(partial, "test")
	if result.Found {
		t.Fatal("partial token matched — should require full 32-char match")
	}
}

func TestRegistryDetectRedactedContext(t *testing.T) {
	reg := NewRegistry()
	c, _ := GenerateAWSKey("prod-aws")
	reg.Register(c)

	result := reg.Detect(c.FullValue, "test")
	if len(result.Alerts) != 1 {
		t.Fatalf("expected 1 alert, got %d", len(result.Alerts))
	}
	// The alert content should have the token redacted
	if strings.Contains(result.Alerts[0].Content, c.Token) {
		t.Fatal("canary token not redacted in alert context")
	}
	if !strings.Contains(result.Alerts[0].Content, "***CANARY***") {
		t.Fatal("redaction marker not found in alert context")
	}
}

func TestRegistryDuplicateToken(t *testing.T) {
	reg := NewRegistry()
	c1, _ := GenerateAWSKey("first")
	reg.Register(c1)

	// Manually create a canary with the same token
	c2 := &Canary{
		ID:        "different-id",
		Type:      CanaryTypeAWSSecret,
		Token:     c1.Token, // same token
		FullValue: "fake",
		Label:     "second",
	}
	if err := reg.Register(c2); err == nil {
		t.Fatal("expected error registering duplicate token")
	}
}

func TestRegistryRemove(t *testing.T) {
	reg := NewRegistry()
	c, _ := GenerateAWSKey("prod-aws")
	reg.Register(c)

	if !reg.Remove(c.ID) {
		t.Fatal("Remove returned false for existing canary")
	}
	if reg.Count() != 0 {
		t.Fatalf("Count after remove = %d, want 0", reg.Count())
	}

	// Detection should no longer find it
	result := reg.Detect(c.FullValue, "test")
	if result.Found {
		t.Fatal("canary still detected after removal")
	}
}

func TestRegistryMarkPlanted(t *testing.T) {
	reg := NewRegistry()
	c, _ := GenerateAWSKey("prod-aws")
	reg.Register(c)

	if err := reg.MarkPlanted(c.ID, "~/.aws/credentials"); err != nil {
		t.Fatalf("MarkPlanted failed: %v", err)
	}
	got, ok := reg.Get(c.ID)
	if !ok {
		t.Fatal("canary not found after MarkPlanted")
	}
	if got.Location != "~/.aws/credentials" {
		t.Fatalf("Location = %s, want ~/.aws/credentials", got.Location)
	}
	if got.PlantedAt == nil {
		t.Fatal("PlantedAt is nil after MarkPlanted")
	}
}

func TestDetectInArgs(t *testing.T) {
	reg := NewRegistry()
	c, _ := GenerateEnvVar("db-url", "DATABASE_URL")
	reg.Register(c)

	args := map[string]string{
		"query":    "SELECT * FROM users",
		"conn_str": c.FullValue,
	}
	result := reg.DetectInArgs(args, "read_file")
	if !result.Found {
		t.Fatal("canary not detected in tool args")
	}
	if result.Alerts[0].Source != "tool:read_file/args" {
		t.Fatalf("source = %s, want tool:read_file/args", result.Alerts[0].Source)
	}
}

func TestDetectInOutput(t *testing.T) {
	reg := NewRegistry()
	c, _ := GeneratePrivateKey("signing-key")
	reg.Register(c)

	result := reg.DetectInOutput(c.FullValue, "cat")
	if !result.Found {
		t.Fatal("canary not detected in tool output")
	}
}

func TestDetectMultipleCanaries(t *testing.T) {
	reg := NewRegistry()
	c1, _ := GenerateAWSKey("aws-1")
	c2, _ := GenerateGitHubToken("gh-1")
	reg.Register(c1)
	reg.Register(c2)

	// Content containing both canaries
	content := c1.FullValue + "\n" + c2.FullValue
	result := reg.Detect(content, "test")
	if !result.Found {
		t.Fatal("canaries not detected")
	}
	if len(result.Alerts) != 2 {
		t.Fatalf("expected 2 alerts, got %d", len(result.Alerts))
	}
}

func TestDetectShouldBlock(t *testing.T) {
	reg := NewRegistry()
	result := reg.Detect("benign content", "test")
	if result.ShouldBlock() {
		t.Fatal("ShouldBlock true for benign content")
	}

	c, _ := GenerateAWSKey("prod")
	reg.Register(c)
	result = reg.Detect(c.FullValue, "test")
	if !result.ShouldBlock() {
		t.Fatal("ShouldBlock false for canary detection")
	}
}

func TestDetectSummary(t *testing.T) {
	reg := NewRegistry()
	result := reg.Detect("benign", "test")
	if result.Summary() != "no canaries detected" {
		t.Fatalf("summary = %s, want 'no canaries detected'", result.Summary())
	}

	c, _ := GenerateAWSKey("prod")
	reg.Register(c)
	result = reg.Detect(c.FullValue, "test")
	if !strings.Contains(result.Summary(), "CANARY TRIPPED") {
		t.Fatalf("summary = %s, want 'CANARY TRIPPED'", result.Summary())
	}
}

func TestEmptyRegistryDetect(t *testing.T) {
	reg := NewRegistry()
	result := reg.Detect("some content", "test")
	if result.Found {
		t.Fatal("empty registry should not detect anything")
	}
	if result.Scanned != 0 {
		t.Fatalf("Scanned = %d, want 0", result.Scanned)
	}
}

func TestDetectEmptyContent(t *testing.T) {
	reg := NewRegistry()
	c, _ := GenerateAWSKey("prod")
	reg.Register(c)
	result := reg.Detect("", "test")
	if result.Found {
		t.Fatal("empty content should not trigger detection")
	}
}

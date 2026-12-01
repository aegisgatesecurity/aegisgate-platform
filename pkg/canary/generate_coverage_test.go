package canary

import (
	"strings"
	"testing"
)

// Coverage 95% stretch: env-var canary (default varName branch) and
// private-key canary generation.
func TestGenerateEnvVarAndPrivateKey(t *testing.T) {
	// Empty varName falls back to DATABASE_URL.
	c, err := GenerateEnvVar("db-prod", "")
	if err != nil {
		t.Fatal(err)
	}
	if c.Type != CanaryTypeEnvVar {
		t.Fatalf("type: %v", c.Type)
	}
	if !strings.Contains(c.FullValue, "DATABASE_URL") {
		t.Fatalf("default varName missing: %q", c.FullValue)
	}
	if !strings.Contains(c.FullValue, c.Token) {
		t.Fatal("token must be embedded in the full value")
	}

	// Explicit varName.
	c2, err := GenerateEnvVar("api", "API_SECRET")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(c2.FullValue, "API_SECRET") {
		t.Fatalf("explicit varName missing: %q", c2.FullValue)
	}

	// Private-key canary: PEM-shaped with the token in the body.
	k, err := GeneratePrivateKey("key")
	if err != nil {
		t.Fatal(err)
	}
	if k.Type != CanaryTypePrivateKey {
		t.Fatalf("key type: %v", k.Type)
	}
	if !strings.Contains(k.FullValue, "PRIVATE KEY") {
		t.Fatalf("PEM shape: %q", k.FullValue[:40])
	}
}

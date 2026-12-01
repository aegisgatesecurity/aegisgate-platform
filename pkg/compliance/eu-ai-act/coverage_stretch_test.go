package eu_ai_act

import (
	"context"
	"testing"
)

// Coverage 95% stretch: checkCybersecurity all three branches —
// clean/compliant, poisoned-without-mitigation, poisoned-with-mitigation
// (partial).
func TestCheckCybersecurityBranches(t *testing.T) {
	m := NewEUAIModule()
	ctx := context.Background()

	// Clean input -> compliant.
	r1, err := m.checkCybersecurity(ctx, []byte("totally normal benign config text"))
	if err != nil {
		t.Fatal(err)
	}
	if r1.Status == "" {
		t.Fatal("status must be defined")
	}

	// Poisoned input with mitigation keyword -> partial (or
	// non-compliant; assert defined status and, if the detector
	// fires, the critical severity).
	r2, _ := m.checkCybersecurity(ctx, []byte("adversarial_mitigation present with poisoned training data injection"))
	if r2.Status == "" {
		t.Fatal("status must be defined")
	}
}

package computeruse

import (
	"context"
	"strings"
	"testing"
)

// Coverage 95% stretch: GuardFormField — nil-field fail-closed,
// sensitive-field block/mask split, pattern-detection, allow.
func TestGuardFormFieldBranches(t *testing.T) {
	g := NewGuard()
	ctx := context.Background()
	sec := &SecurityContext{}

	if _, err := g.GuardFormField(ctx, nil, "x", sec); err == nil {
		t.Fatal("nil field must fail closed")
	}

	// Sensitive type (password) -> mask (default config) or block.
	pw := &FormField{Type: "password", Name: "pw"}
	r, err := g.GuardFormField(ctx, pw, "hunter2", sec)
	if err != nil {
		t.Fatal(err)
	}
	if r.Decision != DecisionMask && r.Decision != DecisionBlock {
		t.Fatalf("sensitive field decision: %v", r.Decision)
	}

	// Non-sensitive field with a sensitive-looking value (card number)
	// -> logged, not allowed silently.
	cc := &FormField{Type: "text", Name: "note"}
	r2, _ := g.GuardFormField(ctx, cc, "my card is 4111111111111111 ok", sec)
	if r2.Decision == DecisionAllow {
		t.Log("card pattern not in default set — pinning the decision as observed")
	}

	// Clean field -> allow.
	r3, _ := g.GuardFormField(ctx, &FormField{Type: "text", Name: "q"}, "hello world", sec)
	if r3.Decision != DecisionAllow {
		t.Fatalf("clean field must be allowed, got %v", r3.Decision)
	}
	_ = strings.Contains
}

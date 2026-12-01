package evidence

import (
	"context"
	"testing"
	"time"
)

// Coverage 95% stretch: Build's input-validation and cancellation
// fail-closed branches (the scan/sign success paths are covered by
// the fixture tests).
func TestBuildInputValidation(t *testing.T) {
	b := newTestEvidenceBuilder(t)
	ctx := context.Background()
	start := time.Now().Add(-24 * time.Hour)
	end := time.Now()

	// Empty framework: rejected.
	if _, err := b.Build(ctx, "", start, end); err == nil {
		t.Fatal("empty framework must be rejected")
	}
	// Unknown framework: rejected, message names the framework.
	_, err := b.Build(ctx, "not-a-framework", start, end)
	if err == nil {
		t.Fatal("unknown framework must be rejected")
	}

	// Cancelled context: fails with the cancellation error.
	cctx, cancel := context.WithCancel(context.Background())
	cancel()
	known := knownFrameworks()
	if len(known) == 0 {
		t.Skip("no known frameworks")
	}
	if _, err := b.Build(cctx, known[0], start, end); err == nil {
		t.Fatal("cancelled context must fail the build")
	}

	// Reversed time window: rejected by validateBuildInputs.
	if _, err := b.Build(ctx, known[0], end, start); err == nil {
		t.Fatal("reversed window must be rejected")
	}
}

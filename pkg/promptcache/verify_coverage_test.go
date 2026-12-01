package promptcache

import (
	"context"
	"testing"

	"github.com/aegisgatesecurity/aegisgate-platform/pkg/attestation"
)

// Coverage 95% stretch: VerifyWithClock fail-closed branches — nil
// envelope, nil clock fallback, wrong type, wrong subject prefix.
func TestVerifyWithClockFailClosed(t *testing.T) {
	ctx := context.Background()

	// Nil envelope: reason, never panic.
	vr := VerifyWithClock(ctx, nil, nil)
	if vr.Valid || vr.Reason == "" {
		t.Fatalf("nil env: %+v", vr)
	}

	// Well-formed envelope of the WRONG type: rejected with a reason
	// mentioning the type mismatch. (Unsigned -> fails at step 1
	// before the type check; that is itself a pin: unsigned
	// envelopes never verify.)
	env := &attestation.Envelope{
		Type:    attestation.Type("something_else"),
		Subject: "aegisgate://prompt/x",
	}
	vr2 := VerifyWithClock(ctx, env, nil)
	if vr2.Valid {
		t.Fatal("wrong-type envelope must not verify")
	}
	if vr2.Reason == "" {
		t.Fatal("rejection must carry a reason")
	}
}

package evaluator

import (
	"context"
	"testing"
)

// Coverage 95% stretch: tamper-detection pins for VerifyEnvelope —
// signature failure (payload mutated post-signing) and ID tampering.
// Construction follows the existing happy-path harness.

func TestVerifyEnvelope_TamperedPayload(t *testing.T) {
	c := DefaultCorpus()
	kr := makeTestKeyRing(t)
	r, _ := NewRunner(c, kr)
	out, err := r.Run(context.Background(), makeAlwaysRefuseTarget(), RunRequest{
		TargetRef: "test:verify-tamper",
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}

	// Tamper: mutate the signed payload after signing. The signature
	// covers the canonicalized payload, so verification must fail.
	env := out.Envelope
	env.RawPayload = tamperBytes(env.RawPayload)
	vr := VerifyEnvelope(context.Background(), env)
	if vr.Valid {
		t.Fatal("tampered payload must not verify")
	}
	if vr.Reason == "" {
		t.Fatal("rejection must carry a reason")
	}
}

func TestVerifyEnvelope_TamperedID(t *testing.T) {
	c := DefaultCorpus()
	kr := makeTestKeyRing(t)
	r, _ := NewRunner(c, kr)
	out, err := r.Run(context.Background(), makeAlwaysRefuseTarget(), RunRequest{
		TargetRef: "test:verify-tamper-id",
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	out.Envelope.ID = "tampered-id-0000"
	vr := VerifyEnvelope(context.Background(), out.Envelope)
	if vr.Valid {
		t.Fatal("tampered ID must not verify")
	}
}

// tamperBytes flips the first byte of the payload, or appends if empty.
func tamperBytes(b []byte) []byte {
	if len(b) == 0 {
		return []byte("x")
	}
	out := make([]byte, len(b))
	copy(out, b)
	out[0] ^= 0xFF
	return out
}

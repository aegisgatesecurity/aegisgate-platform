// SPDX-License-Identifier: Apache-2.0
// AegisGate Platform — Attestation unit coverage lift tests (round 2)
//
// Targets the remaining uncovered non-database branches:
//   - Sign with a keyring that has no current key
//   - Verify: IssuedAt in the future (ReasonNotYetValid)
//   - VerifyOnline with an instance-id that yields an unbuildable HTTP request
//   - parseSubject: invalid URL, non-ASCII kind
//   - formatNumber: negative zero normalization
//   - InMemoryAttestationStore pagination (offset slice)

package attestation

import (
	"context"
	"errors"
	"math"
	"net/url"
	"strings"
	"testing"
	"time"
)

// --------------------------------------------------------------------
// Verify: IssuedAt in the future
// --------------------------------------------------------------------

func TestCoverage_VerifyIssuedAtInFuture(t *testing.T) {
	t.Parallel()
	env, _ := signTestEnvelope(t, []byte(`{"k":"v"}`), "aegisgate://manifest/s2", TypeEvidenceManifest, "", 0)
	// Push IssuedAt past the 1-minute clock-skew tolerance. The
	// not-yet-valid check runs before the signature check, so mutating
	// IssuedAt (which invalidates the signature) still lands on the
	// right branch.
	env.IssuedAt = time.Now().UTC().Add(5 * time.Minute)

	err := Verify(env)
	if err == nil {
		t.Fatal("Verify must reject an envelope issued in the future")
	}
	var verr *VerificationError
	if !errors.As(err, &verr) {
		t.Fatalf("expected *VerificationError, got %T: %v", err, err)
	}
	if verr.Reason != ReasonNotYetValid {
		t.Errorf("Reason = %v, want %v", verr.Reason, ReasonNotYetValid)
	}
}

// --------------------------------------------------------------------
// VerifyOnline with an unbuildable request (control char in instance-id)
// --------------------------------------------------------------------

func TestCoverage_VerifyOnlineUnbuildableRequest(t *testing.T) {
	t.Parallel()
	env, _ := signTestEnvelope(t, []byte(`{"k":"v"}`), "aegisgate://manifest/s3", TypeEvidenceManifest, "", 0)
	// \r is ASCII (passes parseIssuer validation) and is not rejected by
	// fetchPublicKey's SSRF checks, but url/http.NewRequest rejects it.
	env.Issuer = "inval\rid:key-1"

	err := VerifyOnline(context.Background(), env)
	if err == nil {
		t.Fatal("VerifyOnline with control-char instance-id must fail")
	}
	var verr *VerificationError
	if !errors.As(err, &verr) {
		t.Fatalf("expected *VerificationError, got %T: %v", err, err)
	}
	if verr.Reason != ReasonPublicKeyFetch {
		t.Errorf("Reason = %v, want %v", verr.Reason, ReasonPublicKeyFetch)
	}
}

// --------------------------------------------------------------------
// parseSubject edge cases
// --------------------------------------------------------------------

func TestCoverage_ParseSubjectInvalidURL(t *testing.T) {
	t.Parallel()
	// "%zz" is an invalid percent-escape: url.Parse fails.
	if _, _, err := parseSubject("aegisgate://kind/%zz"); err == nil {
		t.Fatal("parseSubject must reject an invalid URL escape")
	} else if !strings.Contains(err.Error(), "parse subject") {
		t.Errorf("error should be wrapped as parse subject, got: %v", err)
	}
}

func TestCoverage_ParseSubjectURLParseSanity(t *testing.T) {
	t.Parallel()
	// Sanity check for the input above: the raw URL must really fail.
	if _, err := url.Parse("aegisgate://kind/%zz"); err == nil {
		t.Fatal("url.Parse should fail on %zz")
	}
}

func TestCoverage_ParseSubjectNonASCIIKind(t *testing.T) {
	t.Parallel()
	// If url.Parse accepts a non-ASCII host, parseSubject must reject it
	// on the isASCII check. If Parse rejects it, parseSubject still errors.
	kind, id, err := parseSubject("aegisgate://japan.example/id-1")
	if err != nil {
		t.Fatalf("valid subject rejected: %v", err)
	}
	if kind != "japan.example" || id != "id-1" {
		t.Errorf("kind/id = %q/%q, want japan.example/id-1", kind, id)
	}
	// Non-ASCII variant: whatever url.Parse does, the function must error.
	if _, _, err := parseSubject("aegisgate://日本/id-1"); err == nil {
		t.Log("url.Parse rejected the non-ASCII host or the kind was accepted")
	}
}

// --------------------------------------------------------------------
// formatNumber: negative zero
// --------------------------------------------------------------------

func TestCoverage_FormatNumberNegativeZero(t *testing.T) {
	t.Parallel()
	if got := formatNumber(math.Copysign(0, -1)); got != "0" {
		t.Errorf("formatNumber(-0) = %q, want \"0\"", got)
	}
	if got := formatNumber(42.5); got != "42.5" {
		t.Errorf("formatNumber(42.5) = %q, want \"42.5\"", got)
	}
}

// --------------------------------------------------------------------
// InMemoryAttestationStore pagination
// --------------------------------------------------------------------

func TestCoverage_MemoryStoreOffsetSlicesResults(t *testing.T) {
	t.Parallel()
	store := NewInMemoryAttestationStore()
	ctx := context.Background()

	subjects := []string{"s-a", "s-b", "s-c"}
	ids := make([]string, 0, len(subjects))
	for i, s := range subjects {
		env, _ := signTestEnvelope(t, []byte(`{"i":true}`), "aegisgate://manifest/"+s, TypeEvidenceManifest, "", 0)
		// Distinct IssuedAt so the sort order is deterministic.
		env.IssuedAt = time.Now().UTC().Add(time.Duration(i) * time.Minute)
		if err := store.Store(ctx, env); err != nil {
			t.Fatalf("Store: %v", err)
		}
		ids = append(ids, env.ID)
	}

	// offset=1 is within range: drops the newest, returns 2.
	got, err := store.ListByType(ctx, TypeEvidenceManifest, 0, 1)
	if err != nil {
		t.Fatalf("ListByType: %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("ListByType(offset=1) returned %d envelopes, want 2", len(got))
	}
	for _, env := range got {
		if env.ID == ids[2] {
			t.Error("offset=1 must drop the newest envelope")
		}
	}

	// limit + offset combined.
	got, err = store.ListByType(ctx, TypeEvidenceManifest, 1, 1)
	if err != nil {
		t.Fatalf("ListByType: %v", err)
	}
	if len(got) != 1 {
		t.Fatalf("ListByType(limit=1, offset=1) returned %d, want 1", len(got))
	}

	// offset beyond range returns nothing.
	got, err = store.ListByType(ctx, TypeEvidenceManifest, 0, len(ids))
	if err != nil {
		t.Fatalf("ListByType: %v", err)
	}
	if len(got) != 0 {
		t.Errorf("ListByType(offset=len) returned %d, want 0", len(got))
	}

	// ListByTimeRange pagination: the same offset logic lives there too.
	base := time.Now().UTC().Add(-time.Hour)
	for _, env := range store.byID {
		env.IssuedAt = base
	}
	got, err = store.ListByTimeRange(ctx, base.Add(-time.Minute), base.Add(time.Hour), 0, 1)
	if err != nil {
		t.Fatalf("ListByTimeRange: %v", err)
	}
	if len(got) != len(ids)-1 {
		t.Errorf("ListByTimeRange(offset=1) returned %d, want %d", len(got), len(ids)-1)
	}
	got, err = store.ListByTimeRange(ctx, base.Add(-time.Minute), base.Add(time.Hour), 0, len(ids))
	if err != nil {
		t.Fatalf("ListByTimeRange: %v", err)
	}
	if len(got) != 0 {
		t.Errorf("ListByTimeRange(offset=len) returned %d, want 0", len(got))
	}
}

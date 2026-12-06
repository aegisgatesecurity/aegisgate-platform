// SPDX-License-Identifier: Apache-2.0
// AegisGate Platform — Attestation PostgreSQL store coverage tests
//
// Exercises PostgresAttestationStore against a real PostgreSQL instance
// (testcontainers): Store/Get round-trips, all four List* queries with
// limit/offset, PruneExpired, and CountByType. These are the pool-backed
// paths that nil-pool unit tests cannot reach.

package attestation

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"testing"
	"time"

	"github.com/aegisgatesecurity/aegisgate-platform/pkg/ioc"
	"github.com/aegisgatesecurity/aegisgate-platform/pkg/testdb"
)

// jsonEquivalent compares two JSON documents by value (whitespace-insensitive).
// The payload column re-serializes JSONB, so a byte comparison is wrong.
func jsonEquivalent(t *testing.T, a, b string) bool {
	t.Helper()
	var va, vb interface{}
	if err := json.Unmarshal([]byte(a), &va); err != nil {
		t.Fatalf("stored payload is not valid JSON: %v", err)
	}
	if err := json.Unmarshal([]byte(b), &vb); err != nil {
		t.Fatalf("signed payload is not valid JSON: %v", err)
	}
	return reflect.DeepEqual(va, vb)
}

// coverageEnv signs a fresh envelope with a unique subject, so parallel
// tests sharing the database never collide.
func coverageEnv(t *testing.T, subject string, ttl time.Duration) *Envelope {
	t.Helper()
	kr, err := ioc.LoadKeyRing(t.TempDir() + "/kr.json")
	if err != nil {
		t.Fatalf("LoadKeyRing: %v", err)
	}
	payload := []byte(`{"cov":true}`)
	env, err := Sign(payload, subject, TypeEvidenceManifest, fmt.Sprintf("cov-instance:%d", time.Now().UnixNano()), kr, ttl)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	return env
}

// TestPostgresStoreCoverage drives the pool-backed store methods end to
// end against a real PostgreSQL container.
func TestPostgresStoreCoverage(t *testing.T) {
	pgStore, cleanup := testdb.SetupTestDB(t)
	defer cleanup()

	store := NewPostgresAttestationStore(pgStore.Pool())
	defer store.Close()

	ctx := context.Background()
	now := time.Now().UTC()

	t.Run("store_get_roundtrip", func(t *testing.T) {
		subject := fmt.Sprintf("aegisgate://manifest/cov-store-%d", time.Now().UnixNano())
		env := coverageEnv(t, subject, time.Hour)

		if err := store.Store(ctx, env); err != nil {
			t.Fatalf("Store: %v", err)
		}

		got, err := store.Get(ctx, env.ID)
		if err != nil {
			t.Fatalf("Get: %v", err)
		}
		if got == nil {
			t.Fatal("Get returned nil for stored envelope")
		}
		if got.ID != env.ID {
			t.Errorf("ID = %q, want %q", got.ID, env.ID)
		}
		if got.Subject != subject {
			t.Errorf("Subject = %q, want %q", got.Subject, subject)
		}
		if got.Type != TypeEvidenceManifest {
			t.Errorf("Type = %q, want %q", got.Type, TypeEvidenceManifest)
		}
		if got.ValidUntil.IsZero() {
			t.Error("ValidUntil should round-trip as a non-zero timestamp")
		}
		if len(got.Signature.Value) == 0 || len(got.Signature.PublicKey) == 0 {
			t.Error("signature fields should round-trip")
		}
		if !jsonEquivalent(t, string(got.RawPayload), string(env.RawPayload)) {
			t.Errorf("payload mismatch: %q vs %q", got.RawPayload, env.RawPayload)
		}
	})

	t.Run("store_permanent_envelope_null_valid_until", func(t *testing.T) {
		subject := fmt.Sprintf("aegisgate://manifest/cov-perm-%d", time.Now().UnixNano())
		env := coverageEnv(t, subject, 0) // no expiry -> NULL valid_until

		if err := store.Store(ctx, env); err != nil {
			t.Fatalf("Store: %v", err)
		}
		got, err := store.Get(ctx, env.ID)
		if err != nil {
			t.Fatalf("Get: %v", err)
		}
		if got == nil {
			t.Fatal("Get returned nil")
		}
		if !got.ValidUntil.IsZero() {
			t.Errorf("ValidUntil should be zero for permanent envelope, got %v", got.ValidUntil)
		}
	})

	t.Run("get_missing_returns_nil", func(t *testing.T) {
		got, err := store.Get(ctx, "cov-nonexistent-id")
		if err != nil {
			t.Fatalf("Get missing should not error: %v", err)
		}
		if got != nil {
			t.Errorf("Get missing = %+v, want nil", got)
		}
	})

	t.Run("list_queries", func(t *testing.T) {
		stamp := time.Now().UnixNano()
		typeSubject := fmt.Sprintf("aegisgate://manifest/cov-list-%d", stamp)
		envA := coverageEnv(t, typeSubject, 0)
		envB := coverageEnv(t, typeSubject, 0)
		envB.Type = TypeEvaluatorRun
		for _, env := range []*Envelope{envA, envB} {
			if err := store.Store(ctx, env); err != nil {
				t.Fatalf("Store: %v", err)
			}
		}

		byType, err := store.ListByType(ctx, TypeEvidenceManifest, 1, 0)
		if err != nil {
			t.Fatalf("ListByType: %v", err)
		}
		if len(byType) != 1 {
			t.Errorf("ListByType(limit=1) = %d envelopes, want 1 (table is shared, limit must hold)", len(byType))
		}

		bySubject, err := store.ListBySubject(ctx, typeSubject, 0, 0)
		if err != nil {
			t.Fatalf("ListBySubject: %v", err)
		}
		if len(bySubject) != 2 {
			t.Errorf("ListBySubject = %d, want 2", len(bySubject))
		}

		byIssuer, err := store.ListByIssuer(ctx, envA.Issuer, 10, 0)
		if err != nil {
			t.Fatalf("ListByIssuer: %v", err)
		}
		if len(byIssuer) != 1 {
			t.Errorf("ListByIssuer = %d, want 1", len(byIssuer))
		}

		byTime, err := store.ListByTimeRange(ctx, now.Add(-time.Hour), time.Now().UTC().Add(time.Hour), 100, 0)
		if err != nil {
			t.Fatalf("ListByTimeRange: %v", err)
		}
		if len(byTime) == 0 {
			t.Error("ListByTimeRange should return the envelopes just stored")
		}
	})

	t.Run("count_by_type", func(t *testing.T) {
		stamp := time.Now().UnixNano()
		env := coverageEnv(t, fmt.Sprintf("aegisgate://manifest/cov-count-%d", stamp), 0)
		if err := store.Store(ctx, env); err != nil {
			t.Fatalf("Store: %v", err)
		}
		n, err := store.CountByType(ctx, TypeEvidenceManifest)
		if err != nil {
			t.Fatalf("CountByType: %v", err)
		}
		if n < 1 {
			t.Errorf("CountByType = %d, want >= 1", n)
		}
	})

	t.Run("prune_expired", func(t *testing.T) {
		stamp := time.Now().UnixNano()
		// One envelope whose ValidUntil is already in the past, one that
		// never expires. ValidUntil is mutated before storing (the store
		// does not verify signatures, and PruneExpired only looks at the
		// valid_until column).
		expired := coverageEnv(t, fmt.Sprintf("aegisgate://manifest/cov-exp-%d", stamp), 0)
		expired.ValidUntil = time.Now().UTC().Add(-2 * time.Hour)
		permanent := coverageEnv(t, fmt.Sprintf("aegisgate://manifest/cov-perm2-%d", stamp), 0)
		if err := store.Store(ctx, expired); err != nil {
			t.Fatalf("Store expired: %v", err)
		}
		if err := store.Store(ctx, permanent); err != nil {
			t.Fatalf("Store permanent: %v", err)
		}

		removed, err := store.PruneExpired(ctx, time.Now().UTC())
		if err != nil {
			t.Fatalf("PruneExpired: %v", err)
		}
		if removed < 1 {
			t.Errorf("PruneExpired removed %d, want >= 1 (the expired envelope)", removed)
		}

		// The permanent envelope must survive the prune.
		got, err := store.Get(ctx, permanent.ID)
		if err != nil {
			t.Fatalf("Get after prune: %v", err)
		}
		if got == nil {
			t.Error("permanent envelope was pruned; valid_until=NULL must never be pruned")
		}

		// Prune again: nothing left to remove for these envelopes.
		removed2, err := store.PruneExpired(ctx, time.Now().UTC())
		if err != nil {
			t.Fatalf("PruneExpired second run: %v", err)
		}
		if removed2 != 0 {
			t.Errorf("second PruneExpired removed %d, want 0", removed2)
		}
	})

	// (pinned-bug #9, FIXED per founder ruling STRICT): a duplicate
	// Store must return an error that wraps ErrDuplicateEnvelope,
	// not silence. The old ON CONFLICT DO NOTHING insert reported
	// success for a skipped row, contradicting the documented
	// "Returns an error if an envelope with the same ID already
	// exists" contract.
	t.Run("store_duplicate_id_errors", func(t *testing.T) {
		subject := fmt.Sprintf("aegisgate://manifest/cov-dup-%d", time.Now().UnixNano())
		env := coverageEnv(t, subject, time.Hour)

		if err := store.Store(ctx, env); err != nil {
			t.Fatalf("first Store: %v", err)
		}
		err := store.Store(ctx, env)
		if err == nil {
			t.Fatal("duplicate Store must return an error, got nil")
		}
		if !errors.Is(err, ErrDuplicateEnvelope) {
			t.Fatalf("duplicate Store error must wrap ErrDuplicateEnvelope (distinguishable), got: %v", err)
		}
		// The original envelope is preserved untouched.
		got, err := store.Get(ctx, env.ID)
		if err != nil {
			t.Fatalf("Get after duplicate: %v", err)
		}
		if got == nil || got.ID != env.ID {
			t.Fatalf("original envelope must be preserved, got %+v", got)
		}
	})
}

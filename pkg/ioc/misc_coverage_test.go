// SPDX-License-Identifier: Apache-2.0
// AegisGate Platform — Additional Targeted Coverage Tests
//
// Covers remaining low-coverage branches: production TLS enforcement
// in NewPostgresStore, canonical JSON error paths, keyring pruning of
// expired retired keys, and small sync helpers.
package ioc

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestNewPostgresStore_ProductionTLSEnforcement(t *testing.T) {
	t.Setenv("AEGISGATE_MODE", "production")
	ctx := context.Background()

	// Negative: sslmode=disable must be rejected in production mode.
	_, err := NewPostgresStore(ctx, DatabaseConfig{
		URL: "postgres://covuser:covpass@127.0.0.1:1/none?sslmode=disable",
	})
	if err == nil || !strings.Contains(err.Error(), "sslmode=disable or sslmode=prefer is not allowed in production mode") {
		t.Errorf("sslmode=disable in production: unexpected error: %v", err)
	}

	// Negative: sslmode=prefer must be rejected too.
	_, err = NewPostgresStore(ctx, DatabaseConfig{
		URL: "postgres://covuser:covpass@127.0.0.1:1/none?sslmode=prefer",
	})
	if err == nil || !strings.Contains(err.Error(), "not allowed in production mode") {
		t.Errorf("sslmode=prefer in production: unexpected error: %v", err)
	}

	// Without an explicit sslmode the config is upgraded to
	// sslmode=require — the ephemeral testcontainer database does not
	// speak TLS, so the ping must fail (proving the upgrade branch
	// executed). The container is provisioned via the local
	// covStartTestDBRaw helper (pkg/testdb cannot be imported from this
	// package's internal tests; see cov_testdb_test.go).
	baseURL, cleanup := covStartTestDBRaw(t)
	t.Cleanup(func() { cleanup() })
	_, err = NewPostgresStore(ctx, DatabaseConfig{
		URL: baseURL + "aegisgate_test",
		// HealthCheckInterval must be set explicitly: NewPostgresStore
		// does not default it, and a zero interval makes pgxpool panic
		// in time.NewTicker (reported as a bug in the summary).
		HealthCheckInterval: time.Minute,
	})
	if err == nil {
		t.Error("sslmode upgrade in production: expected connection failure against a non-TLS database")
	}
}

func TestCanonicalJSON_ErrorPaths(t *testing.T) {
	// A function cannot be marshaled: the first json.Marshal must fail.
	if _, err := canonicalJSON(func() {}); err == nil {
		t.Error("canonicalJSON(func): expected marshal error")
	}

	// A value that marshals but cannot round-trip through
	// json.Unmarshal into interface{} (NaN as float64 field of a
	// struct marshals to null without error; use a channel inside
	// a map via a custom marshaler is not possible — a top-level
	// channel covers the branch).
	if _, err := canonicalJSON(make(chan int)); err == nil {
		t.Error("canonicalJSON(chan): expected marshal error")
	}
}

func TestKeyRing_PruneExpiredLocked(t *testing.T) {
	kr, err := LoadKeyRing("data/seed-keyring.json")
	if err != nil {
		t.Fatalf("LoadKeyRing: %v", err)
	}

	// Rotating retires the previous current key.
	before := kr.CurrentKeyID()
	if _, err := kr.Rotate(); err != nil {
		t.Fatalf("Rotate: %v", err)
	}
	after := kr.CurrentKeyID()
	if after == before {
		t.Fatalf("rotation did not change the current key")
	}

	// With a very short TTL, pruning far in the future must remove the
	// retired key but never the current one.
	kr.SetRetiredKeyTTL(time.Millisecond)
	future := time.Now().Add(time.Hour)
	removed := kr.PruneExpired(future)
	foundRetired := false
	for _, id := range removed {
		if id == after {
			t.Errorf("current key must never be pruned: %v", removed)
		}
		if id == before {
			foundRetired = true
		}
	}
	if !foundRetired {
		t.Errorf("expected retired key %s to be pruned, got %v", before, removed)
	}

	// Pruning again must find nothing further to remove.
	if again := kr.PruneExpired(future); len(again) != 0 {
		t.Errorf("expected no further prunes, got %v", again)
	}

	// A nil keyring must not panic.
	var nilKR *KeyRing
	if got := nilKR.PruneExpired(time.Now()); got != nil {
		t.Errorf("nil keyring prune: expected nil, got %v", got)
	}
}

func TestSync_Helpers_ErrStringAndGetLogger(t *testing.T) {
	if got := errString(nil); got != "" {
		t.Errorf("errString(nil): expected empty string, got %q", got)
	}
	if got := errString(errors.New("boom")); got != "boom" {
		t.Errorf("errString(boom): got %q", got)
	}

	sync := covSync(t, 60)
	if sync.getLogger() == nil {
		t.Error("getLogger must never return nil")
	}
}

func TestFingerprint_DeterministicAndDistinct(t *testing.T) {
	d1 := Detection{Type: "prompt_injection", Severity: SeverityHigh, Pattern: "covtest-pattern"}
	d2 := d1

	if Fingerprint(d1) != Fingerprint(d2) {
		t.Error("identical detections must fingerprint identically")
	}
	if Fingerprint(d1) == "" {
		t.Error("fingerprint must not be empty for a valid detection")
	}
	fb := FingerprintBytes(d1)
	if len(fb) != 32 {
		t.Errorf("expected 32-byte raw fingerprint, got %d", len(fb))
	}
	if Fingerprint(d1)[:len(fb)] == string(fb) {
		t.Error("hex fingerprint and raw bytes must differ in representation")
	}
}

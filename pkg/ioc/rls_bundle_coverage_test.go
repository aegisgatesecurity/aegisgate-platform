// SPDX-License-Identifier: Apache-2.0
// AegisGate Platform — RLS Helpers & Bundle Trust-Anchor Coverage Tests
//
// Exercises the tenant RLS session-variable helpers against a live
// PostgreSQL pool, and the pinned trust-anchor bundle verification
// (positive + forged/anchor-mismatch negative cases) with real
// ECDSA P-256 keys.
package ioc

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
)

// ---------------------------------------------------------------------------
// Tenant RLS helpers (live pool)
// ---------------------------------------------------------------------------

func TestRLS_WithTenantContext_HappyPath(t *testing.T) {
	store := newLivePostgres(t)
	ctx := context.Background()

	var setting string
	err := WithTenantContext(ctx, store.pool, "covtest-rls-tenant", true, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT current_setting('app.tenant_id')`).Scan(&setting)
	})
	if err != nil {
		t.Fatalf("WithTenantContext: %v", err)
	}
	if setting != "covtest-rls-tenant" {
		t.Errorf("expected app.tenant_id to be set inside tx, got %q", setting)
	}

	var admin bool
	err = WithTenantContext(ctx, store.pool, "covtest-rls-tenant", true, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT current_setting('app.is_admin') = 'true'`).Scan(&admin)
	})
	if err != nil {
		t.Fatalf("WithTenantContext(admin): %v", err)
	}
	if !admin {
		t.Error("expected app.is_admin=true inside tx")
	}
}

func TestRLS_WithTenantContext_FnErrorRollsBack(t *testing.T) {
	store := newLivePostgres(t)
	ctx := context.Background()

	sentinel := errors.New("covtest: forced failure")
	err := WithTenantContext(ctx, store.pool, "covtest-rls-tenant", false, func(tx pgx.Tx) error {
		// Write inside the tx, then fail: the write must be rolled back.
		if _, e := tx.Exec(ctx, `INSERT INTO ioc_schema_migrations (version, description) VALUES (987654, 'covtest-rollback')`); e != nil {
			return e
		}
		return sentinel
	})
	if err == nil {
		t.Fatal("expected the fn error to propagate")
	}
	if !strings.Contains(err.Error(), "covtest: forced failure") {
		t.Errorf("unexpected error: %v", err)
	}
	var exists bool
	if err := store.pool.QueryRow(ctx,
		`SELECT EXISTS(SELECT 1 FROM ioc_schema_migrations WHERE version = 987654)`).Scan(&exists); err != nil {
		t.Fatalf("check rollback: %v", err)
	}
	if exists {
		t.Error("transaction was not rolled back after fn error")
	}
}

func TestRLS_WithTenantContext_CancelledContext(t *testing.T) {
	store := newLivePostgres(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	err := WithTenantContext(ctx, store.pool, "covtest", false, func(tx pgx.Tx) error {
		return nil
	})
	if err == nil {
		t.Fatal("expected acquire error with cancelled context")
	}
	if !strings.Contains(err.Error(), "acquire connection") {
		t.Errorf("expected acquire error, got: %v", err)
	}
}

func TestRLS_SetTenantContext_EscapesQuotes(t *testing.T) {
	store := newLivePostgres(t)
	ctx := context.Background()

	// A tenant ID containing a single quote must be escaped, not break SQL.
	evil := "cov'; SELECT 1; --"
	conn, err := store.pool.Acquire(ctx)
	if err != nil {
		t.Fatalf("acquire: %v", err)
	}
	defer conn.Release()

	tx, err := conn.Begin(ctx)
	if err != nil {
		t.Fatalf("begin: %v", err)
	}
	defer tx.Rollback(ctx)

	if err := SetTenantContext(ctx, tx, evil, false); err != nil {
		t.Fatalf("SetTenantContext with quoted tenant: %v", err)
	}
	var setting string
	if err := tx.QueryRow(ctx, `SELECT current_setting('app.tenant_id')`).Scan(&setting); err != nil {
		t.Fatalf("read back setting: %v", err)
	}
	if setting != evil {
		t.Errorf("tenant ID mangled: got %q want %q", setting, evil)
	}
}

func TestRLS_SetAndClearTenantContextOnConn(t *testing.T) {
	store := newLivePostgres(t)
	ctx := context.Background()

	conn, err := store.pool.Acquire(ctx)
	if err != nil {
		t.Fatalf("acquire: %v", err)
	}
	defer conn.Release()

	if err := SetTenantContextOnConn(ctx, conn, "covtest-conn-tenant", true); err != nil {
		t.Fatalf("SetTenantContextOnConn: %v", err)
	}
	var tenant, admin string
	if err := conn.QueryRow(ctx,
		`SELECT current_setting('app.tenant_id'), current_setting('app.is_admin')`).Scan(&tenant, &admin); err != nil {
		t.Fatalf("read session vars: %v", err)
	}
	if tenant != "covtest-conn-tenant" || admin != "true" {
		t.Errorf("session vars wrong: tenant=%q admin=%q", tenant, admin)
	}

	if err := ClearTenantContextOnConn(ctx, conn); err != nil {
		t.Fatalf("ClearTenantContextOnConn: %v", err)
	}
	if err := conn.QueryRow(ctx,
		`SELECT current_setting('app.tenant_id'), current_setting('app.is_admin')`).Scan(&tenant, &admin); err != nil {
		t.Fatalf("re-read session vars: %v", err)
	}
	if tenant != "" || admin != "false" {
		t.Errorf("clear failed: tenant=%q admin=%q", tenant, admin)
	}
}

func TestRLS_WithTenantContextOrPool_NilPool(t *testing.T) {
	err := WithTenantContextOrPool(context.Background(), nil, "t", false, func(q DBQuerier) error {
		return nil
	})
	if err == nil || !strings.Contains(err.Error(), "nil") {
		t.Errorf("expected nil-pool error, got %v", err)
	}
}

// ---------------------------------------------------------------------------
// Bundle trust-anchor verification
// ---------------------------------------------------------------------------

// signTestBundle builds and signs a bundle with a fresh P-256 key and
// returns the bundle plus the SEC 1 public key bytes to pin as anchor.
func signTestBundle(t *testing.T) (*Bundle, []byte) {
	t.Helper()

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	b := NewBundle("covtest-instance")
	b.Add(IOCAttestation{Fingerprint: strings.Repeat("ab", 32)})
	if err := b.Sign(priv, "covtest-key-1"); err != nil {
		t.Fatalf("Sign: %v", err)
	}
	anchor, err := PublicKeyToSEC1(&priv.PublicKey)
	if err != nil {
		t.Fatalf("PublicKeyToSEC1: %v", err)
	}
	return b, anchor
}

func TestBundleTrustAnchor_VerifyOK(t *testing.T) {
	b, anchor := signTestBundle(t)
	if err := VerifyBundleSignatureWithKey(b, anchor); err != nil {
		t.Fatalf("trust-anchor verify: %v", err)
	}
}

func TestBundleTrustAnchor_EmptyAnchor(t *testing.T) {
	b, _ := signTestBundle(t)
	if err := VerifyBundleSignatureWithKey(b, nil); err == nil {
		t.Error("empty trust anchor: expected error")
	}
}

func TestBundleTrustAnchor_InvalidAnchor(t *testing.T) {
	b, _ := signTestBundle(t)
	if err := VerifyBundleSignatureWithKey(b, []byte("not-a-key")); err == nil {
		t.Error("invalid trust anchor bytes: expected error")
	}
}

func TestBundleTrustAnchor_WrongAnchorRejectsForgedBundle(t *testing.T) {
	// Negative: a forger signs a bundle with their own key; the pinned
	// anchor must reject it even though the bundle is self-consistent.
	b, _ := signTestBundle(t)

	other, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(other): %v", err)
	}
	otherAnchor, err := PublicKeyToSEC1(&other.PublicKey)
	if err != nil {
		t.Fatalf("PublicKeyToSEC1(other): %v", err)
	}
	err = VerifyBundleSignatureWithKey(b, otherAnchor)
	if err == nil {
		t.Fatal("expected trust-anchor mismatch error")
	}
	if !strings.Contains(err.Error(), "pinned trust anchor") {
		t.Errorf("unexpected error: %v", err)
	}
}

func TestBundleTrustAnchor_TamperedBundleRejected(t *testing.T) {
	b, anchor := signTestBundle(t)

	// Tamper with the payload after signing; the signature must fail.
	tampered := *b
	tampered.InstanceID = "attacker-instance"
	if err := VerifyBundleSignatureWithKey(&tampered, anchor); err == nil {
		t.Error("tampered bundle: expected verification failure")
	}

	// Tamper with the embedded key while keeping the signature: the
	// anchor equality check must reject before any signature check.
	forged := *b
	forged.PublicKey.KeyID = "forged-key"
	if err := VerifyBundleSignatureWithKey(&forged, anchor); err == nil {
		t.Error("forged key ID: expected verification failure")
	}
}

func TestBundleTrustAnchor_NilBundle(t *testing.T) {
	// A nil bundle must not panic in the trust-anchor path.
	if err := VerifyBundleSignatureWithKey(nil, []byte("x")); err == nil {
		t.Error("nil bundle: expected error")
	}
	if err := VerifyBundleSignature(nil); err == nil {
		t.Error("VerifyBundleSignature(nil): expected error")
	}
}

func TestBundle_VerifyBundleSignature_NegativeBranches(t *testing.T) {
	b, _ := signTestBundle(t)

	// Unsupported signature algorithm.
	badAlg := *b
	badAlg.Signature.Algorithm = "rsa-4096"
	if err := VerifyBundleSignature(&badAlg); err == nil ||
		!strings.Contains(err.Error(), "unsupported signature algorithm") {
		t.Errorf("bad signature algorithm: %v", err)
	}

	// Unsupported public key algorithm.
	badPub := *b
	badPub.PublicKey.Algorithm = "rsa-4096"
	if err := VerifyBundleSignature(&badPub); err == nil ||
		!strings.Contains(err.Error(), "unsupported public key algorithm") {
		t.Errorf("bad public key algorithm: %v", err)
	}

	// KeyID mismatch between signature and public key.
	mismatch := *b
	mismatch.Signature.KeyID = "other-key"
	if err := VerifyBundleSignature(&mismatch); err == nil ||
		!strings.Contains(err.Error(), "keyId mismatch") {
		t.Errorf("keyId mismatch: %v", err)
	}

	// Corrupt embedded public key value.
	badKeyVal := *b
	badKeyVal.PublicKey.Value = "!!!notbase64!!!"
	if err := VerifyBundleSignature(&badKeyVal); err == nil {
		t.Error("corrupt public key: expected error")
	}

	// Empty signature value.
	emptySig := *b
	emptySig.Signature.Value = ""
	if err := VerifyBundleSignature(&emptySig); err == nil {
		t.Error("empty signature: expected error")
	}

	// Corrupt signature value (valid base64, wrong bytes).
	corruptSig := *b
	corruptSig.Signature.Value = base64.StdEncoding.EncodeToString([]byte("XXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXX"))
	if err := VerifyBundleSignature(&corruptSig); err == nil ||
		!strings.Contains(err.Error(), "verification failed") {
		t.Errorf("corrupt signature: %v", err)
	}
}

func TestBundle_PayloadMarshalsDeterministically(t *testing.T) {
	b1, _ := signTestBundle(t)
	p1, err := b1.bundlePayload()
	if err != nil {
		t.Fatalf("bundlePayload: %v", err)
	}
	p2, err := b1.bundlePayload()
	if err != nil {
		t.Fatalf("bundlePayload(second): %v", err)
	}
	if string(p1) != string(p2) {
		t.Error("bundle payload is not deterministic")
	}
	if len(p1) == 0 {
		t.Error("payload must not be empty for a signed bundle")
	}
}

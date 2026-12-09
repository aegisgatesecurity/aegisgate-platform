// SPDX-License-Identifier: Apache-2.0
// AegisGate Platform — Lens Entitlement PQC dual-sign (Phase 6, surface 6)
//
// pqc.go wires the shared pkg/pqcsign envelope library into the Lens
// entitlement attestation surface (design doc .workingdirectory/
// pqc-signature-rotation-design.md §3 surface 6 + §4). Phase 6 follows
// the Phase 2 (evidence) pattern:
//
//   - issuance dual-signs: minting configured with an ML-DSA-65 sign
//     key emits a pqcsign envelope (classical ECDSA-P256 leg — the
//     SAME key/keyId as the attestation's legacy signature — plus
//     the ML-DSA-65 leg) attached BEFORE the legacy attestation
//     signature is computed, so the legacy signature COVERS the
//     envelope and envelope stripping breaks the classical leg
//     (no downgrade to a still-verifying classical-only artifact);
//   - verification accepts both shapes during the compat window:
//     envelope-bearing attestations verify STRICTLY via
//     pqcsign.Verify (every leg valid and keyset-anchored, and the
//     legacy attestation signature over the envelope-bearing
//     payload), legacy (envelope-free) attestations verify as
//     before. Lens-side (the actual field consumer) applies the
//     same window with WebCrypto feature detection (Chrome <155
//     cannot verify ML-DSA and stays on the classical leg — the
//     documented compat window in §4.2).
//
// Cross-language constraint (deferred from P0): the envelope's
// canonical SignedBytes are deterministic Go-side via json.Marshal of
// envelopeCore; the Lens JS verifier reproduces those bytes and the
// payload bytes byte-identically, proven by the shared fixture loop
// (fixture_gen_pqc_test.go → aegisgate-lens
// test/unit/fixtures/entitlement-pqc-fixture.json →
// test/unit/entitlement-pqc.test.mjs).

package entitlement

import (
	"crypto/ecdsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"time"

	"github.com/aegisgatesecurity/aegisgate-platform/pkg/ioc"
	"github.com/aegisgatesecurity/aegisgate-platform/pkg/pqcsign"
)

// classicalIssuanceCutoffISO is the G2 switchover-anchored classical
// issuance cutoff for the entitlement surface. Entitlement
// attestations are short-lived (TTL days, 72h Lens grace), so the
// window is governed by the same customer-visible date the evidence
// (Phase 2) and MCP (Phase 5 design) surfaces use: 2027-06-30.
const classicalIssuanceCutoffISO = "2027-06-30T23:59:59Z"

// ClassicalIssuanceCutoff returns the entitlement-surface classical
// issuance cutoff (G2 sunset date).
func ClassicalIssuanceCutoff() time.Time {
	t, err := time.Parse(time.RFC3339, classicalIssuanceCutoffISO)
	if err != nil {
		return time.Time{} // fail-closed zero policy
	}
	return t
}

// DefaultSunsetPolicy returns the entitlement-surface sunset policy.
func DefaultSunsetPolicy() *pqcsign.SunsetPolicy {
	return &pqcsign.SunsetPolicy{ClassicalCutoff: ClassicalIssuanceCutoff()}
}

// EntitlementPQCEnvelope is the wire name of the dual-sign envelope
// field on the attestation.
const EntitlementPQCEnvelope = "pqcEnvelope"

// PQCPayload returns the canonical bytes the pqcsign envelope
// covers: the attestation with BOTH the legacy Signature field and
// the PQCEnvelope field zeroed. This is the envelope's payload (its
// sha256 is the envelope's payloadHash).
func (e *EntitlementAttestation) PQCPayload() ([]byte, error) {
	if e == nil {
		return nil, fmt.Errorf("nil attestation")
	}
	return e.payloadJSON(nil)
}

// payloadJSON marshals the canonical attestation shape (mirrors the
// anonymous-struct approach so field order is pinned in one place).
// Signature is ALWAYS zeroed (it covers these bytes); env overrides
// the PQCEnvelope field (nil = omitted).
func (e *EntitlementAttestation) payloadJSON(env *pqcsign.Envelope) ([]byte, error) {
	tmp := struct {
		Version     int                   `json:"v"`
		Serial      string                `json:"serial"`
		TenantID    string                `json:"tenantId"`
		SeatID      string                `json:"seatId"`
		Tier        string                `json:"tier"`
		Features    []string              `json:"features,omitempty"`
		IssuedAt    time.Time             `json:"issuedAt"`
		ExpiresAt   time.Time             `json:"expiresAt"`
		PublicKey   ioc.PublicKeyEnvelope `json:"publicKey"`
		PQCEnvelope *pqcsign.Envelope     `json:"pqcEnvelope,omitempty"`
		Signature   ioc.SignatureEnvelope `json:"signature"`
	}{
		Version:     e.Version,
		Serial:      e.Serial,
		TenantID:    e.TenantID,
		SeatID:      e.SeatID,
		Tier:        e.Tier,
		Features:    e.Features,
		IssuedAt:    e.IssuedAt,
		ExpiresAt:   e.ExpiresAt,
		PublicKey:   e.PublicKey,
		PQCEnvelope: env,
		Signature:   ioc.SignatureEnvelope{}, // always zeroed: it covers these bytes
	}
	return json.Marshal(tmp)
}

// SignDualWithKeyRing signs the attestation dual-sign style: it first
// computes the pqcsign envelope over PQCPayload (classical ECDSA-P256
// leg from the keyring's current key — same key AND keyId as the
// attestation's legacy signature — plus every key in pqcKeys,
// typically one ML-DSA-65 key), attaches it, and THEN computes the
// legacy attestation signature over the envelope-bearing payload.
// pqcKeys empty = legacy-only signing (back-compat, no envelope).
func (e *EntitlementAttestation) SignDualWithKeyRing(kr *ioc.KeyRing, pqcKeys []pqcsign.SignKey) error {
	if kr == nil {
		return fmt.Errorf("nil keyring")
	}
	keyID, priv, err := kr.CurrentKey()
	if err != nil {
		return fmt.Errorf("keyring current key: %w", err)
	}

	// The envelope's classical leg must address the SAME keyId the
	// attestation's legacy signature will use, so the Lens anchor
	// (keyId-keyed) covers both legs with one entry. The PublicKey
	// envelope must be materialized BEFORE the envelope payload is
	// computed (it is part of the signed bytes).
	if len(pqcKeys) > 0 {
		pubBytes, err := ioc.PublicKeyToSEC1(&priv.PublicKey)
		if err != nil {
			return fmt.Errorf("encode public key: %w", err)
		}
		e.Version = EntitlementVersion
		e.PublicKey = ioc.PublicKeyEnvelope{
			Algorithm: ioc.AlgorithmECDSAP256,
			KeyID:     keyID,
			Value:     base64.StdEncoding.EncodeToString(pubBytes),
		}
		ecdsaKey := priv
		classicalLeg, err := pqcsign.NewSignKey(pqcsign.AlgECDSAP256, keyID, ecdsaKey)
		if err != nil {
			return fmt.Errorf("classical envelope leg: %w", err)
		}
		keys := append([]pqcsign.SignKey{classicalLeg}, pqcKeys...)

		// Zero both Signature (always) and PQCEnvelope (defensive;
		// re-signing must not cover a previous envelope) before
		// computing the envelope's payload.
		e.Signature = ioc.SignatureEnvelope{}
		e.PQCEnvelope = nil
		payload, err := e.PQCPayload()
		if err != nil {
			return fmt.Errorf("compute PQC payload: %w", err)
		}
		env, err := pqcsign.Sign(payload, e.IssuedAt, &e.ExpiresAt, keys...)
		if err != nil {
			return fmt.Errorf("PQC envelope: %w", err)
		}
		e.PQCEnvelope = env
	} else {
		e.PQCEnvelope = nil
	}

	// Legacy signature over the envelope-bearing payload: envelope
	// stripping now breaks the classical attestation leg.
	return e.SignWithKeyRing(kr)
}

// VerifyPQC is the Phase 6 window verifier. Envelope-bearing
// attestations verify STRICTLY: the pqcsign envelope is verified via
// pqcsign.Verify (fail-closed across every leg, keyset-anchored) AND
// the legacy attestation signature must verify over the
// envelope-bearing payload (anti-stripping bind). Envelope-free
// (legacy) attestations verify as in Verify() and are accepted only
// when their issuance date is acceptable under the sunset policy
// (pass &pqcsign.SunsetPolicy{} for the strict zero policy).
func (e *EntitlementAttestation) VerifyPQC(ks *pqcsign.KeySet, pol *pqcsign.SunsetPolicy, now time.Time) (*pqcsign.VerifyResult, error) {
	if e == nil {
		return nil, fmt.Errorf("nil attestation")
	}
	if pol == nil {
		pol = DefaultSunsetPolicy()
	}
	if e.PQCEnvelope != nil {
		if ks == nil {
			return nil, fmt.Errorf("nil keyset (PQC envelope requires anchored keyset)")
		}
		payload, err := e.PQCPayload()
		if err != nil {
			return nil, fmt.Errorf("compute PQC payload: %w", err)
		}
		res, err := pqcsign.Verify(e.PQCEnvelope, payload, ks, pol, now)
		if err != nil {
			return nil, err
		}
		// Anti-stripping bind: the legacy attestation signature covers
		// the envelope bytes; it must verify too.
		if err := e.verifyAttestationSignature(); err != nil {
			return nil, err
		}
		return res, nil
	}
	// Legacy (envelope-free) path: unchanged verification + sunset.
	if err := e.Verify(); err != nil {
		return nil, err
	}
	if !pol.ClassicalAcceptable(e.IssuedAt) {
		return nil, fmt.Errorf("classical-only attestation issued %s after classical cutoff %s (PQC signature required)",
			e.IssuedAt.UTC().Format(time.RFC3339), pol.ClassicalCutoff.UTC().Format(time.RFC3339))
	}
	return &pqcsign.VerifyResult{ClassicalVerified: true, ValidKeyIDs: []string{e.Signature.KeyID}}, nil
}

// verifyAttestationSignature verifies ONLY the legacy attestation
// ECDSA signature (anchor-independent; consumers such as Lens anchor
// to their embedded keyset). Mirrors Verify's signature half.
func (e *EntitlementAttestation) verifyAttestationSignature() error {
	pubBytes, err := base64.StdEncoding.DecodeString(e.PublicKey.Value)
	if err != nil {
		return fmt.Errorf("decode public key: %w", err)
	}
	pub, err := ioc.ParsePublicKey(pubBytes)
	if err != nil {
		return fmt.Errorf("parse public key: %w", err)
	}
	sigBytes, err := base64.StdEncoding.DecodeString(e.Signature.Value)
	if err != nil {
		return fmt.Errorf("decode signature: %w", err)
	}
	if len(sigBytes) == 0 {
		return fmt.Errorf("empty signature")
	}
	payload, err := e.Payload()
	if err != nil {
		return fmt.Errorf("compute payload: %w", err)
	}
	digest := sha256.Sum256(payload)
	if !ecdsa.VerifyASN1(pub, digest[:], sigBytes) {
		return fmt.Errorf("attestation signature verification failed (envelope-stripping bind)")
	}
	return nil
}

// PQCKeySetHandler serves the Phase 6 entitlement dual-sign keyset
// (the Lens anchor update path): the classical (ECDSA P-256) and
// post-quantum (ML-DSA-65) public keys keyed by the keyIds used in
// envelope signatures, at GET /api/v1/entitlement/keyset. Lens
// ships an embedded frozen subset (src/entitlement-keyset.js); this
// endpoint exists so a future extension update can refresh the
// embedded anchor from the canonical source of truth.
func PQCKeySetHandler(ks *pqcsign.KeySet) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if ks == nil {
			http.Error(w, "entitlement PQC keyset not configured", http.StatusServiceUnavailable)
			return
		}
		js, err := ks.Marshal()
		if err != nil {
			http.Error(w, "keyset unavailable", http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "public, max-age=300")
		w.WriteHeader(http.StatusOK)
		if r.Method == http.MethodHead {
			return
		}
		_, _ = w.Write(js)
	})
}

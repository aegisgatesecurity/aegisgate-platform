// SPDX-License-Identifier: Apache-2.0
// AegisGate Platform — Evidence PQC dual-sign (Phase 2, surface 2)
//
// pqc.go wires the shared pkg/pqcsign envelope library into the
// evidence surface (design doc .workingdirectory/
// pqc-signature-rotation-design.md §3 surface 2). Phase 2 is a
// VERIFY-FIRST rollout:
//
//   - verification accepts BOTH the legacy ECDSA-only Signature
//     field AND the new pqcsign envelope during the transition
//     window; the legacy path is accepted only for artifacts
//     ISSUED at or before ClassicalIssuanceCutoff (G2
//     issuance-date-keyed sunset — old-but-valid artifacts keep
//     verifying, nobody can mint new classical-only artifacts
//     past the cutoff);
//   - issuance dual-signs: builders configured with PQCSignKeys
//     emit the envelope (legacy classical leg + ML-DSA-65 leg,
//     both anchored in the verifier keyset).
//
// Strict fail-closed semantics across the whole envelope signature
// list are inherited from pqcsign.Verify: BOTH legs must verify and
// be keyset-anchored during the window; a verifier whose keyset is
// missing either leg's keyId rejects the envelope.

package evidence

import (
	"crypto"
	"crypto/ecdsa"
	"fmt"
	"net/http"
	"time"

	"github.com/aegisgatesecurity/aegisgate-platform/pkg/pqcsign"
)

// classicalIssuanceCutoffISO is the switchover-anchored classical
// issuance cutoff for the evidence surface (G2). Rationale:
// Phase 2 ships the verifying side in December 2026 and new
// issuance begins dual-signing immediately, so no NEW classical-
// only evidence artifact is minted from this commit forward. The
// cutoff exists so legacy artifacts signed by already-deployed
// (downlevel) signers — and any manifests those deployments mint
// until they upgrade — keep verifying until the platform's next
// two scheduled quarterly releases have soaked. The design doc
// (§3, per-surface note 2) sunsets classical acceptance "~2
// releases later": two quarterly releases after the 2026-12-09
// switchover lands at 2027-06-30, the same date the design doc
// already selects for the MCP classical sunset (§3 note 3), so
// one customer-visible migration date covers both surfaces.
// Issuance-date-keyed: artifacts ISSUED at or before the cutoff
// verify classically forever (evidence artifacts carry no natural
// expiry of their own); artifacts issued after it must carry a
// valid ML-DSA leg.
const classicalIssuanceCutoffISO = "2027-06-30T23:59:59Z"

// ClassicalIssuanceCutoff returns the evidence-surface classical
// issuance cutoff (the switchover-anchored G2 sunset date). Callers
// that need to override the window (e.g., a customer with a longer
// migration tail) construct their own pqcsign.SunsetPolicy instead.
func ClassicalIssuanceCutoff() time.Time {
	t, err := time.Parse(time.RFC3339, classicalIssuanceCutoffISO)
	if err != nil {
		// A malformed compile-time constant is a programming error;
		// the zero value is fail-closed (accepts no classical-only
		// artifacts), so returning it here is safe.
		return time.Time{}
	}
	return t
}

// DefaultSunsetPolicy returns the evidence-surface sunset policy
// anchored to ClassicalIssuanceCutoff. During the window, legacy
// (classical-only) artifacts issued at or before the cutoff keep
// verifying; after the cutoff every artifact must carry a valid
// post-quantum (ML-DSA) signature.
func DefaultSunsetPolicy() *pqcsign.SunsetPolicy {
	return &pqcsign.SunsetPolicy{ClassicalCutoff: ClassicalIssuanceCutoff()}
}

// asECDSAKey extracts the *ecdsa.PrivateKey from the any-typed
// builder dependency (kept as a helper so the BuilderDeps struct
// stays in builder.go without an import cycle concern).
func asECDSAKey(k any) (crypto.Signer, error) {
	ek, ok := k.(*ecdsa.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("evidence: signing key is not an ECDSA P-256 private key")
	}
	return ek, nil
}

// SignKeysForBuilder assembles the dual-sign key list for a
// builder whose classical leg is the existing platform ECDSA
// signing key (keyID as used in the legacy Signature field, so
// the same keyId addresses the keyset entry) plus zero or more
// additional (post-quantum) sign keys. This is the issuance-side
// helper for Phase 2: when pqcKeys is empty the returned list has
// exactly one classical key, and callers that do not want an
// envelope at all skip envelope signing.
func SignKeysForBuilder(signingKey any, keyID string, pqcKeys []pqcsign.SignKey) ([]pqcsign.SignKey, error) {
	if len(pqcKeys) == 0 {
		return nil, nil
	}
	ecdsaKey, err := asECDSAKey(signingKey)
	if err != nil {
		return nil, err
	}
	leg, err := pqcsign.NewSignKey(pqcsign.AlgECDSAP256, keyID, ecdsaKey)
	if err != nil {
		return nil, fmt.Errorf("evidence: classical envelope leg: %w", err)
	}
	out := make([]pqcsign.SignKey, 0, 1+len(pqcKeys))
	out = append(out, leg)
	out = append(out, pqcKeys...)
	return out, nil
}

// VerifyWithPolicy is the Phase 2 window verifier for evidence
// manifests. It accepts BOTH field formats during the transition
// window:
//
//   - Manifest.PQCEnvelope present: the envelope is authoritative
//     and verified via pqcsign.Verify — strict, fail-closed across
//     the whole signature list (every leg must be valid and
//     keyset-anchored; a keyset missing a leg's keyId rejects the
//     envelope). The manifest's canonical bytes (Signature and
//     PQCEnvelope zeroed) are the envelope payload.
//   - Manifest.PQCEnvelope nil (legacy field artifact): the legacy
//     ECDSA Signature is verified as in Verify, then the G2
//     sunset policy is applied to the signature's issuance date
//     (Signature.SignedAt). A zero SignedAt is fail-closed
//     (rejected) under a non-zero policy.
//
// pol == nil falls back to DefaultSunsetPolicy (the documented
// evidence-surface window); pass &pqcsign.SunsetPolicy{} for the
// strict zero policy (no classical-only acceptance, the migration
// end state). now is injected for testability; pass time.Now() in
// production.
func VerifyWithPolicy(m *Manifest, ks *pqcsign.KeySet, pol *pqcsign.SunsetPolicy, now time.Time) (*pqcsign.VerifyResult, error) {
	if m == nil {
		return nil, fmt.Errorf("evidence: nil manifest")
	}
	if pol == nil {
		pol = DefaultSunsetPolicy()
	}
	if m.PQCEnvelope != nil {
		payload, err := pqcPayload(m)
		if err != nil {
			return nil, err
		}
		return pqcsign.Verify(m.PQCEnvelope, payload, ks, pol, now)
	}
	// Legacy path: classical ECDSA-only artifact. Verify the
	// signature exactly as the pre-Phase-2 verifiers did (field
	// compat), then apply the issuance-date-keyed cutoff.
	if err := Verify(m); err != nil {
		return nil, err
	}
	if m.Signature.SignedAt.IsZero() {
		return nil, fmt.Errorf("%w: legacy manifest has no issuance date (SignedAt zero); cannot evaluate classical cutoff", ErrSignatureInvalid)
	}
	if !pol.ClassicalAcceptable(m.Signature.SignedAt) {
		return nil, fmt.Errorf("evidence: classical-only manifest issued %s after classical cutoff %s (PQC signature required)",
			m.Signature.SignedAt.UTC().Format(time.RFC3339), pol.ClassicalCutoff.UTC().Format(time.RFC3339))
	}
	return &pqcsign.VerifyResult{ClassicalVerified: true, ValidKeyIDs: []string{m.Signature.KeyID}}, nil
}

// pqcPayload returns the canonical manifest bytes covered by the
// PQC envelope: the manifest with BOTH the legacy Signature field
// and the PQCEnvelope field zeroed.
func pqcPayload(m *Manifest) ([]byte, error) {
	c := *m
	c.Signature = Signature{}
	c.PQCEnvelope = nil
	payload, err := canonicalJSON(&c)
	if err != nil {
		return nil, fmt.Errorf("evidence: canonicalize for PQC envelope: %w", err)
	}
	return payload, nil
}

// signPQCEnvelope emits the dual-signature envelope over the
// manifest's canonical bytes and attaches it. Called from the
// builder when PQ sign keys are configured. The envelope is
// attached BEFORE the legacy signature is computed so the legacy
// ECDSA signature covers the envelope (envelope stripping breaks
// the legacy signature and therefore cannot downgrade a dual-
// signed artifact to a classical-only one that still verifies).
func (b *Builder) signPQCEnvelope(m *Manifest, signedAt time.Time) error {
	if len(b.deps.PQCSignKeys) == 0 {
		return nil
	}
	keys, err := SignKeysForBuilder(b.deps.SigningKey, b.deps.KeyID, b.deps.PQCSignKeys)
	if err != nil {
		return err
	}
	payload, err := pqcPayload(m)
	if err != nil {
		return err
	}
	env, err := pqcsign.Sign(payload, signedAt, nil, keys...)
	if err != nil {
		return fmt.Errorf("evidence: PQC envelope: %w", err)
	}
	m.PQCEnvelope = env
	return nil
}

// KeySetHandler returns an http.Handler that serves the Phase 2
// evidence dual-sign keyset at the canonical well-known URL
// (/.well-known/aegisgate-evidence-keyset.json). The keyset is the
// verifier-side anchor for the PQC envelope: it carries the
// classical (ECDSA P-256) and post-quantum (ML-DSA-65) public keys
// keyed by the keyIds used in envelope signatures. Verification is
// fail-closed against this set (unknown keyId = rejection), so
// auditors must fetch the canonical keyset rather than trusting
// keys embedded in a manifest.
func KeySetHandler(ks *pqcsign.KeySet) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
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

// VerifyCrossProtocolWithPolicy is the Phase 2 window verifier for
// cross-protocol manifests, mirroring VerifyWithPolicy.
func VerifyCrossProtocolWithPolicy(cp *CrossProtocolManifest, ks *pqcsign.KeySet, pol *pqcsign.SunsetPolicy, now time.Time) (*pqcsign.VerifyResult, error) {
	if cp == nil {
		return nil, fmt.Errorf("evidence: nil cross-protocol manifest")
	}
	if pol == nil {
		pol = DefaultSunsetPolicy()
	}
	if cp.PQCEnvelope != nil {
		c := *cp
		c.Signature = Signature{}
		c.PQCEnvelope = nil
		payload, err := canonicalJSON(&c)
		if err != nil {
			return nil, fmt.Errorf("evidence: canonicalize cross-protocol for PQC envelope: %w", err)
		}
		return pqcsign.Verify(cp.PQCEnvelope, payload, ks, pol, now)
	}
	if err := VerifyCrossProtocol(cp); err != nil {
		return nil, err
	}
	if cp.Signature.SignedAt.IsZero() {
		return nil, fmt.Errorf("%w: cross-protocol manifest has no issuance date (SignedAt zero); cannot evaluate classical cutoff", ErrSignatureInvalid)
	}
	if !pol.ClassicalAcceptable(cp.Signature.SignedAt) {
		return nil, fmt.Errorf("evidence: classical-only cross-protocol manifest issued %s after classical cutoff %s (PQC signature required)",
			cp.Signature.SignedAt.UTC().Format(time.RFC3339), pol.ClassicalCutoff.UTC().Format(time.RFC3339))
	}
	return &pqcsign.VerifyResult{ClassicalVerified: true, ValidKeyIDs: []string{cp.Signature.KeyID}}, nil
}

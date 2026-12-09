// SPDX-License-Identifier: Apache-2.0
// AegisGate Platform — License PQC dual-sign (Phase 3, surface 1)
//
// pqc.go wires the shared pkg/pqcsign envelope library into the
// license surface (design doc .workingdirectory/
// pqc-signature-rotation-design.md §3 surface 1, per-surface note 1:
// "highest breakage risk — field artifacts must keep verifying").
// Phase 3 follows the PROVEN Phase 2 shape (pkg/evidence/pqc.go,
// commit ea6942fc): verify-first, dual-sign issuance, strict
// fail-closed across the envelope signature list.
//
// Format:
//
//   - v1 (legacy, ALL licenses issued before this commit): the
//     LicenseKeyFormat.Signature field carries a raw ECDSA P-256
//     r||s signature over json.Marshal(payload). GRANDFATHERED per
//     the approved G2 amendment: a v1 license keeps verifying
//     classically until ITS OWN natural expiry date passes (the
//     payload's expires_at + grace period, exactly the pre-Phase-3
//     semantics). The 2027-06-30 classicalIssuanceCutoff below
//     governs only classical-only pqcsign ENVELOPES (see below);
//     grandfathering of the v1 field format to natural expiry
//     takes precedence over any cutoff, per the approved ruling.
//
//   - v2 (dual-signed, emitted by licensegen once the offline
//     ML-DSA-65 root-key ceremony seed is available): the license
//     carries a pqcsign envelope (ECDSA-P256 leg + ML-DSA-65 leg)
//     over the SAME canonical payload bytes the legacy signature
//     covers (json.Marshal(LicensePayload)), plus the legacy
//     ECDSA signature as before. Downlevel verifiers ignore the
//     envelope and keep verifying; new verifiers require BOTH the
//     legacy signature and every envelope leg. NOTE (honest
//     limitation, accepted by the approved grandfathering ruling):
//     because the legacy signature covers the payload and not the
//     envelope field, stripping a v2 license's envelope yields a
//     valid v1 license — this is not a trust downgrade, since the
//     stripped artifact is still our genuinely-signed payload with
//     its natural expiry; the ML-DSA leg exists to keep the
//     artifact forgeable-resistant AFTER CRQC, not to bind the
//     envelope to the field format.
//
// Verification is fail-closed on BOTH legs of a v2 license: the
// legacy ECDSA signature must verify AND every envelope signature
// must verify against the anchored verifier keyset (unknown keyId
// = rejection, never skip — inherited from pqcsign.Verify). A
// classical-only envelope (no ML-DSA leg) verifies only when it
// was ISSUED at or before the classical issuance cutoff (G2
// issuance-date-keyed sunset, aligned with the evidence surface's
// classicalIssuanceCutoffISO).

package license

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"encoding/json"
	"fmt"
	"time"

	"github.com/aegisgatesecurity/aegisgate-platform/pkg/pqcsign"
)

// classicalIssuanceCutoffISO is the switchover-anchored classical
// issuance cutoff for the license surface, aligned with the
// evidence/assessment surface (pkg/evidence classicalIssuanceCutoffISO,
// 2027-06-30). It applies ONLY to classical-only pqcsign envelopes;
// the v1 legacy FIELD format is grandfathered to natural expiry per
// the approved G2 ruling (see file header) and is NOT evaluated
// against this cutoff.
const classicalIssuanceCutoffISO = "2027-06-30T23:59:59Z"

// ClassicalIssuanceCutoff returns the license-surface classical
// issuance cutoff (the switchover-anchored G2 sunset date, aligned
// with the evidence surface).
func ClassicalIssuanceCutoff() time.Time {
	t, err := time.Parse(time.RFC3339, classicalIssuanceCutoffISO)
	if err != nil {
		// A malformed compile-time constant is a programming error;
		// the zero value is fail-closed (accepts no classical-only
		// envelopes), so returning it here is safe.
		return time.Time{}
	}
	return t
}

// DefaultSunsetPolicy returns the license-surface sunset policy
// anchored to ClassicalIssuanceCutoff. It governs classical-only
// ENVELOPES only; v1 legacy field licenses are grandfathered to
// their natural expiry and never consult it.
func DefaultSunsetPolicy() *pqcsign.SunsetPolicy {
	return &pqcsign.SunsetPolicy{ClassicalCutoff: ClassicalIssuanceCutoff()}
}

// EnvelopePayload returns the canonical bytes covered by the PQC
// envelope: json.Marshal of the license payload — the SAME bytes
// the legacy ECDSA signature covers (see Manager.verifySignature),
// so both signature systems bind to one canonical form and
// json.Marshal determinism guarantees issuer/verifier agreement.
func EnvelopePayload(kf *LicenseKeyFormat) ([]byte, error) {
	if kf == nil {
		return nil, fmt.Errorf("license: nil key format")
	}
	payload, err := json.Marshal(&kf.Payload)
	if err != nil {
		return nil, fmt.Errorf("license: canonicalize for PQC envelope: %w", err)
	}
	return payload, nil
}

// LegacyECDSAKeyID derives the envelope keyId for the classical
// (ECDSA P-256) leg from the SEC 1 encoding of the verification
// public key. The licensegen ceremony and the verifier keyset both
// derive the same keyId from the same key material, so a leg always
// addresses the keyset entry without operator bookkeeping.
func LegacyECDSAKeyID(pub *ecdsa.PublicKey) (string, error) {
	if pub == nil {
		return "", fmt.Errorf("license: nil ECDSA public key")
	}
	//nolint:staticcheck // SA1019: elliptic.Marshal is deprecated as of
	// Go 1.26 but remains the canonical uncompressed-point encoding for
	// the pqcsign ECDSA-P256 leg (see pkg/pqcsign/alg.go). Same
	// justification as cmd/aegisgate-platform/evidence_wiring.go.
	pubBytes := elliptic.Marshal(elliptic.P256(), pub.X, pub.Y)
	return pqcsign.SuggestKeyID(pqcsign.AlgECDSAP256, pubBytes), nil
}

// PQCKeySetFor builds the license verifier keyset anchoring the
// classical leg (the ECDSA verification public key, under its
// material-derived keyId) plus zero or more additional anchored
// entries (the ML-DSA-65 license root public key from the offline
// ceremony). This is the Phase 3 analogue of the Phase 2
// evidenceKeySet helper: the keyset is the fail-closed trust anchor
// — keys carried inside a license are never trusted.
func PQCKeySetFor(ecdsaPub *ecdsa.PublicKey, extra ...pqcsign.PublicKeyEntry) (*pqcsign.KeySet, error) {
	keyID, err := LegacyECDSAKeyID(ecdsaPub)
	if err != nil {
		return nil, err
	}
	pubBytes := elliptic.Marshal(elliptic.P256(), ecdsaPub.X, ecdsaPub.Y) //nolint:staticcheck // SA1019: see LegacyECDSAKeyID
	ks := pqcsign.NewKeySet()
	if err := ks.AddKey(pqcsign.PublicKeyEntry{
		KeyID:     keyID,
		Alg:       pqcsign.AlgECDSAP256,
		Key:       pubBytes,
		CreatedAt: time.Now().UTC(),
	}); err != nil {
		return nil, fmt.Errorf("license: anchor classical leg: %w", err)
	}
	for _, e := range extra {
		if err := ks.AddKey(e); err != nil {
			return nil, fmt.Errorf("license: anchor %s leg %q: %w", e.Alg, e.KeyID, err)
		}
	}
	return ks, nil
}

// SignDualLicense produces the v2 dual-signed LicenseKeyFormat
// signature set: a pqcsign envelope (classical ECDSA-P256 leg +
// post-quantum legs, typically ML-DSA-65) over the canonical
// envelope payload, attached to kf. The raw legacy signature bytes
// (base64, over the same payload bytes) are computed by the caller
// exactly as for v1 and remain authoritative for downlevel
// verifiers. expires is the license's natural expiry; it is
// intentionally NOT copied into the envelope (the payload's own
// expiry + grace-period semantics remain authoritative), so a
// perpetual license stays perpetual and a grace-period license
// keeps its grace window.
//
// The classical leg keyId MUST be LegacyECDSAKeyID for the signing
// private key so verifiers resolve the keyset entry built from the
// matching public key. This is the issuance-side helper for
// cmd/licensegen; the platform itself never issues licenses.
func SignDualLicense(kf *LicenseKeyFormat, classicalLeg pqcsign.SignKey, pqcKeys []pqcsign.SignKey, issuedAt time.Time) error {
	if kf == nil {
		return fmt.Errorf("license: nil key format")
	}
	if kf.PQCEnvelope != nil {
		return fmt.Errorf("license: key format already carries a PQC envelope")
	}
	if len(pqcKeys) == 0 {
		return fmt.Errorf("license: dual-sign requires at least one post-quantum key")
	}
	keys := make([]pqcsign.SignKey, 0, 1+len(pqcKeys))
	keys = append(keys, classicalLeg)
	keys = append(keys, pqcKeys...)
	payload, err := EnvelopePayload(kf)
	if err != nil {
		return err
	}
	env, err := pqcsign.Sign(payload, issuedAt, nil, keys...)
	if err != nil {
		return fmt.Errorf("license: PQC envelope: %w", err)
	}
	kf.PQCEnvelope = env
	return nil
}

// verifyPQCEnvelope verifies a v2 license's envelope strictly and
// fail-closed. The caller has ALREADY verified the legacy ECDSA
// signature over the full key format (which covers the envelope
// bytes), so both legs of the dual-sign are enforced. m.pqcKeySet
// nil = no anchored keyset = refuse (fail closed). m.pqcPol nil
// falls back to DefaultSunsetPolicy.
func (m *Manager) verifyPQCEnvelope(kf *LicenseKeyFormat, now time.Time) error {
	if m.pqcKeySet == nil {
		return fmt.Errorf("license PQC keyset unavailable — refusing to validate v2 license (fail closed)")
	}
	pol := m.pqcPol
	if pol == nil {
		pol = DefaultSunsetPolicy()
	}
	payload, err := EnvelopePayload(kf)
	if err != nil {
		return err
	}
	res, err := pqcsign.Verify(kf.PQCEnvelope, payload, m.pqcKeySet, pol, now)
	if err != nil {
		return fmt.Errorf("PQC envelope verification failed: %w", err)
	}
	_ = res // acceptance governed entirely by pqcsign.Verify's G2 semantics
	return nil
}

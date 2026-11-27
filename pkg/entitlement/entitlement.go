// SPDX-License-Identifier: Apache-2.0
// =========================================================================
// AegisGate Platform — Lens Entitlement Attestations (Phase 4a, 2026-11-26)
// =========================================================================
//
// Implements the merged design ratified in
// research/LENS-ENTITLEMENT-DESIGN-2026-11-26.md: Platform is the source
// of truth for "Lens for Business" entitlements. Platform mints a signed
// ENTITLEMENT ATTESTATION using the SAME ECDSA P-256 key infrastructure
// that signs IOC bundles (pkg/ioc KeyRing) — so Lens verifies it locally
// with the embedded public key, exactly like a gossip bundle.
//
// Delivery: rides the Lens IOC pull response (GET /api/v1/ioc/latest,
// "entitlement" field) and is also served standalone at
// GET /api/v1/entitlement. MDM-managed static licenseKey remains the
// bootstrap/fallback delivery vehicle (Lens-side verifier accepts
// either; freshest valid attestation wins).
//
// Gate/ungate: Platform stops minting (or shortens ExpiresAt) and Lens
// degrades at expiry + grace. No new protocol, no phone-home beyond the
// pull Lens already performs.
//
// Revocation: each attestation carries a Serial; a future revocation
// list can ride the same response to kill a specific serial before its
// expiry.
// =========================================================================

package entitlement

import (
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/aegisgatesecurity/aegisgate-platform/pkg/ioc"
)

// EntitlementVersion increments if the attestation format changes.
const EntitlementVersion = 1

// EntitlementAttestation is a signed statement that a tenant/seat is
// entitled to a set of Lens Business features until ExpiresAt.
type EntitlementAttestation struct {
	// Version of the attestation format.
	Version int `json:"v"`

	// Serial is a unique identifier for this attestation issuance.
	// Revocation lists reference serials.
	Serial string `json:"serial"`

	// TenantID identifies the entitled organization. Bound into the
	// signature; a leaked attestation is traceable to its tenant.
	TenantID string `json:"tenantId"`

	// SeatID identifies the entitled seat (may be a fleet-wide value
	// such as "fleet" for per-tenant licensing).
	SeatID string `json:"seatId"`

	// Tier is the entitled tier ("business").
	Tier string `json:"tier"`

	// Features is the explicit unlock list (e.g. ["mdm", "audit_export",
	// "policy_enforcement"]). Empty = tier default set.
	Features []string `json:"features,omitempty"`

	// IssuedAt is the UTC mint time.
	IssuedAt time.Time `json:"issuedAt"`

	// ExpiresAt is the UTC time the entitlement lapses. Lens enforces a
	// local grace window beyond this (72h per the ratified design).
	ExpiresAt time.Time `json:"expiresAt"`

	// PublicKey is the embedded ECDSA P-256 public key (SEC 1, base64)
	// that verifies the signature. Self-verifying: no out-of-band key
	// exchange required.
	PublicKey ioc.PublicKeyEnvelope `json:"publicKey"`

	// Signature is the ECDSA P-256 signature (ASN.1, base64) over the
	// canonicalized JSON of this struct with Signature zeroed.
	Signature ioc.SignatureEnvelope `json:"signature"`
}

// Payload returns the JSON bytes the signature covers: the struct with
// Signature zeroed (mirrors ioc.IOCAttestation.AttestationPayload).
func (e *EntitlementAttestation) Payload() ([]byte, error) {
	if e == nil {
		return nil, errors.New("nil attestation")
	}
	tmp := struct {
		Version   int                   `json:"v"`
		Serial    string                `json:"serial"`
		TenantID  string                `json:"tenantId"`
		SeatID    string                `json:"seatId"`
		Tier      string                `json:"tier"`
		Features  []string              `json:"features,omitempty"`
		IssuedAt  time.Time             `json:"issuedAt"`
		ExpiresAt time.Time             `json:"expiresAt"`
		PublicKey ioc.PublicKeyEnvelope `json:"publicKey"`
		Signature ioc.SignatureEnvelope `json:"signature"`
	}{
		Version:   e.Version,
		Serial:    e.Serial,
		TenantID:  e.TenantID,
		SeatID:    e.SeatID,
		Tier:      e.Tier,
		Features:  e.Features,
		IssuedAt:  e.IssuedAt,
		ExpiresAt: e.ExpiresAt,
		PublicKey: e.PublicKey,
		Signature: ioc.SignatureEnvelope{},
	}
	return json.Marshal(tmp)
}

// Sign signs the attestation with the given P-256 private key.
func (e *EntitlementAttestation) Sign(priv *ecdsa.PrivateKey, keyID string) error {
	if e == nil {
		return errors.New("nil attestation")
	}
	if priv == nil {
		return errors.New("nil private key")
	}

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

	payload, err := e.Payload()
	if err != nil {
		return fmt.Errorf("compute payload: %w", err)
	}
	digest := sha256.Sum256(payload)
	sigASN1, err := ecdsa.SignASN1(rand.Reader, priv, digest[:])
	if err != nil {
		return fmt.Errorf("sign: %w", err)
	}

	e.Signature = ioc.SignatureEnvelope{
		Algorithm: ioc.AlgorithmECDSAP256,
		KeyID:     keyID,
		Value:     base64.StdEncoding.EncodeToString(sigASN1),
	}
	return nil
}

// SignWithKeyRing signs with the current key of an IOC key ring — the
// same key infrastructure that signs gossip bundles (one key infra,
// ratified open question #1).
func (e *EntitlementAttestation) SignWithKeyRing(kr *ioc.KeyRing) error {
	if kr == nil {
		return errors.New("nil keyring")
	}
	keyID, priv, err := kr.CurrentKey()
	if err != nil {
		return fmt.Errorf("keyring current key: %w", err)
	}
	return e.Sign(priv, keyID)
}

// Verify checks the embedded signature (self-verifying) and that the
// attestation is well-formed.
func (e *EntitlementAttestation) Verify() error {
	if e == nil {
		return errors.New("nil attestation")
	}
	if e.Version != EntitlementVersion {
		return fmt.Errorf("unsupported entitlement version: %d", e.Version)
	}
	if e.Signature.Algorithm != ioc.AlgorithmECDSAP256 {
		return fmt.Errorf("unsupported signature algorithm: %q", e.Signature.Algorithm)
	}
	if e.PublicKey.Algorithm != ioc.AlgorithmECDSAP256 {
		return fmt.Errorf("unsupported public key algorithm: %q", e.PublicKey.Algorithm)
	}
	if e.PublicKey.KeyID != e.Signature.KeyID {
		return fmt.Errorf("keyId mismatch: signature=%q publicKey=%q", e.Signature.KeyID, e.PublicKey.KeyID)
	}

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
		return errors.New("empty signature")
	}

	payload, err := e.Payload()
	if err != nil {
		return fmt.Errorf("compute payload: %w", err)
	}
	digest := sha256.Sum256(payload)
	if !ecdsa.VerifyASN1(pub, digest[:], sigBytes) {
		return errors.New("entitlement signature verification failed")
	}
	return nil
}

// ValidAt reports whether the attestation verifies AND is within its
// validity window (plus the given grace) at time now.
func (e *EntitlementAttestation) ValidAt(now time.Time, grace time.Duration) error {
	if err := e.Verify(); err != nil {
		return err
	}
	if now.Before(e.IssuedAt) {
		return fmt.Errorf("attestation not yet valid (issued %s)", e.IssuedAt)
	}
	if now.After(e.ExpiresAt.Add(grace)) {
		return fmt.Errorf("attestation expired %s (grace %s elapsed)", e.ExpiresAt, grace)
	}
	return nil
}

// HasFeature reports whether the unlock list contains the feature.
func (e *EntitlementAttestation) HasFeature(feature string) bool {
	for _, f := range e.Features {
		if f == feature {
			return true
		}
	}
	return false
}

// SPDX-License-Identifier: Apache-2.0
// Versioned dual-signature envelope: canonical signed bytes,
// signing API, fail-closed verification API with G2 sunset
// semantics.

package pqcsign

import (
	"crypto"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

// EnvelopeVersion is the wire-format version produced by this
// package (design doc §3: {"v":2, ...}).
const EnvelopeVersion = 2

// ErrEnvelopeInvalid wraps every fail-closed envelope rejection.
var ErrEnvelopeInvalid = errors.New("pqcsign: invalid envelope")

// Signature is one entry in the envelope's signature list.
type Signature struct {
	// Alg is the registry algorithm name ("ECDSA-P256",
	// "ML-DSA-65", ...).
	Alg Algorithm `json:"alg"`
	// KeyID identifies the signing key in the verifier KeySet.
	KeyID string `json:"keyId"`
	// Value is the raw signature bytes (base64 in JSON).
	Value []byte `json:"value"`
	// Timestamp records when the signature was produced.
	Timestamp time.Time `json:"ts"`
}

// Envelope is the versioned dual-signature envelope.
type Envelope struct {
	Version     int         `json:"v"`
	PayloadHash string      `json:"payloadHash"` // hex sha256 of the payload bytes
	IssuedAt    time.Time   `json:"iat"`         // issuance date; keys the classical sunset
	ExpiresAt   *time.Time  `json:"exp,omitempty"`
	Signatures  []Signature `json:"sigs"`
}

// envelopeCore is the canonical signed-bytes structure: everything
// except the signature list. json.Marshal emits struct fields in
// declaration order, so the serialization is deterministic across
// implementations.
type envelopeCore struct {
	Version     int        `json:"v"`
	PayloadHash string     `json:"payloadHash"`
	IssuedAt    time.Time  `json:"iat"`
	ExpiresAt   *time.Time `json:"exp,omitempty"`
}

// SignedBytes returns the deterministic JSON that every signature
// in the envelope covers. Changing any core field invalidates all
// signatures.
func (e *Envelope) SignedBytes() ([]byte, error) {
	if e == nil {
		return nil, fmt.Errorf("%w: nil envelope", ErrEnvelopeInvalid)
	}
	return json.Marshal(envelopeCore{
		Version:     e.Version,
		PayloadHash: e.PayloadHash,
		IssuedAt:    e.IssuedAt,
		ExpiresAt:   e.ExpiresAt,
	})
}

// PayloadHashOf returns the hex SHA-256 of the payload bytes.
func PayloadHashOf(payload []byte) string {
	sum := sha256.Sum256(payload)
	return hex.EncodeToString(sum[:])
}

// SignKey is one signing identity: a private key, its algorithm,
// and the keyId verifiers will use to look it up.
type SignKey struct {
	// KeyID identifies the key in KeySets (must match the
	// verifier-side entry).
	KeyID string
	// Alg is the registry algorithm name.
	Alg Algorithm

	priv crypto.Signer
}

// NewSignKey validates that priv matches the registered algorithm
// and returns a SignKey.
func NewSignKey(alg Algorithm, keyID string, priv crypto.Signer) (SignKey, error) {
	impl, err := lookupAlg(alg)
	if err != nil {
		return SignKey{}, err
	}
	if priv == nil {
		return SignKey{}, fmt.Errorf("pqcsign: %s: nil private key", alg)
	}
	if _, err := impl.PublicKeyFromPrivate(priv); err != nil {
		return SignKey{}, err
	}
	return SignKey{KeyID: keyID, Alg: alg, priv: priv}, nil
}

// PublicKeyBytes returns the KeySet encoding of the key's public
// half.
func (k SignKey) PublicKeyBytes() ([]byte, error) {
	impl, err := lookupAlg(k.Alg)
	if err != nil {
		return nil, err
	}
	if k.priv == nil {
		return nil, fmt.Errorf("pqcsign: %s key %q: no private key loaded", k.Alg, k.KeyID)
	}
	return impl.PublicKeyFromPrivate(k.priv)
}

// Sign creates a versioned envelope over payload, signed by every
// key in keys (typically one classical + one PQ key: the dual-sign
// transition format). issuedAt keys the classical sunset; expires
// optionally carries artifact natural expiry (licenses). At least
// one signing key is required.
func Sign(payload []byte, issuedAt time.Time, expires *time.Time, keys ...SignKey) (*Envelope, error) {
	if len(keys) == 0 {
		return nil, fmt.Errorf("%w: no signing keys", ErrEnvelopeInvalid)
	}
	env := &Envelope{
		Version:     EnvelopeVersion,
		PayloadHash: PayloadHashOf(payload),
		IssuedAt:    issuedAt,
		ExpiresAt:   expires,
	}
	msg, err := env.SignedBytes()
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	for _, k := range keys {
		if k.priv == nil {
			return nil, fmt.Errorf("%w: key %q has no private key loaded", ErrEnvelopeInvalid, k.KeyID)
		}
		impl, err := lookupAlg(k.Alg)
		if err != nil {
			return nil, err
		}
		sig, err := impl.Sign(k.priv, msg)
		if err != nil {
			return nil, fmt.Errorf("pqcsign: sign with %s key %q: %w", k.Alg, k.KeyID, err)
		}
		env.Signatures = append(env.Signatures, Signature{
			Alg:       k.Alg,
			KeyID:     k.KeyID,
			Value:     sig,
			Timestamp: now,
		})
	}
	return env, nil
}

// MarshalJSONEnvelope serializes the envelope (canonical wire
// form). UnmarshalJSONEnvelope parses and structurally validates
// one.
func MarshalJSONEnvelope(e *Envelope) ([]byte, error) {
	return json.Marshal(e)
}

// UnmarshalJSONEnvelope parses envelope bytes and rejects
// malformed input (wrong version, bad payload hash, empty
// signature list, missing fields).
func UnmarshalJSONEnvelope(data []byte) (*Envelope, error) {
	var env Envelope
	if err := json.Unmarshal(data, &env); err != nil {
		return nil, fmt.Errorf("%w: unmarshal: %v", ErrEnvelopeInvalid, err)
	}
	if err := env.validateStructure(); err != nil {
		return nil, err
	}
	return &env, nil
}

func (e *Envelope) validateStructure() error {
	switch {
	case e.Version != EnvelopeVersion:
		return fmt.Errorf("%w: unsupported envelope version %d (want %d)", ErrEnvelopeInvalid, e.Version, EnvelopeVersion)
	case e.PayloadHash == "":
		return fmt.Errorf("%w: empty payloadHash", ErrEnvelopeInvalid)
	case len(e.PayloadHash) != 2*sha256.Size:
		return fmt.Errorf("%w: payloadHash is not a sha256 hex digest (%d chars)", ErrEnvelopeInvalid, len(e.PayloadHash))
	case e.IssuedAt.IsZero():
		return fmt.Errorf("%w: missing issuance date", ErrEnvelopeInvalid)
	case len(e.Signatures) == 0:
		return fmt.Errorf("%w: empty signature list", ErrEnvelopeInvalid)
	}
	for i, s := range e.Signatures {
		switch {
		case s.Alg == "":
			return fmt.Errorf("%w: signature %d: missing alg", ErrEnvelopeInvalid, i)
		case s.KeyID == "":
			return fmt.Errorf("%w: signature %d: missing keyId", ErrEnvelopeInvalid, i)
		case len(s.Value) == 0:
			return fmt.Errorf("%w: signature %d: empty signature value", ErrEnvelopeInvalid, i)
		}
		if _, err := lookupAlg(s.Alg); err != nil {
			return fmt.Errorf("%w: signature %d: %v", ErrEnvelopeInvalid, i, err)
		}
	}
	return nil
}

// VerifyResult reports how an envelope verified.
type VerifyResult struct {
	// PQVerified is true when at least one valid post-quantum
	// signature was present.
	PQVerified bool
	// ClassicalVerified is true when at least one valid
	// classical signature was present.
	ClassicalVerified bool
	// ValidKeyIDs lists the keyIds whose signatures verified.
	ValidKeyIDs []string
}

// Verify checks the envelope against the payload, keyset, and
// sunset policy. It is fail-closed: any structural problem,
// payload mismatch, expiry, unknown key, bad alg binding, or
// classical-only issuance after the cutoff is an error (wrapped
// in ErrEnvelopeInvalid). now is injected so callers can pin the
// clock; pass time.Now() in production.
//
// Acceptance rule (G2): PQ signature present and valid => accept.
// Otherwise a valid classical signature is accepted only when the
// envelope was ISSUED at or before the policy's classical cutoff.
// The zero-value policy accepts no classical-only envelopes.
func Verify(env *Envelope, payload []byte, ks *KeySet, pol *SunsetPolicy, now time.Time) (*VerifyResult, error) {
	if env == nil {
		return nil, fmt.Errorf("%w: nil envelope", ErrEnvelopeInvalid)
	}
	if ks == nil {
		return nil, fmt.Errorf("%w: nil keyset", ErrEnvelopeInvalid)
	}
	if pol == nil {
		pol = &SunsetPolicy{} // zero policy: classical-only never accepted
	}
	if err := env.validateStructure(); err != nil {
		return nil, err
	}
	if got := PayloadHashOf(payload); got != env.PayloadHash {
		return nil, fmt.Errorf("%w: payload hash mismatch (envelope %s, payload %s)", ErrEnvelopeInvalid, env.PayloadHash, got)
	}
	if env.ExpiresAt != nil && now.After(*env.ExpiresAt) {
		return nil, fmt.Errorf("%w: artifact expired at %s", ErrEnvelopeInvalid, env.ExpiresAt.UTC().Format(time.RFC3339))
	}
	msg, err := env.SignedBytes()
	if err != nil {
		return nil, err
	}
	res := &VerifyResult{}
	for i, s := range env.Signatures {
		entry, err := ks.Lookup(s.KeyID)
		if err != nil {
			return nil, fmt.Errorf("%w: signature %d (keyId %q): %v", ErrEnvelopeInvalid, i, s.KeyID, err)
		}
		if entry.Alg != s.Alg {
			return nil, fmt.Errorf("%w: signature %d: alg %q does not match keyset entry alg %q for keyId %q",
				ErrEnvelopeInvalid, i, s.Alg, entry.Alg, s.KeyID)
		}
		impl, err := lookupAlg(s.Alg)
		if err != nil {
			return nil, fmt.Errorf("%w: signature %d: %v", ErrEnvelopeInvalid, i, err)
		}
		if err := impl.Verify(entry.Key, msg, s.Value); err != nil {
			return nil, fmt.Errorf("%w: signature %d (keyId %q): %v", ErrEnvelopeInvalid, i, s.KeyID, err)
		}
		res.ValidKeyIDs = append(res.ValidKeyIDs, s.KeyID)
		if impl.PQ {
			res.PQVerified = true
		} else {
			res.ClassicalVerified = true
		}
	}
	if res.PQVerified {
		return res, nil
	}
	// Classical-only path: issuance-date-keyed sunset (G2).
	if res.ClassicalVerified && pol.ClassicalAcceptable(env.IssuedAt) {
		return res, nil
	}
	if res.ClassicalVerified {
		return nil, fmt.Errorf("%w: classical-only envelope issued %s after classical cutoff %s",
			ErrEnvelopeInvalid, env.IssuedAt.UTC().Format(time.RFC3339), pol.ClassicalCutoff.UTC().Format(time.RFC3339))
	}
	return nil, fmt.Errorf("%w: no valid signature", ErrEnvelopeInvalid)
}

// SPDX-License-Identifier: Apache-2.0
// Key-ceremony tooling: seed-based ML-DSA key reconstruction for
// the offline licensegen seed flow (design doc §3: "license root
// key = offline, two-person, seed recorded; mldsa.NewPrivateKey
// supports seed-reconstruction"), plus generated keyset/anchor
// emission. Extends the pkg/ioc keyring anchor pattern: a
// versioned JSON keyset file plus keyId-keyed entries.

package pqcsign

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"time"
)

// CeremonySeedSize is the seed length required for seed-based ML-DSA
// key reconstruction (crypto/mldsa PrivateKeySize).
const CeremonySeedSize = 32

// CeremonySeed is a recorded seed for offline key reconstruction.
// Hex is the operator-recordable form; Bytes is the mldsa input.
type CeremonySeed struct {
	// Hex is the canonical recording format (64 hex chars for
	// the standard 32-byte seed).
	Hex string
	// Bytes is the raw seed.
	Bytes []byte
}

// NewCeremonySeed generates a fresh random seed for an offline
// key ceremony. The caller records Hex (two-person protocol) and
// MUST zero Bytes when done.
func NewCeremonySeed() (CeremonySeed, error) {
	b := make([]byte, CeremonySeedSize)
	if _, err := rand.Read(b); err != nil {
		return CeremonySeed{}, fmt.Errorf("pqcsign: ceremony seed: %w", err)
	}
	return CeremonySeed{Hex: hex.EncodeToString(b), Bytes: b}, nil
}

// CeremonySeedFromHex reconstructs a seed from its recorded hex
// form (the licensegen offline flow: same seed => same key).
func CeremonySeedFromHex(h string) (CeremonySeed, error) {
	b, err := hex.DecodeString(h)
	if err != nil {
		return CeremonySeed{}, fmt.Errorf("pqcsign: ceremony seed hex: %v", err)
	}
	if len(b) != CeremonySeedSize {
		return CeremonySeed{}, fmt.Errorf("pqcsign: ceremony seed: got %d bytes, want %d", len(b), CeremonySeedSize)
	}
	return CeremonySeed{Hex: h, Bytes: b}, nil
}

// NewSeededSignKey reconstructs a SignKey deterministically from a
// ceremony seed. This is the licensegen root-key flow: the seed
// is recorded offline and the key is rebuilt identically on every
// signing machine. Fail-closed: algs without registered seed
// reconstruction (currently the classical transition set) return
// an error rather than silently falling back to randomness.
func NewSeededSignKey(alg Algorithm, seed CeremonySeed, keyID string) (SignKey, error) {
	impl, err := lookupAlg(alg)
	if err != nil {
		return SignKey{}, err
	}
	if impl.FromSeed == nil {
		return SignKey{}, fmt.Errorf("pqcsign: %s does not support seed-based ceremony keys", alg)
	}
	if len(seed.Bytes) != CeremonySeedSize {
		return SignKey{}, fmt.Errorf("pqcsign: %s: seed must be %d bytes, got %d", alg, CeremonySeedSize, len(seed.Bytes))
	}
	priv, err := impl.FromSeed(seed.Bytes)
	if err != nil {
		return SignKey{}, fmt.Errorf("pqcsign: %s: reconstruct from seed: %w", alg, err)
	}
	if keyID == "" {
		// Deterministic default: keyIds derive from key
		// material, so a rebuilt key always addresses the same
		// keyset entry without operator bookkeeping.
		pub, err := impl.PublicKeyFromPrivate(priv)
		if err != nil {
			return SignKey{}, err
		}
		keyID = SuggestKeyID(alg, pub)
	}
	return SignKey{KeyID: keyID, Alg: alg, priv: priv}, nil
}

// GenerateSignKey generates a new random SignKey for alg (for
// automated ceremonies: evidence/Rampart keys generated at first
// boot). When keyID is empty it is derived from the key material.
func GenerateSignKey(alg Algorithm, keyID string) (SignKey, error) {
	impl, err := lookupAlg(alg)
	if err != nil {
		return SignKey{}, err
	}
	priv, pub, err := impl.Generate()
	if err != nil {
		return SignKey{}, fmt.Errorf("pqcsign: generate %s key: %w", alg, err)
	}
	if keyID == "" {
		keyID = SuggestKeyID(alg, pub)
	}
	return SignKey{KeyID: keyID, Alg: alg, priv: priv}, nil
}

// CeremonyResult is the artifact of RunCeremony: the seed to
// record offline, the signing key, and the anchored public entry
// to embed in every verifier keyset.
type CeremonyResult struct {
	// Seed is nil for non-seeded (random) ceremonies.
	Seed     *CeremonySeed
	SignKey  SignKey
	Entry    PublicKeyEntry
	KeySetJS []byte // single-key keyset JSON ready to embed/merge
}

// RunCeremony performs a complete key ceremony for alg:
//
//   - ML-DSA: generates a ceremony seed, reconstructs the key
//     deterministically from it (the licensegen root-key flow -
//     record the seed offline, rebuild the key anywhere), or
//   - classical (transition set): generates a random key (no seed
//     support - the classical leg is temporary and rotation, not
//     ceremony, governs it),
//
// then returns the anchored public entry and a single-key keyset
// JSON for embedding. With seeded=true and seed left empty a fresh
// seed is generated.
func RunCeremony(alg Algorithm, keyID string, seeded bool, seed CeremonySeed) (*CeremonyResult, error) {
	res := &CeremonyResult{}
	var sk SignKey
	var err error
	if seeded {
		s := seed
		if len(s.Bytes) == 0 {
			gen, gerr := NewCeremonySeed()
			if gerr != nil {
				return nil, gerr
			}
			s = gen
		}
		sk, err = NewSeededSignKey(alg, s, keyID)
		res.Seed = &s
	} else {
		sk, err = GenerateSignKey(alg, keyID)
	}
	if err != nil {
		return nil, err
	}
	pub, err := sk.PublicKeyBytes()
	if err != nil {
		return nil, err
	}
	res.SignKey = sk
	res.Entry = PublicKeyEntry{
		KeyID:     sk.KeyID,
		Alg:       sk.Alg,
		Key:       pub,
		CreatedAt: time.Now().UTC(),
	}
	ks := NewKeySet()
	if err := ks.AddKey(res.Entry); err != nil {
		return nil, err
	}
	if err := ks.SetCurrent(sk.Alg, sk.KeyID); err != nil {
		return nil, err
	}
	res.KeySetJS, err = ks.Marshal()
	if err != nil {
		return nil, err
	}
	return res, nil
}

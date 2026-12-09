// SPDX-License-Identifier: Apache-2.0
// Algorithm registry for the PQC dual-signature envelope.
//
// The registry is the extension point required by the design doc:
// adding a hedge algorithm (SLH-DSA, Falcon) later is a
// RegisterAlgorithm call from the consumer's config-selected
// wiring, not a format change. The envelope wire format carries
// only the algorithm NAME string.

package pqcsign

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"sync"
)

// Algorithm identifies a signature algorithm in the registry and in
// the envelope's "alg" field.
type Algorithm string

// Built-in algorithms. Classical algorithms are subject to the
// sunset policy; post-quantum ones are not.
const (
	// AlgEd25519 is classical Ed25519 (the assessment signed-report
	// legacy leg, design doc surface 2: "Ed25519 + ECDSA P-256").
	// Part of the classical transition set: subject to the sunset
	// policy, kept in the dual-sign set so downlevel verifiers keep
	// verifying during the window.
	AlgEd25519 Algorithm = "Ed25519"
	// AlgECDSAP256 is classical ECDSA over P-256 with SHA-256
	// (the current license / MCP / evidence classical leg).
	AlgECDSAP256 Algorithm = "ECDSA-P256"
	// AlgMLDSA65 is ML-DSA-65 (NIST Level 3), the approved
	// platform default (gate G1).
	AlgMLDSA65 Algorithm = "ML-DSA-65"
	// AlgMLDSA87 is ML-DSA-87 (NIST Level 5), config-selectable
	// for CNSA 2.0 procurement customers (gate G1).
	AlgMLDSA87 Algorithm = "ML-DSA-87"
)

// ErrUnknownAlgorithm is returned (fail-closed) when an algorithm
// name is not in the registry.
var ErrUnknownAlgorithm = errors.New("pqcsign: unknown signature algorithm")

// AlgorithmImpl supplies the primitives for one algorithm. Every
// field is required; RegisterAlgorithm validates them.
type AlgorithmImpl struct {
	// PQ reports whether the algorithm is post-quantum (exempt
	// from the classical sunset policy).
	PQ bool
	// Generate produces a new random private key and returns it
	// together with its public-key encoding (the bytes stored in
	// a KeySet entry).
	Generate func() (crypto.Signer, []byte, error)
	// PublicKeyFromPrivate extracts the public-key encoding from
	// a private key returned by Generate or FromSeed.
	PublicKeyFromPrivate func(priv crypto.Signer) ([]byte, error)
	// Sign signs msg with priv and returns the raw signature
	// bytes stored in the envelope.
	Sign func(priv crypto.Signer, msg []byte) ([]byte, error)
	// Verify checks sig over msg against the public-key
	// encoding pub (the KeySet entry bytes).
	Verify func(pub, msg, sig []byte) error
	// FromSeed deterministically reconstructs a private key from
	// a ceremony seed (32 bytes), or returns an error if the
	// algorithm does not support seed reconstruction. May be
	// nil (classical algorithms in the transition set do not
	// need ceremony seeds; ML-DSA does).
	FromSeed func(seed []byte) (crypto.Signer, error)
}

var (
	registryMu sync.RWMutex
	registry   = map[Algorithm]AlgorithmImpl{}
)

// RegisterAlgorithm adds or replaces the implementation for an
// algorithm name. It is the only extension point needed to add a
// future hedge algorithm (SLH-DSA, Falcon): wire it from a
// config-selected init, and existing envelopes keep verifying.
func RegisterAlgorithm(a Algorithm, impl AlgorithmImpl) error {
	if impl.Generate == nil || impl.PublicKeyFromPrivate == nil ||
		impl.Sign == nil || impl.Verify == nil {
		return fmt.Errorf("pqcsign: register %s: Generate/PublicKeyFromPrivate/Sign/Verify are all required", a)
	}
	registryMu.Lock()
	defer registryMu.Unlock()
	registry[a] = impl
	return nil
}

func lookupAlg(a Algorithm) (AlgorithmImpl, error) {
	registryMu.RLock()
	defer registryMu.RUnlock()
	impl, ok := registry[a]
	if !ok {
		return AlgorithmImpl{}, fmt.Errorf("%w: %q", ErrUnknownAlgorithm, string(a))
	}
	return impl, nil
}

// IsPQ reports whether the algorithm is post-quantum.
func IsPQ(a Algorithm) (bool, error) {
	impl, err := lookupAlg(a)
	if err != nil {
		return false, err
	}
	return impl.PQ, nil
}

// Algorithms returns the registered algorithm names.
func Algorithms() []Algorithm {
	registryMu.RLock()
	defer registryMu.RUnlock()
	out := make([]Algorithm, 0, len(registry))
	for a := range registry {
		out = append(out, a)
	}
	return out
}

// SuggestKeyID derives a stable, collision-resistant keyId from the
// algorithm and public key bytes: "<alg>-<16 hex chars of
// sha256(pub)>". Ceremony tooling uses this so keyIds are
// reproducible from the key material alone.
func SuggestKeyID(a Algorithm, pub []byte) string {
	sum := sha256.Sum256(pub)
	return string(a) + "-" + hex.EncodeToString(sum[:])[:16]
}

func init() {
	mustRegister := func(a Algorithm, impl AlgorithmImpl) {
		if err := RegisterAlgorithm(a, impl); err != nil {
			panic(err) // programming error in a fixed init table
		}
	}

	// Classical Ed25519 leg (assessment signed reports, surface 2:
	// "Ed25519 + ECDSA P-256" today; transition set, subject to the
	// sunset policy).
	mustRegister(AlgEd25519, AlgorithmImpl{
		PQ: false,
		Generate: func() (crypto.Signer, []byte, error) {
			pub, priv, err := ed25519.GenerateKey(rand.Reader)
			if err != nil {
				return nil, nil, err
			}
			return priv, []byte(pub), nil
		},
		PublicKeyFromPrivate: func(priv crypto.Signer) ([]byte, error) {
			ek, ok := priv.(ed25519.PrivateKey)
			if !ok {
				return nil, fmt.Errorf("pqcsign: %s: not an Ed25519 private key", AlgEd25519)
			}
			pub, ok := ek.Public().(ed25519.PublicKey)
			if !ok {
				return nil, fmt.Errorf("pqcsign: %s: unexpected public key type", AlgEd25519)
			}
			return []byte(pub), nil
		},
		Sign: func(priv crypto.Signer, msg []byte) ([]byte, error) {
			ek, ok := priv.(ed25519.PrivateKey)
			if !ok {
				return nil, fmt.Errorf("pqcsign: %s: not an Ed25519 private key", AlgEd25519)
			}
			return ed25519.Sign(ek, msg), nil
		},
		Verify: func(pub, msg, sig []byte) error {
			if len(pub) != ed25519.PublicKeySize {
				return fmt.Errorf("pqcsign: %s: malformed public key (%d bytes, want %d)", AlgEd25519, len(pub), ed25519.PublicKeySize)
			}
			if !ed25519.Verify(ed25519.PublicKey(pub), msg, sig) {
				return fmt.Errorf("pqcsign: %s: signature mismatch", AlgEd25519)
			}
			return nil
		},
		FromSeed: func(seed []byte) (crypto.Signer, error) {
			if len(seed) != ed25519.SeedSize {
				return nil, fmt.Errorf("pqcsign: %s: seed must be %d bytes, got %d", AlgEd25519, ed25519.SeedSize, len(seed))
			}
			return ed25519.NewKeyFromSeed(seed), nil
		},
	})

	// Classical ECDSA P-256 leg (transition-only; subject to the
	// sunset policy).
	mustRegister(AlgECDSAP256, AlgorithmImpl{
		PQ: false,
		Generate: func() (crypto.Signer, []byte, error) {
			priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			if err != nil {
				return nil, nil, err
			}
			pub := elliptic.Marshal(elliptic.P256(), priv.PublicKey.X, priv.PublicKey.Y)
			return priv, pub, nil
		},
		PublicKeyFromPrivate: func(priv crypto.Signer) ([]byte, error) {
			ek, ok := priv.(*ecdsa.PrivateKey)
			if !ok {
				return nil, fmt.Errorf("pqcsign: %s: not an ECDSA private key", AlgECDSAP256)
			}
			return elliptic.Marshal(ek.Curve, ek.PublicKey.X, ek.PublicKey.Y), nil
		},
		Sign: func(priv crypto.Signer, msg []byte) ([]byte, error) {
			ek, ok := priv.(*ecdsa.PrivateKey)
			if !ok {
				return nil, fmt.Errorf("pqcsign: %s: not an ECDSA private key", AlgECDSAP256)
			}
			digest := sha256.Sum256(msg)
			return ecdsa.SignASN1(rand.Reader, ek, digest[:])
		},
		Verify: func(pub, msg, sig []byte) error {
			x, y := elliptic.Unmarshal(elliptic.P256(), pub)
			if x == nil {
				return fmt.Errorf("pqcsign: %s: malformed public key (%d bytes)", AlgECDSAP256, len(pub))
			}
			pk := &ecdsa.PublicKey{Curve: elliptic.P256(), X: x, Y: y}
			digest := sha256.Sum256(msg)
			if !ecdsa.VerifyASN1(pk, digest[:], sig) {
				return errors.New("pqcsign: ECDSA-P256 signature mismatch")
			}
			return nil
		},
	})

	// Post-quantum ML-DSA legs (stdlib crypto/mldsa, gate G1).
	mldsaImpl := func(params mldsa.Parameters) AlgorithmImpl {
		return AlgorithmImpl{
			PQ: true,
			Generate: func() (crypto.Signer, []byte, error) {
				priv, err := mldsa.GenerateKey(params)
				if err != nil {
					return nil, nil, err
				}
				return priv, priv.PublicKey().Bytes(), nil
			},
			PublicKeyFromPrivate: func(priv crypto.Signer) ([]byte, error) {
				mk, ok := priv.(*mldsa.PrivateKey)
				if !ok {
					return nil, fmt.Errorf("pqcsign: %s: not an ML-DSA private key", params.String())
				}
				return mk.PublicKey().Bytes(), nil
			},
			Sign: func(priv crypto.Signer, msg []byte) ([]byte, error) {
				mk, ok := priv.(*mldsa.PrivateKey)
				if !ok {
					return nil, fmt.Errorf("pqcsign: %s: not an ML-DSA private key", params.String())
				}
				return mk.Sign(nil, msg, nil)
			},
			Verify: func(pub, msg, sig []byte) error {
				pk, err := mldsa.NewPublicKey(params, pub)
				if err != nil {
					return fmt.Errorf("pqcsign: %s: malformed public key: %w", params.String(), err)
				}
				return mldsa.Verify(pk, msg, sig, nil)
			},
			FromSeed: func(seed []byte) (crypto.Signer, error) {
				return mldsa.NewPrivateKey(params, seed)
			},
		}
	}
	mustRegister(AlgMLDSA65, mldsaImpl(mldsa.MLDSA65()))
	mustRegister(AlgMLDSA87, mldsaImpl(mldsa.MLDSA87()))
}

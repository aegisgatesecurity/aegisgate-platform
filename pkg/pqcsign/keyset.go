// SPDX-License-Identifier: Apache-2.0
// KeySet: the verifier-side anchored public-key set (the
// consolidated-platform analogue of the Lens entitlement keyset
// anchor pattern). Versioned, JSON-serializable, embeddable for
// build-time trust anchoring, and keyId-addressed for rotation.

package pqcsign

import (
	"encoding/json"
	"fmt"
	"sync"
	"time"
)

// KeySetVersion is the on-disk / embedded keyset format version.
const KeySetVersion = 1

// PublicKeyEntry is one anchored public key.
type PublicKeyEntry struct {
	// KeyID addresses the key from envelope signatures.
	KeyID string `json:"keyId"`
	// Alg is the registry algorithm the key belongs to.
	Alg Algorithm `json:"alg"`
	// Key is the algorithm's public-key encoding (SEC1 point for
	// ECDSA-P256, raw ML-DSA encoding for ML-DSA-65/87).
	Key []byte `json:"key"` // base64 in JSON
	// CreatedAt records when the key entered the set.
	CreatedAt time.Time `json:"createdAt"`
	// RetiredAt, when non-nil, marks a key as retired: it may
	// still verify old artifacts but is never used for new
	// signing. Rotation = add new key + SetCurrent + retire old.
	RetiredAt *time.Time `json:"retiredAt,omitempty"`
}

// KeySet is a concurrency-safe, versioned set of anchored public
// keys with a per-algorithm "current" pointer. The zero value is
// not usable; use NewKeySet.
type KeySet struct {
	mu      sync.RWMutex
	Version int                       `json:"version"`
	Keys    map[string]PublicKeyEntry `json:"keys"` // by keyId
	Current map[Algorithm]string      `json:"current"`
}

// NewKeySet returns an empty keyset with the current format
// version.
func NewKeySet() *KeySet {
	return &KeySet{
		Version: KeySetVersion,
		Keys:    map[string]PublicKeyEntry{},
		Current: map[Algorithm]string{},
	}
}

// AddKey anchors a public key. If set, it replaces an existing
// entry with the same keyId.
func (ks *KeySet) AddKey(entry PublicKeyEntry) error {
	if ks == nil {
		return fmt.Errorf("pqcsign: nil keyset")
	}
	switch {
	case entry.KeyID == "":
		return fmt.Errorf("pqcsign: keyset: keyId is empty")
	case entry.Alg == "":
		return fmt.Errorf("pqcsign: keyset: key %q: alg is empty", entry.KeyID)
	case len(entry.Key) == 0:
		return fmt.Errorf("pqcsign: keyset: key %q: public key bytes are empty", entry.KeyID)
	}
	if _, err := lookupAlg(entry.Alg); err != nil {
		return err
	}
	ks.mu.Lock()
	defer ks.mu.Unlock()
	ks.Keys[entry.KeyID] = entry
	return nil
}

// AddSignKey anchors the PUBLIC half of a SignKey (the private key
// never leaves the signer). Convenience for ceremony tooling and
// tests; production verifiers load keysets, not private keys.
func (ks *KeySet) AddSignKey(k SignKey) error {
	pub, err := k.PublicKeyBytes()
	if err != nil {
		return err
	}
	return ks.AddKey(PublicKeyEntry{
		KeyID:     k.KeyID,
		Alg:       k.Alg,
		Key:       pub,
		CreatedAt: time.Now().UTC(),
	})
}

// Lookup returns the anchored entry for keyId. Fail-closed:
// unknown keyIds are an error, never a skip. Retired keys remain
// lookupable (they still verify old artifacts).
func (ks *KeySet) Lookup(keyID string) (PublicKeyEntry, error) {
	if ks == nil {
		return PublicKeyEntry{}, fmt.Errorf("pqcsign: nil keyset")
	}
	ks.mu.RLock()
	defer ks.mu.RUnlock()
	entry, ok := ks.Keys[keyID]
	if !ok {
		return PublicKeyEntry{}, fmt.Errorf("keyId %q not in keyset", keyID)
	}
	return entry, nil
}

// SetCurrent marks keyID as the current signing key for alg
// (rotation: add new key, SetCurrent, Retire the old one).
func (ks *KeySet) SetCurrent(alg Algorithm, keyID string) error {
	if ks == nil {
		return fmt.Errorf("pqcsign: nil keyset")
	}
	ks.mu.Lock()
	defer ks.mu.Unlock()
	entry, ok := ks.Keys[keyID]
	if !ok {
		return fmt.Errorf("pqcsign: keyset: cannot set unknown keyId %q as current", keyID)
	}
	if entry.Alg != alg {
		return fmt.Errorf("pqcsign: keyset: keyId %q is %s, not %s", keyID, entry.Alg, alg)
	}
	ks.Current[alg] = keyID
	return nil
}

// CurrentKeyID returns the current signing keyId for alg, or ""
// when none is set.
func (ks *KeySet) CurrentKeyID(alg Algorithm) string {
	if ks == nil {
		return ""
	}
	ks.mu.RLock()
	defer ks.mu.RUnlock()
	return ks.Current[alg]
}

// Retire marks keyID retired at time when (old artifacts keep
// verifying; new signing must move to the current key).
func (ks *KeySet) Retire(keyID string, when time.Time) error {
	if ks == nil {
		return fmt.Errorf("pqcsign: nil keyset")
	}
	ks.mu.Lock()
	defer ks.mu.Unlock()
	entry, ok := ks.Keys[keyID]
	if !ok {
		return fmt.Errorf("pqcsign: keyset: cannot retire unknown keyId %q", keyID)
	}
	t := when.UTC()
	entry.RetiredAt = &t
	ks.Keys[keyID] = entry
	// Clear the current pointer if it pointed here.
	if ks.Current[entry.Alg] == keyID {
		delete(ks.Current, entry.Alg)
	}
	return nil
}

// keySetOnDisk is the wire shape, kept distinct from KeySet so
// the in-memory struct can carry its mutex without lock-copy
// hazards on (un)marshal.
type keySetOnDisk struct {
	Version int                       `json:"version"`
	Keys    map[string]PublicKeyEntry `json:"keys"` // by keyId
	Current map[Algorithm]string      `json:"current"`
}

// Marshal serializes the keyset (for persistence or embedding as a
// trust anchor: go:embed a Marshal product next to the Lens
// entitlement-keyset pattern).
func (ks *KeySet) Marshal() ([]byte, error) {
	if ks == nil {
		return nil, fmt.Errorf("pqcsign: nil keyset")
	}
	ks.mu.RLock()
	d := keySetOnDisk{Version: ks.Version, Keys: ks.Keys, Current: ks.Current}
	ks.mu.RUnlock()
	if d.Keys == nil {
		// Round-trip stability: a keyset constructed literally
		// (not via NewKeySet) must marshal to the same shape.
		d.Keys = map[string]PublicKeyEntry{}
	}
	if d.Current == nil {
		d.Current = map[Algorithm]string{}
	}
	if d.Version == 0 {
		d.Version = KeySetVersion
	}
	return json.Marshal(d)
}

// UnmarshalKeySet parses keyset bytes. Fail-closed: wrong
// version, empty keys, or entries referencing unregistered
// algorithms are errors.
func UnmarshalKeySet(data []byte) (*KeySet, error) {
	var d keySetOnDisk
	if err := json.Unmarshal(data, &d); err != nil {
		return nil, fmt.Errorf("pqcsign: unmarshal keyset: %v", err)
	}
	ks := &KeySet{Version: d.Version, Keys: d.Keys, Current: d.Current}
	if ks.Keys == nil {
		ks.Keys = map[string]PublicKeyEntry{}
	}
	if ks.Current == nil {
		ks.Current = map[Algorithm]string{}
	}
	if ks.Version != KeySetVersion {
		return nil, fmt.Errorf("pqcsign: keyset version %d unsupported (want %d)", ks.Version, KeySetVersion)
	}
	if len(ks.Keys) == 0 {
		return nil, fmt.Errorf("pqcsign: keyset has no keys")
	}
	if ks.Current == nil {
		ks.Current = map[Algorithm]string{}
	}
	for id, entry := range ks.Keys {
		if id == "" || entry.KeyID == "" {
			return nil, fmt.Errorf("pqcsign: keyset: empty keyId in keys map")
		}
		if len(entry.Key) == 0 {
			return nil, fmt.Errorf("pqcsign: keyset: key %q: empty public key", id)
		}
		if _, err := lookupAlg(entry.Alg); err != nil {
			return nil, fmt.Errorf("pqcsign: keyset: key %q: %v", id, err)
		}
	}
	// Current pointers must reference existing keys of the right alg.
	for alg, id := range ks.Current {
		entry, ok := ks.Keys[id]
		if !ok {
			return nil, fmt.Errorf("pqcsign: keyset: current %s key %q not in keys", alg, id)
		}
		if entry.Alg != alg {
			return nil, fmt.Errorf("pqcsign: keyset: current %s pointer references %s key %q", alg, entry.Alg, id)
		}
	}
	return ks, nil
}

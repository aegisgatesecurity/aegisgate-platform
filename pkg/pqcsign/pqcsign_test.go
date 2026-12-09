// SPDX-License-Identifier: Apache-2.0
// Assertion-based tests for the Phase 0 PQC dual-signature
// envelope library: roundtrips (ML-DSA-65 + ML-DSA-87 + ECDSA
// P-256), tamper rejection, malformed-input rejection, dual-verify
// window semantics, sunset evaluation, keyset rotation, ceremony
// seed flow, and registry extensibility.

package pqcsign

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

// Hedge-algorithm test helpers (registry extensibility test).
func hedgeGen() (crypto.Signer, []byte, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	return priv, elliptic.Marshal(elliptic.P256(), priv.X, priv.Y), nil
}

func hedgePub(priv crypto.Signer) ([]byte, error) {
	ek, ok := priv.(*ecdsa.PrivateKey)
	if !ok {
		return nil, errors.New("hedge: wrong key type")
	}
	return elliptic.Marshal(elliptic.P256(), ek.X, ek.Y), nil
}

func sha256sum(b []byte) []byte {
	d := sha256.Sum256(b)
	return d[:]
}

// utc returns a fixed instant for deterministic issuance fields.
func utc(s string) time.Time {
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		panic(err)
	}
	return t.UTC()
}

var (
	cutoff    = utc("2027-01-01T00:00:00Z")
	now       = utc("2026-12-09T12:00:00Z")
	payload   = []byte(`{"license":"enterprise","tenant":"acme"}`)
	migration = &SunsetPolicy{ClassicalCutoff: cutoff}
	strict    = &SunsetPolicy{} // zero: classical-only never accepted
)

// mustKeySet builds a keyset anchored with the given keys and sets
// the last key of each alg current.
func mustKeySet(t *testing.T, keys ...SignKey) *KeySet {
	t.Helper()
	ks := NewKeySet()
	for _, k := range keys {
		if err := ks.AddSignKey(k); err != nil {
			t.Fatalf("AddSignKey(%s): %v", k.KeyID, err)
		}
		if err := ks.SetCurrent(k.Alg, k.KeyID); err != nil {
			t.Fatalf("SetCurrent(%s): %v", k.KeyID, err)
		}
	}
	return ks
}

func mustGen(t *testing.T, alg Algorithm) SignKey {
	t.Helper()
	k, err := GenerateSignKey(alg, "")
	if err != nil {
		t.Fatalf("GenerateSignKey(%s): %v", alg, err)
	}
	return k
}

// --- Roundtrips -------------------------------------------------------

func TestDualSignRoundtripMLDSA65(t *testing.T) {
	classical := mustGen(t, AlgECDSAP256)
	pq := mustGen(t, AlgMLDSA65)
	ks := mustKeySet(t, classical, pq)
	env, err := Sign(payload, now, nil, classical, pq)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	if env.Version != EnvelopeVersion {
		t.Fatalf("version = %d, want %d", env.Version, EnvelopeVersion)
	}
	if len(env.Signatures) != 2 {
		t.Fatalf("sig count = %d, want 2 (dual-sign)", len(env.Signatures))
	}
	res, err := Verify(env, payload, ks, migration, now)
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if !res.PQVerified || !res.ClassicalVerified {
		t.Fatalf("want both legs verified, got %+v", res)
	}
}

func TestDualSignRoundtripMLDSA87(t *testing.T) {
	pq := mustGen(t, AlgMLDSA87)
	ks := mustKeySet(t, pq)
	env, err := Sign(payload, now, nil, pq)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	res, err := Verify(env, payload, ks, strict, now)
	if err != nil {
		t.Fatalf("Verify (strict policy accepts PQ): %v", err)
	}
	if !res.PQVerified || res.ClassicalVerified {
		t.Fatalf("want PQ-only verify, got %+v", res)
	}
	if got := len(res.ValidKeyIDs); got != 1 {
		t.Fatalf("ValidKeyIDs = %d, want 1", got)
	}
}

func TestEnvelopeJSONRoundtrip(t *testing.T) {
	pq := mustGen(t, AlgMLDSA65)
	ks := mustKeySet(t, pq)
	env, err := Sign(payload, now, nil, pq)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	js, err := MarshalJSONEnvelope(env)
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	back, err := UnmarshalJSONEnvelope(js)
	if err != nil {
		t.Fatalf("Unmarshal: %v", err)
	}
	if _, err := Verify(back, payload, ks, strict, now); err != nil {
		t.Fatalf("Verify after JSON roundtrip: %v", err)
	}
}

// --- Tamper rejection -------------------------------------------------

func TestTamperedPayloadRejected(t *testing.T) {
	pq := mustGen(t, AlgMLDSA65)
	env, err := Sign(payload, now, nil, pq)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	ks := mustKeySet(t, pq)
	if _, err := Verify(env, []byte(`{"license":"enterprise","tenant":"evil"}`), ks, strict, now); err == nil {
		t.Fatal("tampered payload verified; want rejection")
	}
}

func TestTamperedCoreFieldRejected(t *testing.T) {
	pq := mustGen(t, AlgMLDSA65)
	env, err := Sign(payload, now, nil, pq)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	later := now.Add(24 * time.Hour)
	env.IssuedAt = later
	ks := mustKeySet(t, pq)
	if _, err := Verify(env, payload, ks, strict, now); err == nil {
		t.Fatal("envelope with mutated issuance date verified; want rejection (signature covers iat)")
	}
}

func TestTamperedSignatureValueRejected(t *testing.T) {
	pq := mustGen(t, AlgMLDSA65)
	env, err := Sign(payload, now, nil, pq)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	env.Signatures[0].Value[0] ^= 0x01
	ks := mustKeySet(t, pq)
	_, err = Verify(env, payload, ks, strict, now)
	if err == nil || !errors.Is(err, ErrEnvelopeInvalid) {
		t.Fatalf("want ErrEnvelopeInvalid on flipped signature byte, got %v", err)
	}
}

func TestUnknownKeyIDRejectedFailClosed(t *testing.T) {
	pq := mustGen(t, AlgMLDSA65)
	other := mustGen(t, AlgMLDSA65)
	env, err := Sign(payload, now, nil, pq)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	ks := mustKeySet(t, other) // anchored to a DIFFERENT key
	_, err = Verify(env, payload, ks, strict, now)
	if err == nil || !strings.Contains(err.Error(), "not in keyset") {
		t.Fatalf("want fail-closed unknown-keyId rejection, got %v", err)
	}
}

func TestAlgKeysetMismatchRejected(t *testing.T) {
	pq := mustGen(t, AlgMLDSA65)
	env, err := Sign(payload, now, nil, pq)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	// Anchor the same keyId under the wrong algorithm name.
	ks := NewKeySet()
	pub, err := pq.PublicKeyBytes()
	if err != nil {
		t.Fatalf("PublicKeyBytes: %v", err)
	}
	if err := ks.AddKey(PublicKeyEntry{KeyID: pq.KeyID, Alg: AlgECDSAP256, Key: pub, CreatedAt: now}); err != nil {
		t.Fatalf("AddKey: %v", err)
	}
	_, err = Verify(env, payload, ks, strict, now)
	if err == nil || !strings.Contains(err.Error(), "does not match keyset entry alg") {
		t.Fatalf("want alg-mismatch rejection, got %v", err)
	}
}

// --- Malformed inputs -------------------------------------------------

func TestMalformedEnvelopeInputs(t *testing.T) {
	pq := mustGen(t, AlgMLDSA65)
	env, err := Sign(payload, now, nil, pq)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	js, err := MarshalJSONEnvelope(env)
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}

	var raw map[string]json.RawMessage
	if err := json.Unmarshal(js, &raw); err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name string
		mut  func(map[string]json.RawMessage) []byte
		want string
	}{
		{
			"not json", func(m map[string]json.RawMessage) []byte { return []byte("{oops") },
			"unmarshal",
		},
		{
			"wrong version",
			func(m map[string]json.RawMessage) []byte {
				m["v"] = json.RawMessage("3")
				b, _ := json.Marshal(m)
				return b
			},
			"unsupported envelope version",
		},
		{
			"missing payloadHash",
			func(m map[string]json.RawMessage) []byte { delete(m, "payloadHash"); b, _ := json.Marshal(m); return b },
			"empty payloadHash",
		},
		{
			"short payloadHash",
			func(m map[string]json.RawMessage) []byte {
				m["payloadHash"] = json.RawMessage(`"deadbeef"`)
				b, _ := json.Marshal(m)
				return b
			},
			"not a sha256 hex digest",
		},
		{
			"missing iat",
			func(m map[string]json.RawMessage) []byte { delete(m, "iat"); b, _ := json.Marshal(m); return b },
			"missing issuance date",
		},
		{
			"empty sig list",
			func(m map[string]json.RawMessage) []byte {
				m["sigs"] = json.RawMessage("[]")
				b, _ := json.Marshal(m)
				return b
			},
			"empty signature list",
		},
		{
			"unknown alg",
			func(m map[string]json.RawMessage) []byte {
				m["sigs"] = json.RawMessage(`[{"alg":"SLH-DSA-128s","keyId":"x","value":"AA==","ts":"2026-12-09T12:00:00Z"}]`)
				b, _ := json.Marshal(m)
				return b
			},
			"unknown signature algorithm",
		},
		{
			"empty keyId",
			func(m map[string]json.RawMessage) []byte {
				m["sigs"] = json.RawMessage(`[{"alg":"ML-DSA-65","keyId":"","value":"AA==","ts":"2026-12-09T12:00:00Z"}]`)
				b, _ := json.Marshal(m)
				return b
			},
			"missing keyId",
		},
		{
			"empty sig value",
			func(m map[string]json.RawMessage) []byte {
				m["sigs"] = json.RawMessage(`[{"alg":"ML-DSA-65","keyId":"x","value":"","ts":"2026-12-09T12:00:00Z"}]`)
				b, _ := json.Marshal(m)
				return b
			},
			"empty signature value",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m := map[string]json.RawMessage{}
			for k, v := range raw {
				m[k] = v
			}
			_, err := UnmarshalJSONEnvelope(tc.mut(m))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("want error containing %q, got %v", tc.want, err)
			}
		})
	}
}

func TestExpiryEvaluatedAgainstClock(t *testing.T) {
	pq := mustGen(t, AlgMLDSA65)
	ks := mustKeySet(t, pq)
	exp := utc("2026-12-10T00:00:00Z")
	env, err := Sign(payload, now, &exp, pq)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	if _, err := Verify(env, payload, ks, strict, utc("2026-12-09T23:59:59Z")); err != nil {
		t.Fatalf("pre-expiry verify: %v", err)
	}
	_, err = Verify(env, payload, ks, strict, utc("2026-12-10T00:00:01Z"))
	if err == nil || !strings.Contains(err.Error(), "expired") {
		t.Fatalf("want expiry rejection, got %v", err)
	}
}

// --- Dual-verify window + sunset semantics (G2) ------------------------

func TestClassicalOnlyWindowSemantics(t *testing.T) {
	classical := mustGen(t, AlgECDSAP256)
	ks := mustKeySet(t, classical)

	oldEnv, err := Sign(payload, cutoff, nil, classical) // issued AT cutoff
	if err != nil {
		t.Fatalf("Sign old: %v", err)
	}
	if _, err := Verify(oldEnv, payload, ks, migration, now); err != nil {
		t.Fatalf("classical-only issued at cutoff must verify under migration policy: %v", err)
	}

	newEnv, err := Sign(payload, cutoff.Add(time.Second), nil, classical) // issued after
	if err != nil {
		t.Fatalf("Sign new: %v", err)
	}
	_, err = Verify(newEnv, payload, ks, migration, now)
	if err == nil || !strings.Contains(err.Error(), "after classical cutoff") {
		t.Fatalf("want post-cutoff classical-only rejection, got %v", err)
	}

	// Zero policy: no classical-only acceptance at all.
	if _, err := Verify(oldEnv, payload, ks, strict, now); err == nil {
		t.Fatal("zero-value SunsetPolicy must reject classical-only envelope")
	}
	// Nil policy: same fail-closed default.
	if _, err := Verify(oldEnv, payload, ks, nil, now); err == nil {
		t.Fatal("nil SunsetPolicy must reject classical-only envelope")
	}
}

func TestPQAcceptedFromDayOneRegardlessOfPolicy(t *testing.T) {
	pq := mustGen(t, AlgMLDSA65)
	ks := mustKeySet(t, pq)
	env, err := Sign(payload, cutoff.Add(time.Hour), nil, pq) // issued after cutoff
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	for name, pol := range map[string]*SunsetPolicy{
		"zero":        {},
		"mig":         migration,
		"past-cutoff": {ClassicalCutoff: cutoff},
	} {
		if _, err := Verify(env, payload, ks, pol, now); err != nil {
			t.Fatalf("policy %s: PQ envelope must verify from day one: %v", name, err)
		}
	}
}

func TestDualSignSurvivesPQOnlyVerifierKeyset(t *testing.T) {
	// Transition property: a dual-signed envelope verifies even
	// against a keyset missing the classical leg... but only if
	// every signature's keyId is anchored. The fail-closed rule
	// means the classical key must be present; assert the
	// documented semantics explicitly.
	classical := mustGen(t, AlgECDSAP256)
	pq := mustGen(t, AlgMLDSA65)
	env, err := Sign(payload, now, nil, classical, pq)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	ks := mustKeySet(t, pq) // verifier without the classical key
	_, err = Verify(env, payload, ks, strict, now)
	if err == nil || !strings.Contains(err.Error(), "not in keyset") {
		t.Fatalf("want fail-closed rejection for unanchored classical keyId, got %v", err)
	}
}

func TestSunsetPolicyEvaluation(t *testing.T) {
	p := &SunsetPolicy{ClassicalCutoff: cutoff}
	if !p.ClassicalAcceptable(cutoff) {
		t.Fatal("issuance exactly at cutoff must be acceptable (inclusive)")
	}
	if !p.ClassicalAcceptable(cutoff.Add(-time.Second)) {
		t.Fatal("issuance before cutoff must be acceptable")
	}
	if p.ClassicalAcceptable(cutoff.Add(time.Second)) {
		t.Fatal("issuance after cutoff must be rejected")
	}
	var nilP *SunsetPolicy
	if nilP.ClassicalAcceptable(cutoff) {
		t.Fatal("nil policy must reject")
	}
	if (&SunsetPolicy{}).ClassicalAcceptable(cutoff) {
		t.Fatal("zero policy must reject (fail-closed default)")
	}
}

// --- Keyset rotation ---------------------------------------------------

func TestKeysetRotationAndRetirement(t *testing.T) {
	old := mustGen(t, AlgMLDSA65)
	fresh := mustGen(t, AlgMLDSA65)
	ks := mustKeySet(t, old)
	if ks.CurrentKeyID(AlgMLDSA65) != old.KeyID {
		t.Fatal("current pointer wrong before rotation")
	}
	if err := ks.AddSignKey(fresh); err != nil {
		t.Fatalf("AddSignKey: %v", err)
	}
	if err := ks.SetCurrent(AlgMLDSA65, fresh.KeyID); err != nil {
		t.Fatalf("SetCurrent: %v", err)
	}
	if err := ks.Retire(old.KeyID, now); err != nil {
		t.Fatalf("Retire: %v", err)
	}
	if ks.CurrentKeyID(AlgMLDSA65) != fresh.KeyID {
		t.Fatal("current pointer wrong after rotation")
	}
	// Old artifacts signed under the retired key keep verifying.
	env, err := Sign(payload, now, nil, old)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	if _, err := Verify(env, payload, ks, strict, now); err != nil {
		t.Fatalf("retired-key artifact must still verify: %v", err)
	}
}

func TestKeysetMarshalRoundtripAndValidation(t *testing.T) {
	pq := mustGen(t, AlgMLDSA65)
	ks := mustKeySet(t, pq)
	js, err := ks.Marshal()
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	back, err := UnmarshalKeySet(js)
	if err != nil {
		t.Fatalf("UnmarshalKeySet: %v", err)
	}
	if back.CurrentKeyID(AlgMLDSA65) != pq.KeyID {
		t.Fatal("current pointer lost in roundtrip")
	}
	if _, err := back.Lookup(pq.KeyID); err != nil {
		t.Fatalf("Lookup after roundtrip: %v", err)
	}

	if _, err := UnmarshalKeySet([]byte(`{"version":9,"keys":{}}`)); err == nil ||
		!strings.Contains(err.Error(), "unsupported") {
		t.Fatalf("want version rejection, got %v", err)
	}
	if _, err := UnmarshalKeySet([]byte(`{"version":1,"keys":{}}`)); err == nil ||
		!strings.Contains(err.Error(), "no keys") {
		t.Fatalf("want empty-keys rejection, got %v", err)
	}
	if _, err := UnmarshalKeySet([]byte(`{oops`)); err == nil {
		t.Fatal("want unmarshal error")
	}
	// Empty key bytes and unregistered alg are rejected.
	bad := `{"version":1,"keys":{"k1":{"keyId":"k1","alg":"ML-DSA-65","key":"","createdAt":"2026-01-01T00:00:00Z"}}}`
	if _, err := UnmarshalKeySet([]byte(bad)); err == nil || !strings.Contains(err.Error(), "empty public key") {
		t.Fatalf("want empty-key rejection, got %v", err)
	}
	badAlg := `{"version":1,"keys":{"k1":{"keyId":"k1","alg":"Falcon-512","key":"AA==","createdAt":"2026-01-01T00:00:00Z"}}}`
	if _, err := UnmarshalKeySet([]byte(badAlg)); err == nil || !strings.Contains(err.Error(), "unknown signature algorithm") {
		t.Fatalf("want unknown-alg rejection, got %v", err)
	}
	badCurrent := `{"version":1,"current":{"ML-DSA-65":"missing"},"keys":{"k1":{"keyId":"k1","alg":"ML-DSA-65","key":"AA==","createdAt":"2026-01-01T00:00:00Z"}}}`
	if _, err := UnmarshalKeySet([]byte(badCurrent)); err == nil || !strings.Contains(err.Error(), "not in keys") {
		t.Fatalf("want dangling-current rejection, got %v", err)
	}
}

func TestKeysetMutationErrors(t *testing.T) {
	ks := NewKeySet()
	if err := ks.AddKey(PublicKeyEntry{}); err == nil || !strings.Contains(err.Error(), "keyId is empty") {
		t.Fatalf("want empty-keyId error, got %v", err)
	}
	if err := ks.AddKey(PublicKeyEntry{KeyID: "k", Alg: AlgMLDSA65}); err == nil || !strings.Contains(err.Error(), "empty") {
		t.Fatalf("want empty-key error, got %v", err)
	}
	if err := ks.AddKey(PublicKeyEntry{KeyID: "k", Alg: AlgMLDSA65, Key: []byte{1}}); err != nil {
		t.Fatalf("AddKey: %v", err)
	}
	if err := ks.SetCurrent(AlgMLDSA65, "nope"); err == nil || !strings.Contains(err.Error(), "unknown keyId") {
		t.Fatalf("want unknown-current error, got %v", err)
	}
	if err := ks.Retire("nope", now); err == nil {
		t.Fatal("want retire-unknown error")
	}
	if err := ks.SetCurrent(AlgMLDSA65, "k"); err != nil {
		t.Fatalf("SetCurrent: %v", err)
	}
	if err := ks.Retire("k", now); err != nil {
		t.Fatalf("Retire: %v", err)
	}
	if ks.CurrentKeyID(AlgMLDSA65) != "" {
		t.Fatal("retiring current key must clear the current pointer")
	}
	if _, err := ks.Lookup("nope"); err == nil {
		t.Fatal("want lookup error for unknown keyId")
	}
	// Literal-constructed (nil-map) keyset must marshal cleanly.
	lit := &KeySet{}
	js, err := lit.Marshal()
	if err != nil || !strings.Contains(string(js), `"version":1`) {
		t.Fatalf("literal keyset marshal: %v %s", err, js)
	}
}

// --- Ceremony / seed flow ----------------------------------------------

func TestCeremonySeedDeterminism(t *testing.T) {
	seed, err := NewCeremonySeed()
	if err != nil {
		t.Fatalf("NewCeremonySeed: %v", err)
	}
	if len(seed.Bytes) != CeremonySeedSize || len(seed.Hex) != 2*CeremonySeedSize {
		t.Fatalf("seed shape wrong: %d bytes / %d hex chars", len(seed.Bytes), len(seed.Hex))
	}
	k1, err := NewSeededSignKey(AlgMLDSA65, seed, "")
	if err != nil {
		t.Fatalf("NewSeededSignKey: %v", err)
	}
	k2, err := NewSeededSignKey(AlgMLDSA65, seed, "")
	if err != nil {
		t.Fatalf("NewSeededSignKey again: %v", err)
	}
	if k1.KeyID != k2.KeyID {
		t.Fatalf("seed determinism broken: %s vs %s", k1.KeyID, k2.KeyID)
	}
	// Same seed under 87 yields a different (but also deterministic) key.
	k87a, err := NewSeededSignKey(AlgMLDSA87, seed, "")
	if err != nil {
		t.Fatalf("NewSeededSignKey 87: %v", err)
	}
	k87b, _ := NewSeededSignKey(AlgMLDSA87, seed, "")
	if k87a.KeyID != k87b.KeyID || k87a.KeyID == k1.KeyID {
		t.Fatalf("ML-DSA-87 seed determinism broken: %s", k87a.KeyID)
	}

	// Hex roundtrip: recorded seed rebuilds the same keyId.
	fromHex, err := CeremonySeedFromHex(seed.Hex)
	if err != nil {
		t.Fatalf("CeremonySeedFromHex: %v", err)
	}
	k3, err := NewSeededSignKey(AlgMLDSA65, fromHex, "")
	if err != nil || k3.KeyID != k1.KeyID {
		t.Fatalf("hex roundtrip: %v (keyId %s vs %s)", err, k3.KeyID, k1.KeyID)
	}
}

func TestCeremonySeedValidation(t *testing.T) {
	if _, err := CeremonySeedFromHex("zz"); err == nil {
		t.Fatal("want hex decode error")
	}
	if _, err := CeremonySeedFromHex("deadbeef"); err == nil || !strings.Contains(err.Error(), "want 32") {
		t.Fatalf("want wrong-size error, got %v", err)
	}
	// Classical algorithms do not support seed ceremonies.
	classical, _ := NewCeremonySeed()
	if _, err := NewSeededSignKey(AlgECDSAP256, classical, ""); err == nil ||
		!strings.Contains(err.Error(), "does not support seed-based") {
		t.Fatalf("want ECDSA seed rejection, got %v", err)
	}
	if _, err := NewSeededSignKey(AlgMLDSA65, CeremonySeed{Bytes: []byte("short")}, ""); err == nil ||
		!strings.Contains(err.Error(), "seed must be") {
		t.Fatalf("want short-seed error, got %v", err)
	}
	if _, err := NewSeededSignKey("Falcon-512", CeremonySeed{}, ""); err == nil {
		t.Fatal("want unknown-alg error")
	}
}

func TestRunCeremonySeededAndRandom(t *testing.T) {
	res, err := RunCeremony(AlgMLDSA65, "", true, CeremonySeed{})
	if err != nil {
		t.Fatalf("RunCeremony seeded: %v", err)
	}
	if res.Seed == nil || res.Seed.Hex == "" {
		t.Fatal("seeded ceremony must return the recorded seed")
	}
	ks, err := UnmarshalKeySet(res.KeySetJS)
	if err != nil {
		t.Fatalf("ceremony keyset JSON invalid: %v", err)
	}
	// The ceremony key verifies an envelope against its own keyset.
	env, err := Sign(payload, now, nil, res.SignKey)
	if err != nil {
		t.Fatalf("Sign with ceremony key: %v", err)
	}
	if _, err := Verify(env, payload, ks, strict, now); err != nil {
		t.Fatalf("Verify with ceremony keyset: %v", err)
	}
	if ks.CurrentKeyID(AlgMLDSA65) != res.SignKey.KeyID {
		t.Fatal("ceremony keyset current pointer wrong")
	}

	res2, err := RunCeremony(AlgECDSAP256, "classical-leg", false, CeremonySeed{})
	if err != nil {
		t.Fatalf("RunCeremony random: %v", err)
	}
	if res2.Seed != nil {
		t.Fatal("non-seeded ceremony must not claim a seed")
	}
	if res2.SignKey.KeyID != "classical-leg" {
		t.Fatal("explicit keyID ignored")
	}
}

// --- Registry extensibility -------------------------------------------

func TestRegistryExtensibility(t *testing.T) {
	// A future hedge (SLH-DSA-class) is a RegisterAlgorithm call,
	// not a format break: register a stand-in under a new name and
	// run the full sign/verify roundtrip through the envelope.
	const hedge = Algorithm("TEST-HEDGE-128s")
	err := RegisterAlgorithm(hedge, AlgorithmImpl{
		PQ:                   true,
		Generate:             func() (crypto.Signer, []byte, error) { return hedgeGen() },
		PublicKeyFromPrivate: hedgePub,
		Sign: func(priv crypto.Signer, msg []byte) ([]byte, error) {
			return ecdsa.SignASN1(rand.Reader, priv.(*ecdsa.PrivateKey), sha256sum(msg))
		},
		Verify: func(pub, msg, sig []byte) error {
			x, y := elliptic.Unmarshal(elliptic.P256(), pub)
			if x == nil {
				return errors.New("bad hedge pubkey")
			}
			if !ecdsa.VerifyASN1(&ecdsa.PublicKey{Curve: elliptic.P256(), X: x, Y: y}, sha256sum(msg), sig) {
				return errors.New("hedge signature mismatch")
			}
			return nil
		},
	})
	if err != nil {
		t.Fatalf("RegisterAlgorithm: %v", err)
	}
	k, err := GenerateSignKey(hedge, "")
	if err != nil {
		t.Fatalf("GenerateSignKey(hedge): %v", err)
	}
	ks := mustKeySet(t, k)
	signed, err := Sign(payload, now, nil, k)
	if err != nil {
		t.Fatalf("Sign hedge: %v", err)
	}
	if _, err := Verify(signed, payload, ks, strict, now); err != nil {
		t.Fatalf("Verify hedge (must count as PQ, policy-exempt): %v", err)
	}
}

func TestRegistryValidation(t *testing.T) {
	// Missing primitives are rejected.
	if err := RegisterAlgorithm("BROKEN", AlgorithmImpl{PQ: true}); err == nil {
		t.Fatal("want registration validation error")
	}
	if _, err := IsPQ("NOPE"); err == nil || !errors.Is(err, ErrUnknownAlgorithm) {
		t.Fatalf("want ErrUnknownAlgorithm, got %v", err)
	}
	found := map[Algorithm]bool{}
	for _, a := range Algorithms() {
		found[a] = true
	}
	for _, want := range []Algorithm{AlgECDSAP256, AlgMLDSA65, AlgMLDSA87} {
		if !found[want] {
			t.Fatalf("built-in %s missing from registry", want)
		}
	}
	pq, err := IsPQ(AlgMLDSA65)
	if err != nil || !pq {
		t.Fatalf("IsPQ(ML-DSA-65) = %v, %v", pq, err)
	}
	pq, err = IsPQ(AlgECDSAP256)
	if err != nil || pq {
		t.Fatalf("IsPQ(ECDSA-P256) must be false, %v", err)
	}
	if SuggestKeyID(AlgMLDSA65, []byte("pk")) != "ML-DSA-65-"+SuggestKeyID(AlgMLDSA65, []byte("pk"))[len("ML-DSA-65-"):] {
		t.Fatal("SuggestKeyID not stable")
	}
}

func TestSignKeyValidation(t *testing.T) {
	ec, err := ecdsa.GenerateKey(elliptic.P256(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := NewSignKey("NOPE", "k", ec); err == nil {
		t.Fatal("want unknown-alg error")
	}
	if _, err := NewSignKey(AlgMLDSA65, "k", nil); err == nil {
		t.Fatal("want nil-key error")
	}
	// Wrong key type for the registered alg.
	if _, err := NewSignKey(AlgMLDSA65, "k", ec); err == nil {
		t.Fatal("want key-type mismatch error")
	}
	if _, err := Sign(payload, now, nil); err == nil || !strings.Contains(err.Error(), "no signing keys") {
		t.Fatalf("want no-keys error, got %v", err)
	}
	empty := SignKey{KeyID: "k", Alg: AlgMLDSA65}
	if _, err := Sign(payload, now, nil, empty); err == nil || !strings.Contains(err.Error(), "no private key") {
		t.Fatalf("want unloaded-key error, got %v", err)
	}
	if _, err := empty.PublicKeyBytes(); err == nil {
		t.Fatal("want unloaded PublicKeyBytes error")
	}
	if _, err := Verify(nil, payload, NewKeySet(), strict, now); err == nil {
		t.Fatal("want nil-envelope rejection")
	}
	if _, err := Verify(&Envelope{}, payload, nil, strict, now); err == nil || !strings.Contains(err.Error(), "nil keyset") {
		t.Fatalf("want nil-keyset rejection, got %v", err)
	}
	// ECDSA malformed-public-key rejection path.
	ks := NewKeySet()
	if err := ks.AddKey(PublicKeyEntry{KeyID: "bad", Alg: AlgECDSAP256, Key: []byte{1, 2, 3}, CreatedAt: now}); err != nil {
		t.Fatal(err)
	}
	env := &Envelope{
		Version:     EnvelopeVersion,
		PayloadHash: PayloadHashOf(payload),
		IssuedAt:    now,
		Signatures:  []Signature{{Alg: AlgECDSAP256, KeyID: "bad", Value: []byte{0}, Timestamp: now}},
	}
	if _, err := Verify(env, payload, ks, migration, now); err == nil || !strings.Contains(err.Error(), "malformed public key") {
		t.Fatalf("want malformed-ECDSA-pubkey rejection, got %v", err)
	}
}

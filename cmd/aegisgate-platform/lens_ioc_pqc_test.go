// SPDX-License-Identifier: Apache-2.0
// Phase 6 (surface 6) HTTP tests for the Lens IOC + entitlement API:
// dual-signed entitlement issuance (ECDSA P-256 + ML-DSA-65 via the
// pqcsign envelope), the served anchor keyset endpoint, legacy-only
// back-compat, and tamper/strict negatives verified against the
// served keyset.

package main

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/aegisgatesecurity/aegisgate-platform/pkg/entitlement"
	"github.com/aegisgatesecurity/aegisgate-platform/pkg/pqcsign"
)

// lensPQCSeedHex mirrors pkg/entitlement's fixture ceremony seed so
// the served keyset's ML-DSA entry is the anchored fixture key.
const lensPQCSeedHex = "3a1c0c79b0bee2131e1f5173078a804f5e6f0193251899457cff27df1349a0ba"

func fetchEntitlement(t *testing.T, srv *httptest.Server) *entitlement.EntitlementAttestation {
	t.Helper()
	resp, err := http.Get(srv.URL + "/api/v1/entitlement")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("status = %d", resp.StatusCode)
	}
	var att entitlement.EntitlementAttestation
	if err := json.NewDecoder(resp.Body).Decode(&att); err != nil {
		t.Fatal(err)
	}
	return &att
}

func fetchKeySet(t *testing.T, srv *httptest.Server) *pqcsign.KeySet {
	t.Helper()
	resp, err := http.Get(srv.URL + "/api/v1/entitlement/keyset")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("keyset status = %d", resp.StatusCode)
	}
	ks, err := pqcsign.UnmarshalKeySet(decodeBody(t, resp))
	if err != nil {
		t.Fatal(err)
	}
	return ks
}

func decodeBody(t *testing.T, resp *http.Response) []byte {
	t.Helper()
	buf := make([]byte, 0, 8192)
	tmp := make([]byte, 4096)
	for {
		n, err := resp.Body.Read(tmp)
		buf = append(buf, tmp[:n]...)
		if err != nil {
			break
		}
	}
	return buf
}

func TestLensIOC_EntitlementDualSigned(t *testing.T) {
	t.Setenv("AEGISGATE_LENS_ENTITLEMENT_TENANT", "acme-corp")
	t.Setenv("AEGISGATE_LENS_PQC_SEED", lensPQCSeedHex)
	w := lensTestWiring(t)
	mux := http.NewServeMux()
	wireLensIOC(mux, lensTestAuth(t), w)
	srv := httptest.NewServer(mux)
	defer srv.Close()

	att := fetchEntitlement(t, srv)
	if att.PQCEnvelope == nil {
		t.Fatal("dual-sign configured: attestation must carry a pqcsign envelope")
	}
	algs := map[string]bool{}
	for _, s := range att.PQCEnvelope.Signatures {
		algs[string(s.Alg)] = true
	}
	if !algs["ECDSA-P256"] || !algs["ML-DSA-65"] {
		t.Fatalf("envelope legs = %v, want ECDSA-P256 + ML-DSA-65", algs)
	}
	if att.PQCEnvelope.Signatures[0].KeyID != att.Signature.KeyID {
		t.Errorf("classical envelope leg keyId %q != attestation keyId %q",
			att.PQCEnvelope.Signatures[0].KeyID, att.Signature.KeyID)
	}

	// Both legs verify against the SERVED keyset (the Lens anchor
	// update path is the source of the verifier keys).
	ks := fetchKeySet(t, srv)
	res, err := att.VerifyPQC(ks, nil, time.Now().UTC())
	if err != nil {
		t.Fatalf("VerifyPQC against served keyset: %v", err)
	}
	if !res.PQVerified || !res.ClassicalVerified {
		t.Fatalf("expected both legs verified, got %+v", res)
	}

	// The served keyset anchors the deterministic fixture ML-DSA key.
	seed, err := pqcsign.CeremonySeedFromHex(lensPQCSeedHex)
	if err != nil {
		t.Fatal(err)
	}
	fixtureKey, err := pqcsign.NewSeededSignKey(pqcsign.AlgMLDSA65, seed, "")
	if err != nil {
		t.Fatal(err)
	}
	entry, err := ks.Lookup(fixtureKey.KeyID)
	if err != nil {
		t.Fatalf("served keyset missing the anchored fixture ML-DSA keyId %q: %v", fixtureKey.KeyID, err)
	}
	pub, err := fixtureKey.PublicKeyBytes()
	if err != nil {
		t.Fatal(err)
	}
	if string(entry.Key) != string(pub) {
		t.Fatal("served ML-DSA public key does not match the deterministic ceremony key")
	}
	if base64.StdEncoding.EncodeToString(entry.Key) == "" {
		t.Fatal("sanity")
	}
}

func TestLensIOC_EntitlementLegacyWithoutSeed(t *testing.T) {
	t.Setenv("AEGISGATE_LENS_ENTITLEMENT_TENANT", "acme-corp")
	t.Setenv("AEGISGATE_LENS_PQC_SEED", "")
	w := lensTestWiring(t)
	mux := http.NewServeMux()
	wireLensIOC(mux, lensTestAuth(t), w)
	srv := httptest.NewServer(mux)
	defer srv.Close()

	att := fetchEntitlement(t, srv)
	if att.PQCEnvelope != nil {
		t.Fatal("no ceremony seed: attestation must be legacy (no envelope)")
	}
	if err := att.Verify(); err != nil {
		t.Fatalf("legacy attestation must verify: %v", err)
	}
	// Keyset endpoint is 503 when dual-signing is not configured.
	resp, err := http.Get(srv.URL + "/api/v1/entitlement/keyset")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("keyset status = %d, want 503 (fail-closed, not an empty set)", resp.StatusCode)
	}
}

func TestLensIOC_EntitlementDualSignedRidesThePull(t *testing.T) {
	t.Setenv("AEGISGATE_LENS_ENTITLEMENT_TENANT", "acme-corp")
	t.Setenv("AEGISGATE_LENS_PQC_SEED", lensPQCSeedHex)
	w := lensTestWiring(t)
	mux := http.NewServeMux()
	wireLensIOC(mux, lensTestAuth(t), w)
	srv := httptest.NewServer(mux)
	defer srv.Close()

	resp, err := http.Get(srv.URL + "/api/v1/ioc/latest")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("status = %d", resp.StatusCode)
	}
	var body struct {
		Entitlement *entitlement.EntitlementAttestation `json:"entitlement"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		t.Fatal(err)
	}
	if body.Entitlement == nil || body.Entitlement.PQCEnvelope == nil {
		t.Fatal("riding entitlement must be dual-signed when the seed is set")
	}
}

func TestLensIOC_EntitlementTamperRejected(t *testing.T) {
	t.Setenv("AEGISGATE_LENS_ENTITLEMENT_TENANT", "acme-corp")
	t.Setenv("AEGISGATE_LENS_PQC_SEED", lensPQCSeedHex)
	w := lensTestWiring(t)
	mux := http.NewServeMux()
	wireLensIOC(mux, lensTestAuth(t), w)
	srv := httptest.NewServer(mux)
	defer srv.Close()

	att := fetchEntitlement(t, srv)
	ks := fetchKeySet(t, srv)

	// Tamper: payload no longer matches the envelope hash.
	tampered := *att
	tampered.Tier = "enterprise"
	if _, err := tampered.VerifyPQC(ks, nil, time.Now().UTC()); err == nil {
		t.Fatal("tampered attestation must be rejected")
	}

	// Tamper: ML-DSA leg signature byte flipped.
	flipped := *att
	flipped.PQCEnvelope = cloneEnvelope(att.PQCEnvelope)
	for i := range flipped.PQCEnvelope.Signatures {
		if flipped.PQCEnvelope.Signatures[i].Alg == pqcsign.AlgMLDSA65 {
			flipped.PQCEnvelope.Signatures[i].Value[0] ^= 0xFF
		}
	}
	if _, err := flipped.VerifyPQC(ks, nil, time.Now().UTC()); err == nil {
		t.Fatal("tampered ML-DSA leg must be rejected")
	}

	// Envelope stripping: the classical attestation leg breaks
	// (anti-downgrade bind).
	stripped := *att
	stripped.PQCEnvelope = nil
	if err := stripped.Verify(); err == nil {
		t.Fatal("envelope stripping must break the classical leg")
	}

	// Unknown verifier keyId: a keyset lacking the ML-DSA entry must
	// fail closed even though the ECDSA key is present.
	partial := pqcsign.NewKeySet()
	if err := partial.AddKey(pqcsign.PublicKeyEntry{
		KeyID: att.Signature.KeyID,
		Alg:   pqcsign.AlgECDSAP256,
		Key:   mustDecodeB64(t, att.PublicKey.Value),
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := att.VerifyPQC(partial, nil, time.Now().UTC()); err == nil {
		t.Fatal("keyset missing the PQ keyId must reject (fail-closed)")
	}
}

func TestLensIOC_InvalidPQCSeedFailsClosedToLegacy(t *testing.T) {
	t.Setenv("AEGISGATE_LENS_ENTITLEMENT_TENANT", "acme-corp")
	t.Setenv("AEGISGATE_LENS_PQC_SEED", "not-hex")
	w := lensTestWiring(t)
	mux := http.NewServeMux()
	wireLensIOC(mux, lensTestAuth(t), w)
	srv := httptest.NewServer(mux)
	defer srv.Close()

	att := fetchEntitlement(t, srv)
	if att.PQCEnvelope != nil {
		t.Fatal("invalid seed must fail closed to legacy minting, never dual-sign with a guessed key")
	}
	if err := att.Verify(); err != nil {
		t.Fatalf("legacy fallback must still verify: %v", err)
	}
}

func cloneEnvelope(e *pqcsign.Envelope) *pqcsign.Envelope {
	if e == nil {
		return nil
	}
	c := &pqcsign.Envelope{
		Version:     e.Version,
		PayloadHash: e.PayloadHash,
		IssuedAt:    e.IssuedAt,
		ExpiresAt:   e.ExpiresAt,
		Signatures:  make([]pqcsign.Signature, len(e.Signatures)),
	}
	for i, s := range e.Signatures {
		v := make([]byte, len(s.Value))
		copy(v, s.Value)
		c.Signatures[i] = pqcsign.Signature{Alg: s.Alg, KeyID: s.KeyID, Value: v, Timestamp: s.Timestamp}
	}
	return c
}

func mustDecodeB64(t *testing.T, s string) []byte {
	t.Helper()
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

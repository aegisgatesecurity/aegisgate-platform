package ioc

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"sort"
	"strings"
	"testing"
)

// Adjudicated-bundle verification (founder verdict 2026-12-10): the
// committed artex-adjudicated-2026-12-10.json must verify against the
// seed keyring's current public key, every attestation must carry the
// scanner-scheme fingerprint hex(sha256(iocType+NUL+value)), and the
// founder's reject/defer rulings must be enforced — none of the
// rejected user-agents/domains and none of the deferred review-tier
// candidates may appear in the bundle.
func TestAdjudicatedBundleVerify(t *testing.T) {
	data, err := os.ReadFile("data/artex-adjudicated-2026-12-10.json")
	if err != nil {
		t.Fatalf("read adjudicated bundle: %v", err)
	}
	var b Bundle
	if err := json.Unmarshal(data, &b); err != nil {
		t.Fatal(err)
	}
	if b.Count != 341 {
		t.Fatalf("expected 341 adjudicated indicators, got %d", b.Count)
	}
	if len(b.Attestations) != b.Count {
		t.Fatalf("count %d != len(attestations) %d", b.Count, len(b.Attestations))
	}
	if b.InstanceID != "aegisgate-adjudicated-20261210-001" {
		t.Fatalf("unexpected instanceId %q", b.InstanceID)
	}
	if !strings.Contains(b.Context, "90-day time-box") || !strings.Contains(b.Context, "CORRELATION-tier") {
		t.Fatalf("bundle context missing time-box/correlation policy: %q", b.Context)
	}

	// Trust anchor: the PUBLISHER PIN — the adjudicated bundle's
	// embedded public key must be byte-identical to this constant
	// (keyId k-7806d18a4c9bb0a2, the seed keyring's key at signing
	// time; the seed keyring itself is gitignored and mutable — the
	// keyring tests rotate it — so the pin is the committed constant,
	// not the live keyring's current key).
	const publisherPin = "BOmGi6SUPT+h1O3MFIVaQgk2xO/gLjmTze6c6VYF++1MvUoGm89KElOwrULIeUvTgGkXTmlJ91vm9SSmHb+ISJw="
	if b.PublicKey.Value != publisherPin {
		t.Fatalf("bundle key %q is not the pinned publisher key", b.PublicKey.KeyID)
	}
	if err := VerifyBundleSignatureWithKey(&b, mustBase64Decode(publisherPin)); err != nil {
		t.Fatalf("trust-anchor verify: %v", err)
	}

	// Per-attestation checks.
	type tv struct{ typ, val string }
	set := map[tv]bool{}
	fps := make([]string, 0, len(b.Attestations))
	ipCount, obsCount := 0, 0
	for _, a := range b.Attestations {
		if err := VerifyAttestation(&a); err != nil {
			t.Fatalf("attestation %s: %v", a.Fingerprint[:8], err)
		}
		sum := sha256.Sum256([]byte(string(a.IOCType) + "\x00" + a.Value))
		if want := hex.EncodeToString(sum[:]); a.Fingerprint != want {
			t.Fatalf("fingerprint mismatch for %s %q", a.IOCType, a.Value)
		}
		fps = append(fps, a.Fingerprint)
		set[tv{string(a.IOCType), a.Value}] = true
		if a.IOCType == IOCTypeInfrastructureIP {
			ipCount++
			if a.ExpiresAt != "2027-03-10T00:00:00Z" {
				t.Fatalf("infrastructure_ip %q missing 90-day time-box expiry: %q", a.Value, a.ExpiresAt)
			}
		}
		if a.Value == "graphics-hook-filter64.dll" || a.Value == "graphics-hook_config.bin" {
			obsCount++
			if !strings.Contains(a.Context, "CORRELATION-tier") || !strings.Contains(a.Context, "corroborating signal") {
				t.Fatalf("OBS DLL %q missing correlation-tier context: %q", a.Value, a.Context)
			}
		}
		if a.Value == "" {
			t.Fatalf("attestation %s missing Value", a.Fingerprint[:8])
		}
	}
	if ipCount != 204 {
		t.Fatalf("expected 204 time-boxed infrastructure_ip entries, got %d", ipCount)
	}
	if obsCount != 2 {
		t.Fatalf("expected 2 correlation-tier OBS DLL entries, got %d", obsCount)
	}

	// Rejected by verdict: must NOT appear.
	rejected := []tv{
		{"user_agent", "Boto3/1.43.125"}, {"user_agent", "Botocore/1.43.125"},
		{"user_agent", "azure-toolkit/1.0"},
		{"infrastructure_domain", "webhook.site"}, {"infrastructure_domain", "dnslog.cn"},
		{"infrastructure_domain", "api.db-ip.com"}, {"infrastructure_domain", "api.keenable.ai"},
		{"infrastructure_domain", "api.anthropic.com"}, {"infrastructure_domain", "api.deepseek.com"},
		{"infrastructure_domain", "open.bigmodel.cn"}, {"infrastructure_domain", "api.x.ai"},
	}
	for _, r := range rejected {
		if set[r] {
			t.Fatalf("rejected candidate present in bundle: %s %q", r.typ, r.val)
		}
	}
	// Deferred by verdict (review-tier): must NOT appear. The "***"
	// verdict item is the redaction-masked short JWT-header string
	// fragment (string type, "eyJ" prefix, 17 bytes).
	deferred := []tv{
		{"user_agent", "scopeweaver"}, {"user_agent", "ReconProbe/1.0"},
		{"user_agent", "norma/0.4"},
		{"user_agent", "Mozilla/5.0 (spa-api-recon)"},
		{"user_agent", "Mozilla/5.0 (spa-api-recon spider)"},
		{"string", "custom:isAdmin"}, {"string", ".invalid"}, {"string", "ScopeWeaver"},
	}
	for _, d := range deferred {
		if set[d] {
			t.Fatalf("deferred candidate present in bundle: %s %q", d.typ, d.val)
		}
	}
	for _, a := range b.Attestations {
		if a.IOCType == "string" && strings.HasPrefix(a.Value, "eyJ") && len(a.Value) == 17 {
			t.Fatalf("deferred JWT-header fragment present in bundle (len-17 eyJ string)")
		}
	}

	// Deterministic approved-set identity: hex(sha256 of the sorted
	// fingerprint list). Must match the scanner-pipeline digest.
	sort.Strings(fps)
	digest := sha256.Sum256([]byte(strings.Join(fps, "\n")))
	const wantDigest = "696cbb5b09bba17d536e35a4d7e86d57817a3a8b36696671831ae97238fbc5b9"
	if got := hex.EncodeToString(digest[:]); got != wantDigest {
		t.Fatalf("approved-set digest %s, want %s", got, wantDigest)
	}
}

// The 2026-11-30 ARTEX flash bundle must remain byte-untouched and
// still verify after the context/expiresAt format extension
// (omitempty keeps pre-existing canonical payloads identical).
func TestARTEXFlashBundleUnchangedAfterExtension(t *testing.T) {
	data, err := os.ReadFile("data/artex-iocs.json")
	if err != nil {
		t.Fatalf("read ARTEX flash bundle: %v", err)
	}
	var b Bundle
	if err := json.Unmarshal(data, &b); err != nil {
		t.Fatal(err)
	}
	if b.Count != 15 {
		t.Fatalf("ARTEX flash bundle count changed: %d", b.Count)
	}
	if b.Context != "" {
		t.Fatalf("ARTEX flash bundle unexpectedly gained a context field")
	}
	if err := VerifyBundleSignatureWithKey(&b, mustBase64Decode(b.PublicKey.Value)); err != nil {
		t.Fatalf("ARTEX flash bundle no longer verifies: %v", err)
	}
}

// SPDX-License-Identifier: Apache-2.0
// Generates the cross-language fixture used by aegisgate-lens
// test/unit/entitlement.test.mjs: a signed attestation + the exact
// canonical payload bytes Go computes, so the JS verifier can be proven
// byte-compatible. Run with: go test ./pkg/entitlement/ -run TestGenerateLensFixture -v
// (fixture written to the path in AEGISGATE_LENS_FIXTURE_OUT, or the
// current directory).

package entitlement

import (
	"encoding/json"
	"os"
	"testing"
	"time"

	"github.com/aegisgatesecurity/aegisgate-platform/pkg/ioc"
)

func TestGenerateLensFixture(t *testing.T) {
	if os.Getenv("AEGISGATE_LENS_FIXTURE_OUT") == "" {
		t.Skip("fixture generation only runs with AEGISGATE_LENS_FIXTURE_OUT set")
	}
	kr, err := ioc.LoadKeyRing("")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 11, 26, 12, 0, 0, 0, time.UTC)
	att := &EntitlementAttestation{
		Serial:    "fixture-serial-0001",
		TenantID:  "acme-corp",
		SeatID:    "fleet",
		Tier:      "business",
		Features:  []string{"mdm", "audit_export", "policy_enforcement"},
		IssuedAt:  now,
		ExpiresAt: now.Add(168 * time.Hour),
	}
	if err := att.SignWithKeyRing(kr); err != nil {
		t.Fatal(err)
	}
	wire, err := json.Marshal(att)
	if err != nil {
		t.Fatal(err)
	}
	payload, err := att.Payload()
	if err != nil {
		t.Fatal(err)
	}
	fixture := map[string]interface{}{
		"attestation": json.RawMessage(wire),
		"payload":     string(payload),
	}
	out, err := json.MarshalIndent(fixture, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(os.Getenv("AEGISGATE_LENS_FIXTURE_OUT"), out, 0o644); err != nil {
		t.Fatal(err)
	}
	t.Logf("fixture written: %s", os.Getenv("AEGISGATE_LENS_FIXTURE_OUT"))
}

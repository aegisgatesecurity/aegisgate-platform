// SPDX-License-Identifier: Apache-2.0
// HTTP contract tests for the Lens-facing IOC + entitlement API
// (Phase 4a): GET /api/v1/ioc/latest and GET /api/v1/entitlement.

package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
	"time"

	"github.com/aegisgatesecurity/aegisgate-platform/pkg/auth"
	"github.com/aegisgatesecurity/aegisgate-platform/pkg/entitlement"
	"github.com/aegisgatesecurity/aegisgate-platform/pkg/ioc"
)

// lensTestWiring builds a minimal iocWiring (in-memory store + keyring).
func lensTestWiring(t *testing.T) *iocWiring {
	t.Helper()
	kr, err := ioc.LoadKeyRing("")
	if err != nil {
		t.Fatalf("LoadKeyRing: %v", err)
	}
	store, err := ioc.NewStore(ioc.StoreConfig{Capacity: 100})
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	// Seed: one Lens-relevant IOC, one proxy-only IOC (must be filtered).
	_, _ = store.Observe(ioc.IOC{
		Fingerprint: "aaaa1111aaaa1111aaaa1111aaaa1111aaaa1111aaaa1111aaaa1111aaaa1111",
		Type:        ioc.IOCTypeSecretLeak,
		Severity:    ioc.SeverityHigh,
		FirstSeen:   time.Now().UTC(),
		LastSeen:    time.Now().UTC(),
		Count:       3,
		Source:      "lens",
		Category:    "secret_api_key",
		Pattern:     "secret_aws_key",
		AffectsLens: true,
	})
	_, _ = store.Observe(ioc.IOC{
		Fingerprint: "bbbb2222bbbb2222bbbb2222bbbb2222bbbb2222bbbb2222bbbb2222bbbb2222",
		Type:        ioc.IOCTypePromptInjection,
		Severity:    ioc.SeverityMedium,
		FirstSeen:   time.Now().UTC(),
		LastSeen:    time.Now().UTC(),
		Count:       1,
		Source:      "proxy",
		AffectsLens: false, // proxy-only: must NOT reach Lens
	})
	return &iocWiring{Store: store, KeyRing: kr}
}

func lensTestAuth(t *testing.T) *auth.Middleware {
	t.Helper()
	return auth.NewMiddleware(&auth.Config{}) // require_auth off in tests
}

func TestLensIOC_Latest_ShapeAndFilter(t *testing.T) {
	t.Setenv("AEGISGATE_LENS_ENTITLEMENT_TENANT", "") // no entitlement minting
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

	var body lensIOCResponse
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		t.Fatalf("decode: %v (Lens contract: {iocs: [...], updated_at})", err)
	}
	if body.IOCs == nil || len(body.IOCs) != 1 {
		t.Fatalf("expected exactly 1 Lens-relevant IOC (proxy-only must be filtered), got %+v", body.IOCs)
	}
	e := body.IOCs[0]
	if e.Fingerprint != "aaaa1111aaaa1111aaaa1111aaaa1111aaaa1111aaaa1111aaaa1111aaaa1111" {
		t.Errorf("fingerprint = %q", e.Fingerprint)
	}
	if e.RuleID != "secret_aws_key" || e.Category != "secret_api_key" {
		t.Errorf("rule/category mapping wrong: %+v", e)
	}
	if body.UpdatedAt == "" {
		t.Error("updated_at required (Lens uses it as ?since= cursor)")
	}
	if body.Entitlement != nil {
		t.Error("entitlement must be absent when minting is unconfigured")
	}
}

func TestLensIOC_Latest_EntitlementRidesThePull(t *testing.T) {
	t.Setenv("AEGISGATE_LENS_ENTITLEMENT_TENANT", "acme-corp")
	t.Setenv("AEGISGATE_LENS_ENTITLEMENT_FEATURES", "mdm,audit_export")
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

	var body lensIOCResponse
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		t.Fatal(err)
	}
	if body.Entitlement == nil {
		t.Fatal("entitlement must ride the pull when minting is configured")
	}
	// Self-verifying: verify with only the embedded public key (no keyring).
	if err := body.Entitlement.Verify(); err != nil {
		t.Fatalf("pull-borne entitlement failed self-verification: %v", err)
	}
	if body.Entitlement.TenantID != "acme-corp" || body.Entitlement.Tier != "business" {
		t.Errorf("entitlement fields wrong: %+v", body.Entitlement)
	}
	if !body.Entitlement.HasFeature("mdm") || !body.Entitlement.HasFeature("audit_export") {
		t.Error("features missing from entitlement")
	}
	// 7-day TTL default per the ratified design.
	if body.Entitlement.ExpiresAt.Sub(body.Entitlement.IssuedAt) != 168*time.Hour {
		t.Errorf("TTL = %v, want 168h", body.Entitlement.ExpiresAt.Sub(body.Entitlement.IssuedAt))
	}
}

func TestLensIOC_EntitlementEndpoint(t *testing.T) {
	t.Setenv("AEGISGATE_LENS_ENTITLEMENT_TENANT", "acme-corp")
	w := lensTestWiring(t)
	mux := http.NewServeMux()
	wireLensIOC(mux, lensTestAuth(t), w)
	srv := httptest.NewServer(mux)
	defer srv.Close()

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
	if err := att.Verify(); err != nil {
		t.Fatalf("verify: %v", err)
	}
}

func TestLensIOC_EntitlementUnconfigured(t *testing.T) {
	t.Setenv("AEGISGATE_LENS_ENTITLEMENT_TENANT", "")
	w := lensTestWiring(t)
	mux := http.NewServeMux()
	wireLensIOC(mux, lensTestAuth(t), w)
	srv := httptest.NewServer(mux)
	defer srv.Close()

	resp, err := http.Get(srv.URL + "/api/v1/entitlement")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Errorf("unconfigured minting must 404, got %d", resp.StatusCode)
	}
}

func TestLensIOC_NilWiringNoPanics(t *testing.T) {
	// wireLensIOC with nil wiring must mount nothing and not panic.
	mux := http.NewServeMux()
	wireLensIOC(mux, lensTestAuth(t), nil)
	srv := httptest.NewServer(mux)
	defer srv.Close()
	resp, err := http.Get(srv.URL + "/api/v1/ioc/latest")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 404 {
		t.Errorf("unmounted route should 404, got %d", resp.StatusCode)
	}
	_ = os.Environ()
}

func TestLensIOC_Latest_SinceDelta(t *testing.T) {
	t.Setenv("AEGISGATE_LENS_ENTITLEMENT_TENANT", "")
	w := lensTestWiring(t)
	mux := http.NewServeMux()
	wireLensIOC(mux, lensTestAuth(t), w)
	srv := httptest.NewServer(mux)
	defer srv.Close()

	// since = future → nothing new.
	future := time.Now().UTC().Add(time.Hour).Format(time.RFC3339)
	resp, err := http.Get(srv.URL + "/api/v1/ioc/latest?since=" + future)
	if err != nil {
		t.Fatal(err)
	}
	var body lensIOCResponse
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if len(body.IOCs) != 0 {
		t.Errorf("future since must return zero IOCs, got %d", len(body.IOCs))
	}
	if body.IOCs == nil {
		t.Error("iocs must be [] not null (Lens checks Array.isArray)")
	}
}

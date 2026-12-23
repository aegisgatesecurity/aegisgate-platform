package main

// Regression test for the 2026-12-23 external report (CWE-306):
// unauthenticated tenant information disclosure on GET /api/v1/tenants
// and GET /api/v1/tenants/{id} (plus the sibling routes changed in the
// same commit: cluster/health, siem/status, compliance/evidence).
//
// Root cause: commit cbf206f3 (2026-11-29) mounted the tier gates by
// REPLACING authMiddleware.RequireAuth with licenseMw.RequireFeature.
// A license feature gate is not authentication. Fix: compose
// authMiddleware.RequireAuth OUTSIDE the license gate at every site.
// The dashboard mux has no global auth (tracing/cluster/headers/CSRF
// only), so the per-route RequireAuth is the ONLY authentication.
//
// This test pins the composition at the wiring source: if any of these
// routes is ever registered without authMiddleware.RequireAuth as the
// outermost wrapper, the build fails here — the v0.15.x wiring-regression
// discipline applied to platform route registration.

import (
	"os"
	"strings"
	"testing"
)

func TestAuthComposedOutsideLicenseGates(t *testing.T) {
	src, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatalf("read main.go: %v", err)
	}
	s := string(src)
	for _, route := range []string{
		`dashMux.Handle("/api/v1/tenants", authMiddleware.RequireAuth(licenseMw.RequireFeature(tier.FeatureMultiTenant)(func`,
		`dashMux.Handle("/api/v1/tenants/", authMiddleware.RequireAuth(licenseMw.RequireFeature(tier.FeatureMultiTenant)(func`,
		`dashMux.HandleFunc("/api/v1/cluster/health", authMiddleware.RequireAuth(licenseMw.RequireFeature(tier.FeatureClustering)(func`,
		`dashMux.HandleFunc("/api/v1/siem/status", authMiddleware.RequireAuth(licenseMw.RequireFeature(tier.FeatureSIEM)(func`,
		`dashMux.Handle("/api/v1/compliance/evidence", authMiddleware.RequireAuth(licenseMw.RequireFeature(tier.FeatureEvidence)(func`,
	} {
		if !strings.Contains(s, route) {
			t.Errorf("route not auth-composed (RequireAuth must be outermost): %s", route)
		}
	}
	// And the inverse: none of these routes may be registered with the
	// license gate alone (the exact regression shape from cbf206f3).
	for _, bare := range []string{
		`dashMux.Handle("/api/v1/tenants", licenseMw.`,
		`dashMux.Handle("/api/v1/tenants/", licenseMw.`,
		`dashMux.HandleFunc("/api/v1/cluster/health", licenseMw.`,
		`dashMux.HandleFunc("/api/v1/siem/status", licenseMw.`,
		`dashMux.Handle("/api/v1/compliance/evidence", licenseMw.`,
	} {
		if strings.Contains(s, bare) {
			t.Errorf("route registered with license gate but NO auth wrapper (CWE-306 regression): %s", bare)
		}
	}
}

func TestEmbeddedMCPSecureDefaults(t *testing.T) {
	// GHSA-4cxw-q46q-c9xh pins: loopback bind default, fail-closed file
	// tools, and no host-published MCP port in the shipped compose file.
	src, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatalf("read main.go: %v", err)
	}
	s := string(src)
	if !strings.Contains(s, `mcpBind       = flag.String("mcp-bind", "127.0.0.1"`) {
		t.Error("embedded MCP must default to loopback bind (mcp-bind 127.0.0.1)")
	}
	if !strings.Contains(s, `mcpserver.SetFileAllowedDirs(embeddedFileAllowedDirs)`) {
		t.Error("file tools allowlist must be wired from the flag before RegisterBuiltInTools")
	}
	tools, err := os.ReadFile("../../pkg/mcpserver/tools.go")
	if err != nil {
		t.Fatalf("read tools.go: %v", err)
	}
	if !strings.Contains(string(tools), `toolexecutor.NewFileTools(fileAllowedDirs, 10*1024*1024)`) {
		t.Error("file tools must use the configured allowlist, not nil")
	}
	compose, err := os.ReadFile("../../docker-compose.yml")
	if err != nil {
		t.Fatalf("read docker-compose.yml: %v", err)
	}
	if strings.Contains(string(compose), "8081:8081") {
		t.Error("shipped compose must not publish the MCP port to the host")
	}
}

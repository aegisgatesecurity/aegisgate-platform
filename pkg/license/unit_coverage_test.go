// SPDX-License-Identifier: Apache-2.0
// AegisGate Platform — License unit coverage lift tests (round 2)
//
// Targets the remaining non-database branches:
//   - parsePublicKeyFromPEM: non-P-256 curve rejection
//   - Validate: perpetual license (zero ExpiresAt is never expired)
//   - RequireLicense: no key provided falls back to Community tier
//   - resolveTierFromContext: invalid stored key falls back to Community

package license

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/aegisgatesecurity/aegisgate-platform/pkg/tier"
)

// --------------------------------------------------------------------
// parsePublicKeyFromPEM: curve enforcement
// --------------------------------------------------------------------

func TestCoverage_ParsePublicKeyFromPEM_RejectsP384(t *testing.T) {
	t.Parallel()
	priv, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatalf("P-384 keygen: %v", err)
	}
	der, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		t.Fatalf("MarshalPKIXPublicKey: %v", err)
	}
	pemData := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))

	if _, err := parsePublicKeyFromPEM(pemData); err == nil {
		t.Fatal("parsePublicKeyFromPEM must reject a P-384 key")
	} else {
		want := "unsupported curve: expected P-256, got P-384"
		if err.Error() != want {
			t.Errorf("error = %q, want %q", err.Error(), want)
		}
	}
}

func TestCoverage_ParsePublicKeyFromPEM_RejectsGarbage(t *testing.T) {
	t.Parallel()
	if _, err := parsePublicKeyFromPEM("not a pem at all"); err == nil {
		t.Error("parsePublicKeyFromPEM must reject non-PEM input")
	}
}

// --------------------------------------------------------------------
// Validate: perpetual license (zero ExpiresAt)
// --------------------------------------------------------------------

func TestCoverage_ValidatePerpetualLicenseNeverExpires(t *testing.T) {
	t.Parallel()
	mgr, priv := newTestManager(t)

	now := time.Now().UTC()
	payload := LicensePayload{
		LicenseID: "cov-perpetual",
		Tier:      "professional",
		Customer:  "cov-customer",
		IssuedAt:  now,
		// ExpiresAt left zero: perpetual license.
		Features:   []string{"postgresql"},
		MaxServers: 2,
		MaxUsers:   5,
	}
	key := signLicense(t, payload, priv)

	res := mgr.Validate(key)
	if !res.Valid {
		t.Fatalf("perpetual license should validate, got error: %v", res.Error)
	}
	if res.Tier != tier.TierProfessional {
		t.Errorf("Tier = %s, want professional", res.Tier.DisplayName())
	}
	if res.Expired {
		t.Error("a perpetual license (zero ExpiresAt) must never report expired")
	}
	if res.GracePeriod {
		t.Error("perpetual license must not be in grace period")
	}
}

// --------------------------------------------------------------------
// RequireLicense: no key anywhere falls back to Community
// --------------------------------------------------------------------

func TestCoverage_RequireLicense_NoKeyFallsBackToCommunity(t *testing.T) {
	t.Parallel()
	mgr, _ := NewManager()
	mgr.SetLicenseKey("") // no key configured
	lm := NewLicenseMiddleware(mgr)

	called := false
	handler := lm.RequireLicense(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
		// The request must have been admitted at Community tier.
		ctxTier := resolveTierFromContext(r.Context(), mgr)
		if ctxTier != tier.TierCommunity {
			t.Errorf("context tier = %s, want community", ctxTier.DisplayName())
		}
		w.WriteHeader(http.StatusOK)
	}))

	req := httptest.NewRequest(http.MethodGet, "/cov", nil) // no license header
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Errorf("status = %d, want 200 (keyless request is a valid Community user)", rec.Code)
	}
	if !called {
		t.Error("handler must be invoked for keyless Community request")
	}
}

// --------------------------------------------------------------------
// resolveTierFromContext: invalid stored key falls back to Community
// --------------------------------------------------------------------

func TestCoverage_ResolveTierFromContext_InvalidStoredKeyFallsToCommunity(t *testing.T) {
	t.Parallel()
	mgr, _ := NewManager()
	mgr.SetLicenseKey("cov-not-a-real-license")
	if key := mgr.GetLicenseKey(); key == "" {
		t.Fatal("precondition: manager should hold the bogus key")
	}

	got := resolveTierFromContext(context.Background(), mgr)
	if got != tier.TierCommunity {
		t.Errorf("resolveTierFromContext with invalid stored key = %s, want community", got.DisplayName())
	}
}

package audit

import (
	"errors"
	"testing"

	"github.com/aegisgatesecurity/aegisgate-platform/pkg/tier"
)

// TestGatedSIEMDispatcher — the SIEM seam's wiring test (the enterprise-
// wiring spec, seam 2). The gated constructor enforces the license tier
// BEFORE any dispatcher construction: a tier without FeatureSIEM gets the
// uniform gated refusal; an entitled tier delegates to the build's
// dispatcher (in the public build that delegate is the community stub, so
// an entitled tier on a public build still gets the honest build-refusal —
// a DIFFERENT error, so operators can tell license-gating from build-
// gating apart). FeatureSIEM gates at Professional (tier.go's table).
//
// The private tree adopts this constructor at its construction site (one
// line) via the PLATFORM DEPS RULE — the gate is public, auditable code;
// the implementations stay private. One binary, license-gated.
func TestGatedSIEMDispatcherRefusesUnentitled(t *testing.T) {
	for _, tc := range []struct {
		name string
		tier tier.Tier
	}{
		{"community", tier.TierCommunity},
		{"developer", tier.TierDeveloper},
	} {
		_, err := NewGatedSIEMDispatcher(SIEMDispatcherConfig{}, tc.tier)
		if err == nil {
			t.Fatalf("%s tier: expected gate refusal, got dispatcher", tc.name)
		}
		if !errors.Is(err, ErrSIEMNotEntitled) {
			t.Errorf("%s tier: err = %v, want ErrSIEMNotEntitled (the license gate, not the build stub)", tc.name, err)
		}
	}
}

func TestGatedSIEMDispatcherEntitledDelegatesToBuild(t *testing.T) {
	// Professional and above carry FeatureSIEM (tier.go's table). On the
	// PUBLIC build the delegate is the community stub — the entitled-tier
	// caller gets ErrSIEMEnterpriseOnly (build refusal), which is distinct
	// from ErrSIEMNotEntitled (license refusal). The private build's
	// delegate is the real dispatcher; the gate is identical in both.
	for _, tc := range []struct {
		name string
		tier tier.Tier
	}{
		{"professional", tier.TierProfessional},
		{"enterprise", tier.TierEnterprise},
	} {
		_, err := NewGatedSIEMDispatcher(SIEMDispatcherConfig{}, tc.tier)
		if err == nil {
			t.Fatalf("%s tier on public build: expected the stub's build-refusal, got a dispatcher", tc.name)
		}
		if !errors.Is(err, ErrSIEMEnterpriseOnly) {
			t.Errorf("%s tier: err = %v, want ErrSIEMEnterpriseOnly (the build stub — entitled license, public build)", tc.name, err)
		}
	}
}

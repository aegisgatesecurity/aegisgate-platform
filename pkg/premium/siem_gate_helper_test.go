package premium

import (
	"context"
	"errors"
	"testing"

	"github.com/aegisgatesecurity/aegisgate-platform/pkg/audit"
	"github.com/aegisgatesecurity/aegisgate-platform/pkg/tier"
)

// TestNewSIEMDispatcherForTier — the gated factory helper's contract
// (enterprise-wiring seam 2, public half). The license gate runs BEFORE the
// registry lookup; an unregistered factory (community build) is the honest
// build-refusal; a registered factory (enterprise binary linking the private
// registration init) serves entitled tiers.
func TestNewSIEMDispatcherForTierRefusesUnentitled(t *testing.T) {
	for _, tc := range []struct {
		name string
		tr   tier.Tier
	}{
		{"community", tier.TierCommunity},
		{"developer", tier.TierDeveloper},
	} {
		_, err := NewSIEMDispatcherForTier(SIEMDispatcherConfig{}, tc.tr)
		if !errors.Is(err, audit.ErrSIEMNotEntitled) {
			t.Errorf("%s tier: err = %v, want ErrSIEMNotEntitled", tc.name, err)
		}
	}
}

func TestNewSIEMDispatcherForTierEntitledWithoutFactory(t *testing.T) {
	// In the community build no factory registers — the entitled tier gets
	// the honest build-refusal, distinct from the license refusal.
	for _, tc := range []struct {
		name string
		tr   tier.Tier
	}{
		{"professional", tier.TierProfessional},
		{"enterprise", tier.TierEnterprise},
	} {
		_, err := NewSIEMDispatcherForTier(SIEMDispatcherConfig{}, tc.tr)
		if !errors.Is(err, ErrEnterpriseOnly) {
			t.Errorf("%s tier (no factory): err = %v, want ErrEnterpriseOnly (the build refusal)", tc.name, err)
		}
	}
}

func TestNewSIEMDispatcherForTierEntitledWithFactory(t *testing.T) {
	// The enterprise binary's shape: the private init() registered a real
	// factory; the entitled tier reaches it through the gate.
	restored := SIEMDispatcherFactoryInstance()
	defer RegisterSIEMDispatcherFactory(restored)
	RegisterSIEMDispatcherFactory(stubFactory{})
	_, err := NewSIEMDispatcherForTier(SIEMDispatcherConfig{}, tier.TierProfessional)
	if err != nil {
		t.Errorf("entitled + registered factory: err = %v, want nil (the real dispatcher shape)", err)
	}
}

type stubFactory struct{}

func (stubFactory) New(SIEMDispatcherConfig) (SIEMDispatcher, error) { return stubDispatcher{}, nil }

type stubDispatcher struct{}

func (stubDispatcher) Run(context.Context)        {}
func (stubDispatcher) Stop()                      {}
func (stubDispatcher) Stats() SIEMDispatcherStats { return SIEMDispatcherStats{} }

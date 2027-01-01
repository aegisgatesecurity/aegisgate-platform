package premium

import (
	"context"
	"errors"
	"net/http"
	"testing"

	"github.com/aegisgatesecurity/aegisgate-platform/pkg/tier"
)

// TestNewTrustManagerForTier — seam 3's gate contract. FeatureTrustPillar
// (Professional and above per pkg/tier's table) is enforced BEFORE the
// provider registry; the community build's noop provider is the honest
// build-refusal; the private registration's real provider serves entitled
// tiers.
func TestNewTrustManagerForTierRefusesUnentitled(t *testing.T) {
	for _, tc := range []struct {
		name string
		tr   tier.Tier
	}{
		{"community", tier.TierCommunity},
		{"developer", tier.TierDeveloper},
	} {
		_, err := NewTrustManagerForTier(nil, tc.tr)
		if !errors.Is(err, ErrTrustNotEntitled) {
			t.Errorf("%s tier: err = %v, want ErrTrustNotEntitled", tc.name, err)
		}
	}
}

func TestNewTrustManagerForTierEntitledNoopProvider(t *testing.T) {
	for _, tc := range []struct {
		name string
		tr   tier.Tier
	}{
		{"professional", tier.TierProfessional},
		{"enterprise", tier.TierEnterprise},
	} {
		_, err := NewTrustManagerForTier(nil, tc.tr)
		if !errors.Is(err, ErrEnterpriseOnly) {
			t.Errorf("%s tier (noop provider): err = %v, want ErrEnterpriseOnly (the build refusal)", tc.name, err)
		}
	}
}

func TestNewTrustManagerForTierEntitledRealProvider(t *testing.T) {
	restoredP := TrustProviderInstance()
	defer RegisterTrustProvider(restoredP)
	RegisterTrustProvider(stubTrustProvider{})
	mgr, err := NewTrustManagerForTier(nil, tier.TierProfessional)
	if err != nil {
		t.Fatalf("entitled + registered provider: err = %v, want nil", err)
	}
	if _, err := mgr.StartSession(context.Background(), "agent-1"); err != nil {
		t.Errorf("manager not live: StartSession err = %v", err)
	}
}

// TestWireTrustPortalForTier — seam 4's mount contract: the FOSS /trust
// page serves unentitled tiers and the community build; a registered
// non-noop portal handler (the private registration) replaces it for
// entitled tiers.
func TestWireTrustPortalForTierUnentitledGetsFallback(t *testing.T) {
	mux := http.NewServeMux()
	called := false
	WireTrustPortalForTier(mux, tier.TierCommunity, func(*http.ServeMux) { called = true })
	if !called {
		t.Error("community tier: fallback (FOSS portal) not wired")
	}
}

func TestWireTrustPortalForTierEntitledNoopGetsFallback(t *testing.T) {
	// Entitled tier on the community build: the registry holds the noop,
	// which IS the community behavior — the fallback still wires.
	mux := http.NewServeMux()
	called := false
	WireTrustPortalForTier(mux, tier.TierEnterprise, func(*http.ServeMux) { called = true })
	if !called {
		t.Error("entitled tier + noop handler: fallback not wired (noop is the community shape)")
	}
}

func TestWireTrustPortalForTierEntitledRegisteredHandler(t *testing.T) {
	restoredH := TrustPortalHandlerInstance()
	defer RegisterTrustPortalHandler(restoredH)
	RegisterTrustPortalHandler(stubPortalHandler{wired: true})
	mux := http.NewServeMux()
	called := false
	WireTrustPortalForTier(mux, tier.TierProfessional, func(*http.ServeMux) { called = true })
	if called {
		t.Error("entitled + registered handler: fallback wired — the real portal should have taken the mount")
	}
}

type stubTrustProvider struct{}

func (stubTrustProvider) NewManager(interface{}) (TrustManager, error) {
	return liveStubManager{}, nil
}

type stubPortalHandler struct{ wired bool }

func (h stubPortalHandler) Wire(*http.ServeMux) {}

// liveStubManager is a working TrustManager — the test must see the gate
// pass a LIVE manager through, not the noop.
type liveStubManager struct{}

func (liveStubManager) StartSession(context.Context, string) (TrustSession, error) { return nil, nil }
func (liveStubManager) GetSession(string) (TrustSession, error)                    { return nil, nil }
func (liveStubManager) RecordEvent(context.Context, string, string, map[string]interface{}) error {
	return nil
}
func (liveStubManager) AgentScore(string) (float64, error) { return 1.0, nil }
func (liveStubManager) Close() error                       { return nil }

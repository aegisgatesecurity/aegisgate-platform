// SPDX-License-Identifier: Apache-2.0
// ============================================================================
// Trust gated helpers — the enterprise-wiring spec's seams 3 & 4
// (2027-01-01). FeatureTrustPillar (Professional and above, per pkg/tier's
// table) is enforced BEFORE the provider registry, mirroring the SIEM
// gate's contract: license refusal and build refusal are distinct errors,
// nothing is silent, and the enforcement is this public file — identical in
// every build. The private tree only ever supplies the implementations
// (its registration init); it never owns the gate.
// ============================================================================

package premium

import (
	"net/http"

	"github.com/aegisgatesecurity/aegisgate-platform/pkg/tier"
)

// ErrTrustNotEntitled is returned when the active license tier does not
// carry FeatureTrustPillar. The license gate — uniform gated-response
// class, never a silent no-op.
var ErrTrustNotEntitled = errTrustNotEntitled{}

type errTrustNotEntitled struct{}

func (errTrustNotEntitled) Error() string {
	return "trust framework not included in the active license tier (FeatureTrustPillar: Professional and above; upgrade or set the license tier to enable the Trust Framework)"
}

// NewTrustManagerForTier enforces the license tier against FeatureTrustPillar
// and then delegates to the registered provider. Error contract:
//   - ErrTrustNotEntitled — the license gate (tier lacks FeatureTrustPillar)
//   - ErrEnterpriseOnly — the build gate (entitled tier, no real provider
//     registered — the community build's noop)
func NewTrustManagerForTier(cfg interface{}, activeTier tier.Tier) (TrustManager, error) {
	if !tier.HasFeature(activeTier, tier.FeatureTrustPillar) {
		return nil, ErrTrustNotEntitled
	}
	return trustProvider.NewManager(cfg)
}

// WireTrustPortalForTier mounts the trust portal: an entitled tier with a
// registered non-noop portal handler (the private registration's real
// portal) gets that handler's routes; everything else — unentitled tiers,
// and the community build's noop default — gets the caller's fallback
// (the FOSS /trust page). The FOSS page is never displaced by build
// assumptions, only by a real, entitled registrant.
func WireTrustPortalForTier(mux *http.ServeMux, activeTier tier.Tier, fallback func(*http.ServeMux)) {
	if tier.HasFeature(activeTier, tier.FeatureTrustPillar) {
		if _, isNoop := trustPortalHandler.(noopTrustPortalHandler); !isNoop {
			trustPortalHandler.Wire(mux)
			return
		}
		// noop default (community build): the FOSS portal below is the
		// correct behavior, not a degradation.
	}
	fallback(mux)
}

// SPDX-License-Identifier: Apache-2.0
// ============================================================================
// SIEM gated factory helper — the enterprise-wiring spec's seam 2, the
// public half's runtime port. The license gate runs BEFORE the registry
// lookup; the registry holds the community no-op (ErrEnterpriseOnly) in
// the public build and the private registration init's real factory in
// the shipping binary. Enforcement is this public file — identical in
// every build; the private tree only ever supplies the implementation.
// ============================================================================

package premium

import (
	"github.com/aegisgatesecurity/aegisgate-platform/pkg/audit"
	"github.com/aegisgatesecurity/aegisgate-platform/pkg/tier"
)

// NewSIEMDispatcherForTier enforces the active license tier against
// FeatureSIEM (Professional and above, per pkg/tier's table) and then
// delegates to the registered factory. Error contract:
//   - audit.ErrSIEMNotEntitled — the license gate (tier lacks FeatureSIEM)
//   - ErrEnterpriseOnly — the build gate (entitled tier, no factory
//     registered — the community build)
//
// Callers handle both as the uniform gated response, never a silent no-op.
func NewSIEMDispatcherForTier(cfg SIEMDispatcherConfig, activeTier tier.Tier) (SIEMDispatcher, error) {
	if !tier.HasFeature(activeTier, tier.FeatureSIEM) {
		return nil, audit.ErrSIEMNotEntitled
	}
	return siemDispatcherFactory.New(cfg)
}

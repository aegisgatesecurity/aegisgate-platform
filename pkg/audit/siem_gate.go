// SPDX-License-Identifier: Apache-2.0
// ============================================================================
// SIEM license gate — the enterprise-wiring spec's seam 2 (2027-01-01).
//
// The buyer-facing claim: SIEM integration is a licensed feature
// (FeatureSIEM — Professional tier per pkg/tier's table), enforced by the
// license at RUNTIME, in every build, in both trees. This gate is public,
// auditable code; the dispatcher IMPLEMENTATIONS stay where they are
// (community stub in the public tree's siem_dispatcher_community.go; the
// real platforms in the private tree). The private tree adopts this
// constructor at its construction site via the PLATFORM DEPS RULE — the
// enforcement cannot drift between trees because it is the same file.
//
// Error contract (deliberately two distinct errors, so operators can tell
// license-gating from build-gating apart):
//   - ErrSIEMNotEntitled  — the LICENSE gate: the active tier lacks
//     FeatureSIEM. Identical in every build.
//   - ErrSIEMEnterpriseOnly — the BUILD gate: the tier is entitled but
//     this build carries no SIEM implementation (the public stub). In the
//     private tree's build, the same entitled-tier call reaches the real
//     dispatcher.
// ============================================================================

package audit

import "github.com/aegisgatesecurity/aegisgate-platform/pkg/tier"

// ErrSIEMNotEntitled is returned when the active license tier does not
// carry FeatureSIEM. This is the license gate — the uniform gated-response
// class, never a silent no-op.
var ErrSIEMNotEntitled = errSIEMNotEntitled{}

type errSIEMNotEntitled struct{}

func (errSIEMNotEntitled) Error() string {
	return "siem integration not included in the active license tier (FeatureSIEM: Professional and above; upgrade or set the license tier to enable SIEM forwarding)"
}

// NewGatedSIEMDispatcher enforces the license tier BEFORE any dispatcher
// construction. Entitled tiers delegate to the build's NewSIEMDispatcher
// (stub in the public build, the real platforms in the private build).
// The private tree's construction site calls THIS constructor — one line —
// which is the entire private port.
func NewGatedSIEMDispatcher(cfg SIEMDispatcherConfig, activeTier tier.Tier) (*SIEMDispatcher, error) {
	if !tier.HasFeature(activeTier, tier.FeatureSIEM) {
		return nil, ErrSIEMNotEntitled
	}
	return NewSIEMDispatcher(cfg)
}

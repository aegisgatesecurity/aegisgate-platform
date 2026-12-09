// SPDX-License-Identifier: Apache-2.0
// SunsetPolicy: the approved G2 classical-acceptance policy.
// Classical signatures remain acceptable only for artifacts
// ISSUED before a configurable cutoff - issuance-date-keyed, not
// verification-date-keyed, so grandfathered artifacts (e.g.
// license v1) verify until their natural expiry while no NEW
// classical-only artifact can be minted after the cutoff.

package pqcsign

import "time"

// SunsetPolicy governs whether a classical-only envelope may still
// verify. The zero value accepts NO classical-only envelopes
// (fail-closed default): operators enabling a transition window
// set ClassicalCutoff explicitly, and the natural end state is to
// leave the zero value in place.
type SunsetPolicy struct {
	// ClassicalCutoff is the last issuance date for which a
	// classical-only envelope is accepted. Envelopes issued at
	// or before the cutoff verify classically (grandfathered);
	// envelopes issued after it MUST carry a valid PQ signature.
	ClassicalCutoff time.Time
}

// ClassicalAcceptable reports whether an artifact issued at
// issuedAt may verify on its classical signature alone.
func (p *SunsetPolicy) ClassicalAcceptable(issuedAt time.Time) bool {
	if p == nil {
		return false
	}
	// Zero cutoff = no window configured = reject. The
	// inclusive comparison ("issued at or before") is what makes
	// a declared cutoff date a valid final issuance date.
	return !p.ClassicalCutoff.IsZero() && !issuedAt.After(p.ClassicalCutoff)
}

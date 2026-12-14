// SPDX-License-Identifier: Apache-2.0
//
// Soak telemetry items 2 + 3 (2026-12-14): per-event detection granularity
// and multiturn chain metadata for security.block audit events.
//
// The legacy OnSecurityBlock callback carried only (reason, client, path,
// detail) — four strings. The 14-day soak's offline analysis needs the
// SPECIFIC matched pattern IDs, the detection score, WHICH evasion variant
// the detection fired on (despaced/l33t/homoglyph/...), and for multiturn
// blocks the stable session key and the turn position at detection.
// SecurityBlockEvent is the extended enforcement-event payload; wired via
// Options.OnSecurityBlockEx it feeds the compliance audit data JSON with
// additive, backward-compatible extra fields (signatures, score,
// source_variant, session_key, chain_position) — no existing field is
// removed or renamed.

package proxy

// SecurityBlockEvent carries the full enforcement context of one security
// block to the audit pipeline (OnSecurityBlockEx). All fields except
// Reason are optional metadata: zero values mean "not available for this
// block family" and are omitted from the audit data by the wiring.
type SecurityBlockEvent struct {
	// Reason is the block-reason taxonomy value (metrics.Reason*).
	Reason string
	// Client is the request's RemoteAddr (set by the proxy from req).
	Client string
	// Path is the request path (set by the proxy from req).
	Path string
	// Detail is the free-form block detail string (legacy surface).
	Detail string

	// Signatures lists the specific matched pattern IDs when the
	// detector result carries them (e.g. detector pattern names,
	// scanner violation names, ATLAS technique IDs, matched attack
	// chain IDs). Empty = family-level only.
	Signatures []string

	// Score is the detection score where one exists (detector match
	// confidence, multiturn cumulative score). HasScore=false means
	// this block family has no scalar score.
	Score    float64
	HasScore bool

	// SourceVariant is the normalization variant the detection fired on
	// ("original", "despaced", "l33t", "homoglyph", ...) when the block
	// came via the evasion pipeline (NormalizeAllVariants). Empty = not
	// variant-attributed.
	SourceVariant string

	// SessionKey is the stable per-conversation/client key for
	// multiturn chain blocks (the proxy's conversation identity).
	SessionKey string

	// ChainPosition is the turn index at detection for multiturn
	// blocks (0 = single-turn / not applicable).
	ChainPosition int
}

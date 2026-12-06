// SPDX-License-Identifier: Apache-2.0
// ========================================================================
// AegisGate Security Platform - Egress Destination Policy
// ========================================================================
//
// Policy engine for outbound destinations and content.
//
// EgressPolicy holds deny/allow hostname lists (allow overrides deny, exact
// and suffix matching) plus content rules. EgressChecker evaluates tool calls
// in two dimensions: CheckDestination against the deny list (including raw-IP
// checks and ARTEX infrastructure IOCs registered dynamically), and
// CheckContent for exfiltration patterns such as large base64 blobs and DNS
// tunneling. Check applies both; Stats exposes checker metrics.
//
// =========================================================================

package egress

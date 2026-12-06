// SPDX-License-Identifier: Apache-2.0
// ========================================================================
// AegisGate Security Platform - Canary/Tripwire Token System
// ========================================================================
//
// Realistic fake secrets planted as exfiltration tripwires.
//
// Generation (generate.go) creates fake credentials (AWS keys, GitHub tokens,
// kubeconfigs, private keys, JWTs, env vars) that pass casual inspection and
// embed a unique 32-char crypto/rand hex token. The Registry tracks planted
// canaries; Detect scans content by exact string match — deterministic, no
// ML, no scoring: a canary match means the secret was accessed and is being
// exfiltrated, so it triggers a near-zero-false-positive block-and-alert.
//
// =========================================================================

package canary

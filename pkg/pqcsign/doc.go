// SPDX-License-Identifier: Apache-2.0
// =========================================================================
// AegisGate Platform - PQC Signature Rotation (Phase 0)
// =========================================================================
//
// Package pqcsign implements the shared versioned dual-signature
// envelope format and verification policy that the PQC signature
// rotation (design doc .workingdirectory/pqc-signature-rotation-design.md,
// Phase 0, founder-approved gates G1/G2 2026-12-09) builds on for
// surfaces 1-4 and 6 (licenses, evidence reports, MCP auth, Rampart
// CA, Lens attestations).
//
// Envelope format
// ===============
//
// An Envelope is a versioned JSON object carrying a canonical
// SHA-256 hash of the payload, the issuance time (used for
// classical-sunset evaluation), an optional expiry, and a LIST of
// signatures (not parallel fields):
//
//	{
//	  "v": 2,
//	  "payloadHash": "<hex sha256 of payload bytes>",
//	  "iat": "2026-12-09T12:00:00Z",
//	  "exp": "2036-12-09T12:00:00Z",
//	  "sigs": [
//	    {"alg": "ECDSA-P256", "keyId": "...", "value": "<base64>", "ts": "..."},
//	    {"alg": "ML-DSA-65", "keyId": "...", "value": "<base64>", "ts": "..."}
//	  ]
//	}
//
// Each signature signs the deterministic JSON serialization of the
// core fields (version, payloadHash, iat, exp) - Go struct field
// order makes json.Marshal deterministic, so every implementation
// (including future non-Go verifiers) reproduces identical signed
// bytes.
//
// Algorithm extensibility (design doc §2 recommendation)
// ======================
//
// The "alg" field is a registry key, not a closed enum. ECDSA-P256,
// ML-DSA-65 and ML-DSA-87 are registered at init; a future hedge
// (SLH-DSA, Falcon) is a RegisterAlgorithm call plus a config
// choice, never a format break.
//
// Verification semantics (approved G2 policy)
// =======================
//
// Verification is fail-closed:
//
//   - payloadHash must match the SHA-256 of the presented payload;
//   - every signature must reference a keyId present in the
//     verifier's KeySet (unknown keyId = rejection, never skip);
//   - the signature's alg must match the keyset entry's alg;
//   - expiry, when present, is evaluated against the caller's clock;
//   - an envelope carrying at least one VALID post-quantum
//     signature verifies from day one;
//   - an envelope carrying only classical signatures verifies ONLY
//     if it was ISSUED before the SunsetPolicy classical cutoff
//     (issuance-date-keyed, so old-but-valid artifacts keep working
//     while nobody can mint new classical-only artifacts);
//   - the zero-value SunsetPolicy accepts NO classical-only
//     envelopes (safest default; operators set the cutoff
//     explicitly during a migration window).
package pqcsign

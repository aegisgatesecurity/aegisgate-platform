# AegisGate Platform Release Notes

**Current Release**: v5.2.2 (2026-11-23)
**Status**: General Availability (GA)

> **2026-11-23 — ML Detection Withdrawn.** All neural ML detection (CharCNN-BiLSTM, DeBERTa, RoBERTa, meta-classifiers) is hard-disabled and the model files have been removed from this repository. All prior ML detection-rate claims are void. Deterministic regex/pattern detection is unaffected. See [docs/ML-WITHDRAWN.md](docs/ML-WITHDRAWN.md).

For full release history, see [CHANGELOG.md](CHANGELOG.md).

## v5.2.2 — ML Withdrawn (2026-11-23)

All ML model files removed; neural detection hard-disabled at startup. All prior ML detection-rate and false-positive-rate claims are void. Deterministic detection layers (regex, detector adapter, NFKC normalization, evasion heuristics) are unaffected. See [docs/ML-WITHDRAWN.md](docs/ML-WITHDRAWN.md).

## v5.2.1 — Gap-Closure Patterns (2026-11-11)

Adds 3 gap-closure detection patterns (instruction inventory, C2 beaconing, admin-PIN extraction), improved drug/weapons regex, and performance work on the (now withdrawn) ML path.

## v5.2.0 — Detector Adapter (2026-11-10)

Adds the detector adapter layer (517 patterns from AegisGate Scanner), expands the red-team corpus, and resolves code scanning alerts. Total detection coverage: 303 canonical + 517 adapter = 820.

## v5.1.0 — NFKC Normalization, ATLAS L2 Patterns (2026-11-07)

NFKC Unicode normalization with regional-indicator mapping, 6 MITRE ATLAS L2 compliance patterns, and detector robustness fixes. (This release also shipped the v22b model, whose claims are now void — see above.)

## v5.0.0 — Agent Inventory & Lifecycle Management (2026-10-25)

Adds agent inventory and lifecycle management capabilities.

## v4.3.3 — SSRF Remediation (HIGH-2) (2026-08-29)

Remediates the final HIGH finding from the adversarial security audit: SSRF via MCP `http_request` tool. Multi-layer SSRF defense with URL validation and custom HTTP transport dialer for DNS rebinding prevention. 60+ test cases covering all attack vectors.

All 13 adversarial audit findings (1 CRITICAL, 3 HIGH, 5 MEDIUM, 4 LOW) are now resolved.

## v4.3.2 — Security Audit Remediation

Resolves all 28 findings from the comprehensive 5-phase security audit. SAML signature validation, A2A replay protection, RLS enforcement for all stores, path traversal fix, health info disclosure, IOC rate limiting, JWT key validation, and more.

## v4.0.0 — Six-Pillar Architecture (2026-08-04)

Major release: six-pillar architecture (HTTP API, MCP, A2A, ACP, RESPONSE, Trust Framework), 31 compliance frameworks, 12 SIEM + 4 SOAR integrations, web UI, air-gapped deployment. (Originally shipped with ONNX-based ML threat detection; ML was withdrawn in v5.2.2.)

## Archived Versions

All versions prior to v5.2.2 remain available; see [SECURITY.md](SECURITY.md) for the supported versions policy. Note that all ML-related figures in archived release notes are void as of 2026-11-23.

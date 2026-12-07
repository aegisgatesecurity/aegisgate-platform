# AegisGate Platform Release Notes

**Current Release**: v6.1.0 (2026-12-07)
**Status**: General Availability (GA)

> **2026-12-05 — v6.0.0: Product Consolidation & Adversarial Hardening.** The AegisGate product family is consolidated into the Platform as a single air-gap-safe product. The withdrawn neural ML layer is fully quarantined behind a build tag. A statistical behavioral baseline joins the enforcement stack in monitor-only mode. The ARTEX detection family is founder-adjudicated with seven signatures promoted to blocking tier — zero benign false positives across the 160-row adjudicated corpus.

For full release history, see [CHANGELOG.md](CHANGELOG.md).

## v6.1.0 — Distroless Runtime (2026-12-07)

**Runtime base image moved from `debian:bookworm-slim` to `gcr.io/distroless/static-debian12:nonroot`.** The shipped binary is CGO_ENABLED=0 static Go and links none of the base image's libraries; the distroless runtime carries no shell, no package manager, no tools, and runs as non-root (UID 65532). All 30 open code-scanning alerts (glibc, openssl, libseccomp, PAM, libstdc++, xz advisories) are resolved without a single formal accept, and the SBOM delta is verified: zero system-library components in the shipped image.

**DEPLOYMENT NOTE:** the in-image HEALTHCHECK is removed (distroless ships no wget). Health probing is owned by the orchestrator: use k8s liveness/readiness probes against the proxy port or `docker run --health-cmd` from the host. The dashboard remains loopback-only by design (unchanged hardening).

## v6.0.0 — Product Consolidation, Behavioral Baseline, Adversarial Hardening (2026-12-05)

**Adversarial hardening** (13 defects fixed): `/metrics` moved to a dedicated loopback-only listener; incident-engine concurrency fixes; behavioral-detector NaN guards and bounded baselines; MCP audit API hardening; encrypted-audit crash recovery; health-check and latency-gate fixes.

**ARTEX detection campaign** (closed 2026-12-01): six B-set signatures plus `report_frame` promoted to blocking tier, wired into both engine paths; `artex_tool_reference` demoted after a parity-gate violation; multilingual benign family added under blind adjudication. **Result: 7 blocking-tier signatures, 160-row founder-adjudicated corpus, zero benign false positives across all 11 signatures.**

**Coverage floor**: CI-gated 90% (target 95%+), real assertion-based coverage with negative tests.

**Breaking**: `AEGISGATE_ML_*` environment variables and ML config fields are removed; `/metrics` port changed (see CHANGELOG for migration notes).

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

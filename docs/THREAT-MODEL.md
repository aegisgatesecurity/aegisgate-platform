> **⚠ WITHDRAWN 2026-11-23 — ML detection is disabled.** Every detection-rate/accuracy claim in this document was measured against a training corpus whose attack-side labels failed audit (~71% flip rate). Those numbers are void. Deterministic (non-ML) content stands. See docs/ML-WITHDRAWN.md.

# AegisGate Platform v4.7.0 — Threat Model

**Status:** v4.7.0 (all findings triaged; 53 mitigated, 3 residual, 2 accepted, 1 open)  
**Date:** 2026-10-19  
**Audience:** Enterprise security buyers, SBIR reviewers, third-party auditors, design partners, security researchers  
**Methodology:** STRIDE (Spoofing, Tampering, Repudiation, Information Disclosure, Denial of Service, Elevation of Privilege)  
**Coverage:** Full platform architecture (7 detection layers + MCP tool screening, 5 protocols, 3 deployment modes, cross-product parity)

This is the **public, platform-level** threat model. It covers the AegisGate Platform's architecture, trust boundaries, and security controls. A more detailed package-by-package STRIDE analysis with test references is available internally.

---

## Purpose

This document catalogs threats to the AegisGate Platform itself (distinct from threats the Platform *detects* in AI traffic). The goal: enumerate realistic attack vectors, document current mitigations, and call out residual risks so an enterprise buyer, SBIR reviewer, or security auditor can independently verify the security posture.

**Key distinction:** This threat model covers *attacks on AegisGate*, not *attacks detected by AegisGate*. For the latter, see [`docs/MITRE-ATLAS-OWASP-MAPPING.md`](docs/MITRE-ATLAS-OWASP-MAPPING.md).

---

## Scope

### In-Scope

- **Platform codebase** — Go proxy, detection engine (L1/L2/P2/P3/P4/P5; L3 neural path WITHDRAWN 2026-11-23), Response Guard, Tool Risk Matrix, Chain Analyzer, MCP Tool Description Scanner
- **ML pipeline** — ~~Model training, ONNX export, hash verification, runtime inference (CharCNN-BiLSTM v15)~~ **WITHDRAWN 2026-11-23** — neural ML is hard-disabled; see [ML-WITHDRAWN.md](ML-WITHDRAWN.md). Deterministic L1/L2 remain.
- **Protocols** — HTTP/HTTPS proxy (:8080), MCP server (:8081), Admin API (:8443), A2A, ANP
- **Persistence** — Audit log (RFC 5424), scan cache, session tracker, chain store (SQLite/PostgreSQL)
- **Telemetry server** — Pattern/IOC pull endpoints, event ingestion, Lens signal correlation (v4.6.0+)
- **Canonical contracts** — Pattern and event exchange format for cross-product interoperability (v4.6.0+)
- **SARIF output** — Static analysis results interchange format for CI/CD integration (v4.6.0+)
- **Remediation guidance** — Detection rule to fix mapping for security workflows (v4.6.0+)
- **LLM security presets** — Curated system prompt hardening templates (v4.6.0+)
- **Deployment modes** — Single-binary (default), Docker Compose, Kubernetes/Helm, air-gapped
- **Shadow mode** — FPR validation infrastructure, k6 scripts, Grafana dashboards (ML shadow validation void 2026-11-23 — see [ML-WITHDRAWN.md](ML-WITHDRAWN.md); deterministic P2/P4 shadow validators unaffected)
- **Supply chain** — Go module dependencies, ONNX model files, Docker base images, CI/CD pipelines
- **Cross-product detection parity** — 284 patterns synchronized across Platform, Rampart, and Scanner; parity CI gate enforces alignment (v4.7.0+)
- **Test coverage** — 67 CI-scoped packages at 90%+ coverage, CI-enforced per-package floor (v4.7.0+)

### Out-of-Scope (Covered Elsewhere)

- **Lens extension** — See [`aegisgate-lens/docs/THREAT-MODEL.md`](https://github.com/aegisgatesecurity/aegisgate-lens/blob/main/docs/THREAT-MODEL.md)
- **Rampart proxy** — See [`aegisgate-rampart/THREAT-MODEL.md`](https://github.com/aegisgatesecurity/aegisgate-rampart/blob/main/THREAT-MODEL.md)
- **AI providers** (OpenAI, Anthropic, Azure, Bedrock) — Platform does not trust them; they are upstream
- **Client applications** — Outside trust boundary
- **Operating system / kernel** — Assumed trusted (if compromised, game over)
- **Network infrastructure** — Platform assumes hostile network (zero-trust design)

---

## Architecture Overview

```
┌─────────────────────────────────────────────────────────────────────────────┐
│                         AEGISGATE PLATFORM                                  │
│  ┌─────────────┐  ┌──────────────────────────────────────────────────────┐ │
│  │ Edge Layer  │  │              Detection Engine (7 Layers)             │ │
│  │ - 10MB cap  │──│ P4→P2→L1→L2→L3→P3→P5 (Response Guard on return)    │ │
│  │ - Methods   │  └──────────────────────────────────────────────────────┘ │
│  │ - Rate limit│                        │                                   │
│  └─────────────┘                        ▼                                   │
│                              ┌─────────────────────┐                        │
│                              │   Decision Engine   │                        │
│                              │ - Block logic       │                        │
│                              │ - Shadow context    │                        │
│                              └─────────────────────┘                        │
│                                        │                                     │
│                    ┌───────────────────┼───────────────────┐                │
│                    ▼                   ▼                   ▼                │
│            ┌──────────────┐  ┌──────────────────┐  ┌──────────────┐        │
│            │ Proxy Layer  │  │  Persistence     │  │  Admin API   │        │
│            │ - Circuit brk│  │  - Audit log     │  │  :8443       │        │
│            │ - Rev proxy  │  │  - Scan cache    │  │  - RBAC      │        │
│            └──────────────┘  │  - Session track │  │  - Metrics   │        │
│                              │  - Chain store   │  └──────────────┘        │
│                              └──────────────────┘                          │
└─────────────────────────────────────────────────────────────────────────────┘
           │                              │
           ▼                              ▼
    ┌──────────────┐              ┌──────────────┐
    │   Upstream   │              │ Observability│
    │ - AI services│              │ - SIEM/SOAR  │
    │ - MCP tools  │              │ - Grafana    │
    │ - A2A agents │              │ - Prometheus │
    └──────────────┘              └──────────────┘
```
*L3 (neural ML) shown for historical completeness — withdrawn 2026-11-23; see [ML-WITHDRAWN.md](ML-WITHDRAWN.md). L1/L2 are the active detection layers.*

**See also:** [`docs/diagrams/threat-model-dfd.mmd`](docs/diagrams/threat-model-dfd.mmd) for full data flow diagram with trust boundaries.

---

## Trust Boundaries

| Boundary | Description | Enforcement |
|----------|-------------|-------------|
| **Client → Platform** | Untrusted zone. All client input is hostile until validated. | Method filtering, 10MB body cap, rate limiting, content scanning |
| **Platform → Upstream** | Semi-trusted. AI providers are external services (not under our control). | Circuit breaker, response scanning, strict TLS verification |
| **Platform → Persistence** | Trusted but protected. Audit log must be tamper-evident. | Append-only log, file permissions (0600), optional crypto signing |
| **Admin API → Platform** | Trusted but authenticated. Admin operations require RBAC. | SSO/OIDC/SAML, role-based access control, audit logging |
| **Telemetry Server → Platform** | Semi-trusted. Serves patterns/IOCs to FOSS products; receives events. Active only when explicitly enabled. | ETag caching, configurable bind address, no auth on pull endpoints (patterns are public); event ingestion validates schema |
| **ML Model → Runtime** | **WITHDRAWN 2026-11-23.** Historical boundary: model file had to match expected hash. ML path is now hard-disabled; SHA-256 verification code remains but no model loads. | SHA-256 hash verification on load (v15: `99187453...`) — moot while ML is withdrawn ([ML-WITHDRAWN.md](ML-WITHDRAWN.md)) |

---

## Assets Protected

| Asset | Sensitivity | Why |
|-------|-------------|-----|
| **Audit log** | Critical | Forensic evidence, compliance (SOC 2, ISO 42001), incident response |
| **ONNX model file** | High | **WITHDRAWN 2026-11-23** — no model is loaded at runtime; historical core-IP/supply-chain concern. See [ML-WITHDRAWN.md](ML-WITHDRAWN.md) |
| **CA private key** (if deployed with mTLS) | Critical | Enables MITM if stolen |
| **Admin credentials** | Critical | Full platform control, config changes, user management |
| **API tokens** | High | Authentication for programmatic access |
| **Session state** (chain store, session tracker) | Medium | DoS target, could be used to bypass multi-turn detection |
| **Scan cache** | Low | Performance optimization; cache poisoning causes FPs/FNs |
| **Configuration** | High | Security policy (block thresholds, enabled detectors) |
| **Canonical contracts** | Medium | Pattern/event exchange format — tampering could cause cross-product detection drift (v4.6.0+) |
| **Remediation guidance** | Low | Metadata mapping rules to fixes — integrity matters for trustworthiness (v4.6.0+) |
| **LLM security presets** | Medium | System prompt hardening templates — tampering could weaken customer deployments (v4.6.0+) |

---

## Score

| Dimension | Score | What it means |
|-----------|-------|---------------|
| **Engineering posture** (code, tests, validation) | 9.7/10 | All known engineering threats mitigated. 90%+ test coverage across 67 CI-scoped packages (CI-enforced). 0.3 deduction for residual ML model poisoning risk (requires training data access; moot since ML withdrawal 2026-11-23) and chain store DoS. Two production bugs found and fixed during coverage campaign (SQL reserved keyword `window` unquoted, dead code in response_guard.go). |
| **Trust posture** (supply chain, deployment, ops) | 9.2/10 | SLSA L3 build, ONNX hash verification (moot since 2026-11-23 ML withdrawal — no model ships), signed releases, SBOMs. 0.8 deduction for not yet independently audited by third party and container base image CVEs (16 low-severity, distroless migration still pending). |
| **Validation rigor** (shadow mode, stress tests) | 9.8/10 | **Void for ML (2026-11-23):** 7-day shadow validation (0% FPR), 8.5M request stress test (28K RPS, 93.48% TPR (model-level); 100/100 evasion resistance (full pipeline)) — all ML-derived figures are void; see [ML-WITHDRAWN.md](ML-WITHDRAWN.md). Deterministic-layer validation is unaffected. Cross-product parity CI gate ensures 284 patterns synchronized across Platform, Rampart, and Scanner. 0.2 deduction for P4/DIST2-5 still in alert-only mode (need production traffic). |
| **Combined** | **9.6/10** | Weighted by exposure (engineering threats affect all users; trust threats affect deploy-time; validation gaps affect edge cases). Up from 9.5/10 in v4.5.0 due to coverage campaign and parity enforcement. |

---

## Findings (STRIDE)

Status legend: **MITIGATED** (control implemented and verified), **RESIDUAL** (inherent risk, accepted), **ACCEPTED** (business decision, documented), **OPEN** (work in progress)

> **2026-11-23 note:** Findings whose mitigations reference the neural L3 path (S-04, T-05, T-07, D-04, I-02, E-04) are retained for historical accuracy. The L3 ML detector is withdrawn and hard-disabled ([ML-WITHDRAWN.md](ML-WITHDRAWN.md)); those mitigations are moot, and the deterministic controls (L1/L2) carry current detection duties.

### S — Spoofing

| ID | Threat | Likelihood | Impact | Status | Mitigation |
|----|--------|------------|--------|--------|------------|
| S-01 | Attacker impersonates legitimate client to bypass rate limiting | Medium | Medium | **MITIGATED** | Rate limiting by IP + API token; token rotation |
| S-02 | Malicious agent impersonates AI provider (upstream spoofing) | Low | High | **MITIGATED** | Strict TLS verification, certificate pinning option |
| S-03 | Attacker spoofs shadow alert headers to inject false metrics | Low | Low | **MITIGATED** | Shadow headers (`X-AegisGate-Alert-*`) are write-only; set by platform, not read from client |
| S-04 | Fake ML model file served via supply chain attack | Medium | Critical | **MOOT (2026-11-23)** | Neural ML withdrawn — no model file is loaded; row retained for historical record. See [ML-WITHDRAWN.md](ML-WITHDRAWN.md) |
| S-05 | Attacker impersonates admin user via RBAC bypass | Low | Critical | **MITIGATED** | SSO/OIDC/SAML integration; JWT validation; role-based access control |
| S-06 | Session fixation in multi-turn tracker | Low | Medium | **RESIDUAL** | Session IDs derived from conversation ID (client-provided); attacker could reuse known conversation ID. Impact limited to multi-turn detection bypass for that session. |

### T — Tampering

| ID | Threat | Likelihood | Impact | Status | Mitigation |
|----|--------|------------|--------|--------|------------|
| T-01 | Modify detection rules/thresholds at runtime | Low | High | **MITIGATED** | Rules are immutable (compiled into binary); thresholds configurable via admin API only (authenticated) |
| T-02 | Tamper with audit log entries | Low | Critical | **MITIGATED** | Append-only log; file permissions 0600; optional crypto signing (deferred to post-v4.7); FIM recommended |
| T-03 | Tamper with scan cache to cause false negatives | Medium | Medium | **MITIGATED** | Cache key is SHA-256 of content; attacker would need to find hash collision. Cache poisoning causes FP (over-blocking), not FN |
| T-04 | Modify chain store to hide tool call sequences | Low | High | **MITIGATED** | Chain store is in-memory; cleared on restart. Persistent mode (planned) will use append-only log |
| T-05 | Tamper with ML model in transit (download/update) | Low | Critical | **MOOT (2026-11-23)** | Neural ML withdrawn — no model is distributed or loaded; row retained for historical record. See [ML-WITHDRAWN.md](ML-WITHDRAWN.md) |
| T-06 | Modify configuration to disable security features (block→shadow) | Medium | High | **RESIDUAL** | Config file permissions 0600; recommend FIM. No runtime config signature yet (deferred to post-v4.7). Most deployments use immutable infrastructure (Docker/K8s). |
| T-07 | Tamper with ONNX runtime (CGO library) | Low | Critical | **MOOT (2026-11-23)** | Neural ML withdrawn — no ONNX runtime in the ML path; row retained for historical record. See [ML-WITHDRAWN.md](ML-WITHDRAWN.md) |

### R — Repudiation

| ID | Threat | Likelihood | Impact | Status | Mitigation |
|----|--------|------------|--------|--------|------------|
| R-01 | Attacker claims false positive (content was benign) | Medium | Low | **MITIGATED** | Full audit trail with request/response content, findings, timestamps; evidence packages for compliance |
| R-02 | Platform operator denies blocking a malicious request | Low | Medium | **MITIGATED** | All blocking decisions logged with findings, severity, detector that fired |
| R-03 | Admin user denies making config change | Low | Medium | **MITIGATED** | Admin API logs all changes with user identity (from SSO), timestamp, old/new values |
| R-04 | Attacker claims audit log was tampered | Low | High | **RESIDUAL** | Append-only log helps, but no crypto proof yet. Optional signing deferred to post-v4.7 |

### I — Information Disclosure

| ID | Threat | Likelihood | Impact | Status | Mitigation |
|----|--------|------------|--------|--------|------------|
| I-01 | Detection patterns leaked to attackers | Medium | High | **MITIGATED** | Patterns compiled into binary; not exposed via API. Source code is open, but pattern list requires code analysis |
| I-02 | ML model weights extracted via query attacks | Low | High | **MOOT (2026-11-23)** | No model exists to extract — neural ML withdrawn. See [ML-WITHDRAWN.md](ML-WITHDRAWN.md) |
| I-03 | Audit log exposes sensitive client data | Medium | High | **MITIGATED** | Audit log stores findings, not full request/response content by default. Full content logging optional (compliance mode) |
| I-04 | Metrics endpoint exposes operational details | Low | Medium | **MITIGATED** | `/metrics` requires authentication; unauthenticated callers get minimal response |
| I-05 | Error messages reveal internal state | Low | Low | **MITIGATED** | Error responses generic; detailed errors logged server-side only |
| I-06 | Shadow mode headers leak detection results | Low | Low | **MITIGATED** | Shadow headers only set in shadow mode; disabled in production blocking mode |
| I-07 | Telemetry server exposes pattern list to attackers | Medium | Low | **MITIGATED** | Patterns are public (open source); telemetry endpoint only active when explicitly enabled. ETag caching prevents unnecessary exposure. No sensitive data served. |
| I-08 | SARIF output leaks internal detection rule names | Low | Low | **MITIGATED** | Rule names are public (open source); SARIF output is for CI/CD consumption, not exposed to end users |
| I-09 | Remediation guidance reveals defensive techniques | Low | Low | **MITIGATED** | Guidance is public (open source); maps to OWASP/MCP Top 10 references which are industry standard |

### D — Denial of Service

| ID | Threat | Likelihood | Impact | Status | Mitigation |
|----|--------|------------|--------|--------|------------|
| D-01 | Flood platform with requests to exhaust rate limit | High | Low | **MITIGATED** | Rate limiting per client; circuit breaker trips on upstream errors |
| D-02 | Send 10MB+ request bodies to exhaust memory | Medium | Medium | **MITIGATED** | `http.MaxBytesHandler` enforces 10MB cap; requests rejected mid-upload |
| D-03 | Craft input to trigger ReDoS on regex patterns | Medium | Medium | **MITIGATED** | RE2-compliant regex engine (no backtracking); input size limits |
| D-04 | Exhaust ML inference with many small requests | Medium | Medium | **MOOT (2026-11-23)** | Neural ML withdrawn and hard-disabled — no L3 inference exists. Scan cache note retained for history: cache still reduces repeat deterministic-scan cost |
| D-05 | DoS chain store with many sessions | Low | Medium | **MITIGATED** | Chain store limited to ChainWindow=20 entries per session; TTL=30min; automatic cleanup |
| D-06 | DoS session tracker with many conversations | Low | Medium | **MITIGATED** | Session tracker uses LRU eviction; memory-bounded |
| D-07 | Slowloris attack (slow HTTP headers) | Low | Medium | **MITIGATED** | `ReadHeaderTimeout: 10s` on all HTTP servers |
| D-08 | Upstream AI provider DoS → platform backlog | Medium | Medium | **MITIGATED** | Circuit breaker opens on consecutive upstream failures; requests fail fast |
| D-09 | Container base image CVEs (zlib, wget, glibc) | Low | Low | **OPEN** | 16 low-severity CVEs in base image; distroless migration deferred to post-v4.7. No known exploits. |

### E — Elevation of Privilege

| ID | Threat | Likelihood | Impact | Status | Mitigation |
|----|--------|------------|--------|--------|------------|
| E-01 | Gain admin access via RBAC bypass | Low | Critical | **MITIGATED** | RBAC enforced at middleware layer; all admin endpoints require valid JWT with admin role |
| E-02 | Escalate from detection plane to control plane | Low | Critical | **MITIGATED** | Strict separation: detection engine has no write access to config or admin API |
| E-03 | Escalate tool risk level (Low→Critical) | Low | High | **MITIGATED** | Tool Risk Matrix is compiled into binary; not runtime-configurable |
| E-04 | Bypass L3 blocking by manipulating score | Low | High | **MOOT (2026-11-23)** | L3 neural ML withdrawn and hard-disabled; no ML score is computed. Deterministic L1/L2 thresholds remain |
| E-05 | Bypass chain analysis by manipulating session ID | Medium | Medium | **RESIDUAL** | Session ID is conversation ID (client-provided). Attacker could reset session by changing conversation ID. Mitigated by short TTL (30min) and chain window (20 calls) |
| E-06 | Escalate from shadow mode to blocking mode | Low | High | **MITIGATED** | ML shadow mode withdrawn 2026-11-23 (no ML to escalate). Remaining shadow/alert-only flags (P4/DIST2-5) are config flags requiring admin access to change |
| E-07 | Inject malicious patterns via telemetry pull endpoint | Medium | High | **MITIGATED** | Telemetry server is read-only (serves Platform patterns to FOSS products); FOSS products pull from Platform, not push. Pattern integrity verified by parity CI gate. |
| E-08 | Bypass MCP tool screening by crafting benign-looking tool description | Low | High | **MITIGATED** | Tool Description Scanner screens at registration time using 34 dangerous function patterns + prompt injection detection. Defense-in-depth: L1/L2 also scan tool calls at runtime (L3 withdrawn 2026-11-23). |
| T-08 | Tamper with canonical contracts to cause cross-product drift | Low | Medium | **MITIGATED** | Contracts are compiled into binary; SHA-256 content hashing for cache invalidation; parity CI gate enforces pattern alignment across products |

---

## New Attack Surfaces (v4.5.0)

### L3 ML Threat Detection (Blocking Mode) — WITHDRAWN 2026-11-23

> **WITHDRAWN 2026-11-23:** L3 neural ML detection is hard-disabled. The table below is retained for historical context only; no ML-blocking claims above apply to current releases. See [ML-WITHDRAWN.md](ML-WITHDRAWN.md).

**New in v4.5.0 (withdrawn 2026-11-23):** L3 CharCNN-BiLSTM v15 now blocks requests (two-tier: ≥0.95 independent, ≥0.50 + L1/L2 corroboration).

| Threat | Mitigation | Residual Risk |
|--------|------------|---------------|
| Model poisoning (training data injection) | Training data curated internally; ONNX hash verification | **Low** — Requires access to training pipeline (not public) |
| Inference DoS (many unique requests bypass cache) | Scan cache reduces repeat requests; L3 only on cache miss | **Low** — Cache hit rate ~80% in production |
| Threshold manipulation | Threshold compiled into binary; admin API requires auth | **None** |
| Model supply chain attack | SHA-256 hash verification (`99187453...`) | **None** — Platform refuses to load mismatched model |

### P2 Tool Call Chain Analysis (Blocking Mode)

**New in v4.5.0:** P2 chain analyzer blocks on 2nd call of attack chain (EscalationChain, ExfilChain, ReconChain).

| Threat | Mitigation | Residual Risk |
|--------|------------|---------------|
| Chain store DoS (many sessions) | ChainWindow=20, TTL=30min, automatic cleanup | **Low** — Memory-bounded |
| Session fixation (reuse conversation ID) | Session ID is client-provided conversation ID | **Medium** — Attacker could reuse known ID; impact limited to bypassing multi-turn detection for that session |
| Chain TTL bypass (wait 31min) | TTL is per-session; new session starts fresh | **Accepted** — By design; attacker can wait out TTL. Mitigated by L1/L2 still blocking individual malicious calls |

### P3/P4/P5 Detection (Alert-Only)

**New in v4.5.0:** P3 (multi-turn), P4 (anomaly), P5 (exfil scoring) run in alert-only mode.

| Threat | Mitigation | Residual Risk |
|--------|------------|---------------|
| Alert flooding (many false alerts) | Alert rate limited; Grafana dashboards for visibility | **Low** — Alerts don't block traffic |
| Session tracker DoS | LRU eviction, memory-bounded | **Low** |
| Anomaly detector bypass (craft low-entropy attack) | P4 is one of 7 layers; L1/L2 still catch attacks (L3 withdrawn 2026-11-23) | **Accepted** — P4 is defense-in-depth, not primary control |

### Response Guard (Strict Mode)

**New in v4.5.0:** Response Guard StrictMode=true (fail-closed) after GHSA-8c34-rfx7-frm4 fix.

| Threat | Mitigation | Residual Risk |
|--------|------------|---------------|
| Response tampering (modify AI output) | Response Guard scans all responses; blocks PII/secrets/XSS | **None** |
| Strict mode bypass (craft benign-looking malicious response) | L1/L2 also scan responses (L3 withdrawn 2026-11-23); defense-in-depth | **Low** — Requires evading the deterministic detectors |

### Shadow Mode Validation

> **Void (2026-11-23):** Shadow mode validated the now-withdrawn ML path; the "0% FPR" claim below is void. See [ML-WITHDRAWN.md](ML-WITHDRAWN.md).

**New in v4.5.0:** Shadow mode for FPR validation (7-day, 0% FPR required before blocking flip).

| Threat | Mitigation | Residual Risk |
|--------|------------|---------------|
| Shadow header spoofing | Headers are write-only; set by platform | **None** |
| Shadow metrics manipulation | Metrics internal; not exposed to clients | **None** |
| Validation data poisoning | Validation uses production traffic; not synthetic | **Low** — Requires compromising production traffic |

### MCP Tool Description Scanner (v4.6.0)

**New in v4.6.0:** MCP tool descriptions and `inputSchema` are screened at registration time for 34 dangerous function patterns (prompt injection, code execution, secret exfiltration, cross-origin escalation). Maps to OWASP MCP Top 10 MCP03 (Tool Poisoning).

| Threat | Mitigation | Residual Risk |
|--------|------------|---------------|
| Malicious tool description evades screening | 34 dangerous function patterns + prompt injection regex; defense-in-depth with L1/L2 runtime scanning (L3 withdrawn 2026-11-23) | **Low** — Requires evading both registration-time screening and runtime detection |
| Tool poisoning via crafted inputSchema | Recursive screening of inputSchema fields (string, array, object) | **Low** — Deeply nested schemas are scanned recursively |
| Attacker registers tool after bypassing auth | MCP server requires authentication; tool registration is admin operation | **None** — Auth required before any tool registration |

### Telemetry Server (v4.6.0)

**New in v4.6.0:** Optional HTTP server serves canonical patterns, IOCs, and receives events from FOSS products. Air-gap compatible — only active when explicitly enabled.

| Threat | Mitigation | Residual Risk |
|--------|------------|---------------|
| Telemetry endpoint DoS | Configurable bind address; only active when enabled; standard HTTP timeout | **Low** — Endpoint is opt-in; disabled by default |
| Event injection (malicious events from FOSS products) | Schema validation on ingestion; events stored with configurable retention | **Low** — Events are telemetry data, not control plane |
| Pattern list exfiltration via telemetry | Patterns are public (open source); no sensitive data served | **None** — Information is already public |

### Cross-Product Detection Parity (v4.7.0)

**New in v4.7.0:** 284 detection patterns synchronized across Platform, Rampart, and Scanner. Parity CI gate (`detection-parity.yml`) enforces pattern name and regex content alignment on every push.

| Threat | Mitigation | Residual Risk |
|--------|------------|---------------|
| Detection drift between products | Parity CI gate compares pattern names + regex content; fails on any mismatch | **None** — Automated enforcement |
| Customer runs outdated product version | Version history documented; parity gate runs on push, not runtime | **Low** — Customer must update to latest version; older versions may have fewer patterns |
| Pattern regression (regex change breaks detection) | Evasion suite (81 payloads × 50 transforms) runs in CI for all products | **Low** — Evasion suite catches detection regressions |

### Test Coverage Enforcement (v4.7.0)

**New in v4.7.0:** 67 CI-scoped packages at 90%+ coverage. CI gate enforces 85% total threshold and 90% per-package floor. Integration test coverage step with `-p 1` serialization for 11 testcontainer packages.

| Threat | Mitigation | Residual Risk |
|--------|------------|---------------|
| Untested code path contains security bug | 90% per-package floor, CI-enforced; integration tests for database-dependent packages | **Low** — 10% of code paths remain untested; focused on error handling and edge cases |
| Test regression goes unnoticed | CI gate runs on every push; 5+ consecutive run rule before claiming green | **None** — Automated enforcement |
| Coverage measurement inaccuracy | Go coverage tool verified (no compiler inlining issue); `go build -gcflags="-m -m"` confirms functions not inlined | **None** — Verified accurate |

**Date:** 2026-09-20  
**Severity:** High  
**Status:** **RESOLVED** (commit `b1ec7db`)

Three vulnerabilities reported by @kta1kri:

1. **extractContentFromRequest only scanned user/system roles**  
   **Fix:** Now scans all message roles (user, system, assistant)

2. **Response Guard StrictMode=false (default)**  
   **Fix:** StrictMode=true (fail-closed) is now default

3. **ShouldBlock hardcoded >= High, ignoring BlockThreshold**  
   **Fix:** ShouldBlock now respects configurable BlockThreshold

**Verification:** All three fixes validated in v4.5.0 regression test suite (10 phases, all pass).

---

## Validation Evidence

| Validation | Result | Details |
|------------|--------|---------|
| **Shadow Mode FPR** | **Void (2026-11-23)** — was "0% FPR" | 7-day validation, 8.1M benign requests — ML-derived, see [ML-WITHDRAWN.md](ML-WITHDRAWN.md) |
| **Progressive Stress Test** | **Void for ML metrics (2026-11-23)** | 8,546,186 requests, 50→10K VUs, 28K RPS; TPR figures were model-level and are void |
| **Evasion Resistance** | **Void (2026-11-23)** | 10 attack types × 50 transforms (v15 model); figure void with model withdrawal |
| **Model Parity** | **N/A (2026-11-23)** | ML withdrawn; no model parity to verify — see [ML-WITHDRAWN.md](ML-WITHDRAWN.md) |
| **CI Gates** | All green | Detection gate (90% per-package, 85% total), parity gate over the 629-pattern unified corpus (Platform 572 ⊂ Rampart 629 / Scanner 629), adversarial corpus, evasion suite |
| **Test Coverage** | 90%+ per-package (67 packages) | CI-enforced per-package floor; 11 packages use integration tests (testcontainers) to reach 90%+ |
| **Dependabot** | 0 open alerts | All repos (Platform, Lens, Rampart, Site) |
| **CodeQL** | 5 Go alerts fixed, 16 container CVEs pending | Go alerts (G304, G306, G114, G104) fixed in commit `5ca56ca` |

---

## Security Controls Summary

| Control | Status | Verification |
|---------|--------|--------------|
| **Input validation** (10MB cap, method filter) | ✅ Implemented | Pen test D25, F-DOS-1 |
| **Rate limiting** (token bucket per client) | ✅ Implemented | Stress test (28K RPS, no degradation) |
| **Content scanning** (7 layers, 284 patterns) | ✅ Implemented | v4.7.0 regression (10 phases); parity CI gate (284 patterns × 4 products) |
| **ML model verification** (SHA-256 hash) | ⚠️ Withdrawn 2026-11-23 | Historical control; ML path hard-disabled — see [ML-WITHDRAWN.md](ML-WITHDRAWN.md) |
| **Audit logging** (RFC 5424, append-only) | ✅ Implemented | Runbook verification |
| **RBAC** (SSO/OIDC/SAML) | ✅ Implemented | Admin API integration tests |
| **Circuit breaker** (upstream failures) | ✅ Implemented | Resilience tests |
| **Shadow mode** (FPR validation) | ⚠️ Withdrawn 2026-11-23 | Validated the now-withdrawn ML path; see [ML-WITHDRAWN.md](ML-WITHDRAWN.md) |
| **Response Guard** (StrictMode=true) | ✅ Implemented | GHSA-8c34-rfx7-frm4 fix |
| **Chain analysis** (blocking mode) | ✅ Implemented | P2 TPR 91.67%, 0% FPR |
| **Supply chain security** (SBOM, signing) | ✅ Implemented | Cosign, Sigstore, Rekor |
| **MCP tool screening** (34 dangerous patterns) | ✅ Implemented | Registration-time screening; OWASP MCP03 (v4.6.0+) |
| **Cross-product parity** (284 patterns × 4 products) | ✅ Implemented | Parity CI gate; evasion suite 81×50 (v4.7.0+) |
| **Test coverage enforcement** (90% per-package) | ✅ Implemented | CI gate; 67 packages; integration tests for 11 testcontainer packages (v4.7.0+) |
| **SARIF output** (SARIF 2.1.0) | ✅ Implemented | CI/CD integration; GitHub Code Scanning compatible (v4.6.0+) |
| **Canonical contracts** (pattern/event exchange) | ✅ Implemented | SHA-256 content hashing; JSON schema validation (v4.6.0+) |

---

## Residual Risks (Accepted)

| Risk | Impact | Likelihood | Why Accepted |
|------|--------|------------|--------------|
| **Session fixation in chain analyzer** | Medium | Low | Requires attacker to know conversation ID; impact limited to multi-turn bypass. L1/L2 still block individual malicious calls (L3 withdrawn 2026-11-23). |
| **Config tampering (block→shadow)** | High | Low | Config file permissions 0600; recommend FIM. Most deployments use immutable infrastructure (Docker/K8s). Runtime config signing deferred to post-v4.7. |
| **Container base image CVEs** | Low | Low | 16 low-severity CVEs (zlib, wget, glibc). No known exploits. Distroless migration deferred to post-v4.7. |
| **P4/DIST2-5 alert-only mode** | Medium | Low | Need production traffic to validate TPR. Defense-in-depth (L1/L2 still block; L3 withdrawn 2026-11-23). Planned for post-v4.7 blocking flip. |
| **No third-party audit** | High | Low | SBIR-gated ($15-30K pentest). Mitigated by open source (public scrutiny), GHSA fix, validation data, 90%+ test coverage, cross-product parity CI gate. |
| **Audit log tampering (no crypto proof)** | High | Low | Append-only log helps but no cryptographic signing. Optional signing deferred to post-v4.7. FIM recommended as compensating control. |

---

## Reporting Vulnerabilities

**Preferred channel:** [GitHub Security Advisories](https://github.com/aegisgatesecurity/aegisgate-platform/security/advisories) (private submission)

**Alternative:** Email security@aegisgatesecurity.io (PGP key on website)

**Response time:** 48 hours for initial response, 90 days for coordinated disclosure

**Bug bounty:** Not yet available (SBIR-gated). Recognition in SECURITY.md for responsible disclosures.

---

## Model Update Process

> **WITHDRAWN 2026-11-23:** No model is loaded at runtime; this section describes the historical (pre-withdrawal) process and is retained for reference only. See [ML-WITHDRAWN.md](ML-WITHDRAWN.md).

**AegisGate does not support automatic model updates.** Model files must be manually deployed:

1. **Download** from signed GitHub release (releases.aegisgatesecurity.io or GitHub Releases)
2. **Verify hash**: `sha256sum threat_cnn_bilstm.onnx` → compare to `ExpectedModelHash` constant in code
3. **Deploy** to model directory (platform will refuse to start if hash mismatch)
4. **Restart** platform to load new model

**Auto-update is not implemented** and is not planned before v4.6. Manual deployment ensures:
- No supply chain attacks via compromised update server
- Explicit operator approval for model changes
- Audit trail (restart timestamp in logs)

---

## Version History

| Version | Date | Changes |
|---------|------|---------|
| v4.7.0 | 2026-10-19 | **Coverage & Parity**: 6-phase coverage campaign complete (67 CI-scoped packages at 90%+, CI-enforced). Cross-product detection parity (284 patterns synchronized across Platform, Rampart, Scanner; parity CI gate). CI gate raised to 85% total / 90% per-package floor. Production bugs found and fixed (SQL `window` reserved keyword, dead code in response_guard.go). 9 new detection patterns synced to Rampart and Scanner. Compliance integration test fix. Threat model updated to reflect v4.6/v4.7 attack surfaces (telemetry server, MCP tool scanner, contracts, SARIF, parity enforcement, coverage enforcement). |
| v4.6.0 | 2026-10-14 | **Moat Deepening**: 6 new packages (contracts, telemetry, SARIF output, remediation guidance, LLM presets, enhanced MCP tool scanner). MCP tool description scanner screens for 34 dangerous function patterns at registration time (OWASP MCP03). Canonical pattern/event contracts for cross-product interoperability. Telemetry server for pattern/IOC pull and event ingestion. SARIF 2.1.0 output for CI/CD integration. 81 new tests. |
| v4.5.1 | 2026-09-22 | **Security Hardening**: Session DoS protection (MaxSessions=10000), model update process documentation, threat model publication (38 STRIDE findings), architecture diagrams (request flow, DFD, ML pipeline). No breaking changes. |
| v4.5.0 | 2026-09-22 | Initial public threat model. Covers L3/P2 blocking, Response Guard strict mode, shadow validation, GHSA fix. |

---

## Related Documents

- **Lens Threat Model:** [`aegisgate-lens/docs/THREAT-MODEL.md`](https://github.com/aegisgatesecurity/aegisgate-lens/blob/main/docs/THREAT-MODEL.md)
- **Rampart Threat Model:** [`aegisgate-rampart/THREAT-MODEL.md`](https://github.com/aegisgatesecurity/aegisgate-rampart/blob/main/THREAT-MODEL.md)
- **MITRE ATLAS / OWASP Mapping:** [`docs/MITRE-ATLAS-OWASP-MAPPING.md`](docs/MITRE-ATLAS-OWASP-MAPPING.md) (threats we *detect*, not threats to us)
- **Security Policy:** [`SECURITY.md`](SECURITY.md) (vulnerability reporting)
- **Architecture Diagrams:** [`docs/diagrams/`](docs/diagrams/) (DFD, request flow, ML pipeline)

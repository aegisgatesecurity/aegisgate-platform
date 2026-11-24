# Security Policy

## Supported Versions

| Version | Supported | Security Fixes |
|---------|-----------|----------------|
| v5.2.x  | ✅ Yes    | Current release (v5.2.2) — ML detection withdrawn 2026-11-23 |
| v5.1.x  | ✅ Yes    | Security fixes only |
| < v5.0  | ❌ EOL     | Archived — upgrade to v5.2.2 |

## Security Features

AegisGate Platform implements comprehensive security scanning:

| Tool | Purpose | Frequency |
|------|---------|-----------|
| **govulncheck** | Go vulnerability database | Every push |
| **gosec** | Static security analysis | Every push |
| **Trivy** | Container & filesystem scan | Every push + weekly |
| **TruffleHog** | Secret detection | Every push |
| **go vet** | Standard Go analysis | Every push |
| **staticcheck** | Advanced static analysis | Every push |

## Security Certifications

| Status | Item |
|--------|------|
| ✅ | **0 Known CVEs** in production dependencies (transitive golang.org/x/* family addressed in PR #77; see [Code-Scanning Alerts](#code-scanning-alerts-updated-2026-07-01) below) |
| ✅ | **Fuzz Testing** integrated for critical paths |
| ✅ | **SBOM Generation** (CycloneDX + SPDX) |
| ✅ | **Dependency Vulnerability Scanning** |
| ✅ | **Secret Scanning** (AWS keys, GitHub tokens, etc.) |
| ✅ | **Authentication-by-Default** (v1.3.6) |
| ✅ | **Hard-Enforced Memory Limits** (v1.3.6) |
| ✅ | **MCP Registration Logging** (v1.3.6) |
| ✅ | **Tool Call Limits** (v1.3.6) |
| ✅ | **Risk-Based Authorization** (v1.3.6) |
| ✅ | **81.5% Test Coverage** (see CI) |

## Threat Model (v4.3.3+)

Comprehensive threat analysis for all six security pillars:

### Threat Categories Covered

| Pillar | Threats | Top Risk |
|--------|---------|----------|
| **HTTP API** | 10 STRIDE threats | License tier bypass (CVSS 9.8) |
| **MCP Protocol** | 10 STRIDE threats | Session spoofing (CVSS 9.5) |
| **A2A Agent** | 10 STRIDE threats | Agent impersonation (CVSS 9.1) |
| **AI Response** | 11 STRIDE threats | PII disclosure (CVSS 9.1) |
| **ACP (Agent Communication Protocol)** | 12 STRIDE threats | HMAC bypass (CVSS 9.0) |
| **Trust Framework** | 10 STRIDE threats | Identity spoofing (CVSS 9.0) |

> **Total: 63 STRIDE threats documented** (see internal threat model for
> the full analysis with CVSS scoring and mitigation mappings). The Trust
> Framework was promoted to first-class 6th pillar in v3.2.0+ and expanded
> in v3.4.0+ with the envelope primitive. v3.5.0 adds auth hardening
> (5 endpoints now RequireAuth), localhost-only metrics, and CSP
> hardening (unsafe-eval removed). v4.2.0 adds RBAC permission enforcement
> on config/compliance/profiles endpoints and auth on all /api/v1/ routes.
> v4.3.0 adds SAML audience restriction enforcement, OIDC token
> introspection (RFC 7662), scoped API tokens with tenant context,
> PostgreSQL Row-Level Security, OpenTelemetry tracing, and live
> infrastructure compliance scanning. v4.3.3 adds DSAR (GDPR Articles
> 15-20), legal hold with PostgreSQL backing, A/B testing for ML model
> evaluation, FORCE ROW LEVEL SECURITY on all 6 tenant-scoped tables,
> Go SDK v4.3.3 with gRPC client connector, and full RLS wiring of all
> 29 store methods across IOC, RBAC, and License stores.

### CVSS Score Distribution

| Severity | Count | Range |
|----------|-------|-------|
| 🔴 Critical | 7 | 9.0–9.8 |
| 🟠 High | 11 | 7.0–8.9 |
| 🟡 Medium | 7 | 4.0–6.9 |

### MITRE ATLAS Coverage

| Category | Techniques | Status |
|----------|-----------|--------|
| ATLAS-MCP | 4 | ✅ All mitigated |
| ATLAS-A2A | 10 | ✅ All mitigated |
| ATLAS-LLM | 8 | ✅ All mitigated |
| ATLAS-RAG | 3 | ✅ All mitigated |

## Reporting a Vulnerability

We take security seriously. If you discover a vulnerability:

1. **DO NOT** open a public issue
2. Email **security@aegisgatesecurity.io** with:
   - Description of the vulnerability
   - Steps to reproduce
   - Potential impact
   - Your contact information (optional)

We will respond within **48 hours** and work to resolve the issue within **90 days**.

## Sprint 3b — MCP Security Enhancement Complete ✅

**v1.3.6 — released April 2026**

All critical OpenAI/X security concerns addressed:

| Feature | Status | Description |
|---------|--------|-------------|
| Authentication-by-Default | ✅ | All endpoints require auth unless `REQUIRE_AUTH=false` |
| MCP Registration Logging | ✅ | Client IP, server ID, timestamp logged for audit |
| Hard-Enforced Memory Limits | ✅ | Sessions terminated when exceeding quota |
| Tool Call Limits | ✅ | 20 tools/session enforced with proper error feedback |
| Risk-Based Authorization | ✅ | All tool calls checked against authorization matrix |
| Test Coverage | ✅ | 81.5% overall (93.9% RBAC, 96.2% ToolAuth, 88.3% MCP, 100% security headers) |

### Code Security

### Runtime Security

- ✅ Non-root container execution
- ✅ Minimal attack surface (19.1MB image)
- ✅ Read-only filesystem support
- ✅ No external network dependencies
- ✅ TLS 1.3 by default

### Compliance

- ✅ **OWASP LLM Top 10** protection
- ✅ **MITRE ATLAS** threat detection
- ✅ **NIST AI RMF** compliance frameworks
- ✅ **GDPR** data protection controls

## Security Scanning Results

Our security workflow runs:

```yaml
# Jobs executed on every push
govulncheck:   # Go vulnerability scan
gosec:         # Security linter
trivy:         # Container scan
trufflehog:    # Secret detection
standard-tools: # go vet, staticcheck
sbom:          # SBOM generation
```

Results are available:
1. **GitHub Security Tab** - SARIF uploads
2. **Artifacts** - Download detailed reports
3. **GitHub Step Summary** - Quick overview

## Acknowledgments

We thank security researchers who responsibly disclose vulnerabilities.

| Researcher | Finding | Fix | Date |
|------------|---------|-----|------|
| [@kta1kri](https://github.com/kta1kri) | [GHSA-8c34-rfx7-frm4](https://github.com/aegisgatesecurity/aegisgate-platform/security/advisories/GHSA-8c34-rfx7-frm4) — Request-side scanner only inspected user/system message roles (assistant/tool content unscanned); Response Guard PII/secret findings never blocked by default; block threshold hardcoded bypassing configurable BlockThreshold | Commit `b1ec7db` — All three findings fixed: scan all message roles, StrictMode=true by default, configurable BlockThreshold wired into ShouldBlock | Sept 2026 |
| [@analista_83](https://dev.to/analista_83) | Methodology review of "52%→99.57%" gap analysis — identified three issues: (1) two-metric labeling conflation in headline, (2) training/test overlap making 99.57% an upper bound, (3) block mode making near-threshold misses invisible. Point 3 revealed a real observability gap: `LogShadowPrediction` only fired in shadow mode, leaving boundary population invisible in production. | [PR #145](https://github.com/aegisgatesecurity/aegisgate-platform/pull/145) — Decoupled near-threshold logging from shadow mode gate. Added `NearThresholdMargin` to `DetectorConfig` (default: 0.10). Scores within margin below threshold now logged with `log_reason: "near_threshold"` regardless of `ShadowMode`. | Oct 2026 |

> **Note (2026-11-23):** The ML metrics cited in this acknowledgment (e.g., "52%→99.57%") are **void** — neural ML detection was withdrawn after the training-corpus audit. See [docs/ML-WITHDRAWN.md](docs/ML-WITHDRAWN.md).

## Contact

- **Security Issues**: security@aegisgatesecurity.io
- **General Support**: support@aegisgatesecurity.io
- **X/Twitter**: https://x.com/aegisgate
- **Mastodon**: https://mastodon.social/@aegisgate

## Code-Scanning Alerts (Updated 2026-07-01)

As of the latest code-scanning run, the Platform repo has open alerts
covering transitive dependencies in the golang.org/x family. These
were addressed in PR #77 (commits 833602f and 0594a35 on branch
fix/bug-c-parsedetections-remoteobject):

- 70 Trivy CVEs in golang.org/x/{net,crypto,sys} - bumped to fixed
  versions in root go.mod and upstream/aegisguard/go.mod
- 1 CodeQL G703 (path traversal) in tools/build-lens-extension/bundle.go -
  added isSafePathComponent() check before filepath.Join with
  directory-listed names

### Vendored legacy code (upstream/)

The Platform repo contains vendored copies of two pre-consolidation
products under upstream/:

- upstream/aegisgate/ - legacy AegisGate (pre-Platform)
- upstream/aegisguard/ - legacy AegisGuard (pre-Platform)

These directories are part of the Platform repo on the same remote
(github.com/aegisgatesecurity/aegisgate-platform) and are maintained
by the Platform team. CVE fixes apply to their go.mod files in the
same PR as the root go.mod.

### Pre-existing build break: upstream/aegisgate

upstream/aegisgate/go.mod declares module github.com/aegisgatesecurity/aegisgate
but its source code imports github.com/aegisgatesecurity/aegisgate-platform/pkg/license
and pkg/tier - packages that only exist in the Platform main module.
The build of this subtree was broken BEFORE the CVE work started
(verified by checking out the pre-CVE commit and observing the same
import errors). This is tracked separately as a refactor task
(establish the correct module path or add replace directives).

The dependency-version bumps in PR #77 still apply because the
upstream/aegisgate/go.mod versions are also updated, even though
the subtree does not build standalone. The next CI run on the
Platform main branch will surface the build error for triage.

### Verification

After the bumps in commit 0594a35:

- Root: go build ./... passes
- Root: go test ./tools/test-extension/ passes
- upstream/aegisguard: go build ./... passes
- upstream/aegisgate: pre-existing build break (see above)

The CodeQL workflow re-ran on commit 0594a35 and reported
results_count: 0. The Trivy scan re-ran and reported
results_count: 0 for the dependencies at the bumped versions.
GitHub code-scanning alert auto-resolution will mark the
individual alerts as fixed as the new scan results propagate.

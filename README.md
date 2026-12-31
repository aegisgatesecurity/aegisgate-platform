<div align="center">

# 🛡️ AegisGate Security Platform

**The AI security gateway that proves it. Secure every AI interaction. Six pillars. One gateway. Zero external dependencies.**

*A self-hosted gateway that scans every request and response between your team and any AI service — catching data leaks, prompt injections, and compliance violations before they happen. Every claim below is backed by a test, a corpus row, or a release artifact.*

[![GitHub stars](https://img.shields.io/github/stars/aegisgatesecurity/aegisgate-platform?style=flat&logo=github&label=Star&color=FFD700&labelColor=181717&logoColor=FFD700)](https://github.com/aegisgatesecurity/aegisgate-platform)
**Found AegisGate useful? [Star the repo](https://github.com/aegisgatesecurity/aegisgate-platform) ⭐ and [tell a colleague](https://x.com/intent/tweet?text=Securing%20every%20AI%20interaction%20with%20AegisGate%20%E2%80%94%206%20pillars%2C%201%20gateway%2C%20zero%20dependencies%3A%20https%3A%2F%2Fgithub.com%2Faegisgatesecurity%2Faegisgate-platform) — it helps other teams discover AI security tooling.**

[![Version](https://img.shields.io/github/v/release/aegisgatesecurity/aegisgate-platform)](https://github.com/aegisgatesecurity/aegisgate-platform/releases/latest)
[![License](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](LICENSE)
[![Go](https://img.shields.io/badge/Go-1.27.5-00ADD8?logo=go)](https://golang.org/)
[![Tests](https://img.shields.io/badge/Tests-11,770+_passing-brightgreen?logo=checkmarx)](https://github.com/aegisgatesecurity/aegisgate-platform/actions)
[![Coverage](https://img.shields.io/badge/Coverage-90%25-green?logo=codecov)](https://github.com/aegisgatesecurity/aegisgate-platform/actions)
[![Patterns](https://img.shields.io/badge/Patterns-630_corpus--adjudicated-00ADD8)](#detection-engine)
[![EU AI Act](https://img.shields.io/badge/EU_AI_Act-120_controls-003399?logo=europeanunion)](docs/compliance/eu-ai-act.md)
[![Frameworks](https://img.shields.io/badge/Frameworks-31-003399)](#compliance)
[![Patent Pending](https://img.shields.io/badge/IP-Patent_Pending-8B5CF6?logo=uspto)](https://github.com/aegisgatesecurity/aegisgate-platform#ip-notice)
[![Published Research](https://img.shields.io/badge/Research-SSRN_Published-003399?logo=elsevier)](https://papers.ssrn.com/sol3/papers.cfm?abstract_id=7652138)
[![SIEM](https://img.shields.io/badge/SIEM-Enterprise-9333ea?logo=splunk)](#enterprise-deployment)
[![Lens](https://img.shields.io/badge/Lens-Browser_Extension-38bdf8?logo=googleslides&logoColor=white)](https://github.com/aegisgatesecurity/aegisgate-lens)
[![CI](https://github.com/aegisgatesecurity/aegisgate-platform/actions/workflows/ci.yml/badge.svg)](https://github.com/aegisgatesecurity/aegisgate-platform/actions/workflows/ci.yml)
[![Security](https://github.com/aegisgatesecurity/aegisgate-platform/actions/workflows/security.yml/badge.svg)](https://github.com/aegisgatesecurity/aegisgate-platform/actions/workflows/security.yml)
[![Security Policy](https://img.shields.io/badge/security-RFC%209116-blue.svg)](./SECURITY.md)
[![AegisGate Security on AI Lounge](.github/badges/ai-lounge.svg)](https://lounge.ai/@jcolvin1056)

[🌐 Website](https://aegisgatesecurity.io) · [🚀 Live Demo](https://demo.aegisgatesecurity.io/) · [📚 Docs](https://aegisgatesecurity.io/docs/) · [🔒 Security](SECURITY.md) · [💬 Discussions](https://github.com/aegisgatesecurity/aegisgate-platform/discussions)

</div>

> **We follow [GitHub's recommended security practices](https://securitylab.github.com/resources/five-easy-steps-to-secure-your-open-source-project/) for open source projects.** CodeQL scanning · Secret scanning with push protection · Dependabot alerts & security updates · Protected branches · RFC 9116 security policy · [Report a vulnerability →](./SECURITY.md)

---

> **🧩 Using AI without enterprise protections?** [AegisGate Lens](https://github.com/aegisgatesecurity/aegisgate-lens) is our free browser extension that brings detection patterns to everyday AI conversations — for the 95% of users who don't have a security gateway. [Install Lens →](https://github.com/aegisgatesecurity/aegisgate-lens)

> **⚡ Building AI apps with Copilot, Cursor, or Claude Code?** [AegisGate Rampart](https://github.com/aegisgatesecurity/aegisgate-rampart) is our free local proxy that intercepts AI API calls in real-time — for developers who need protection before production. [Download Rampart →](https://github.com/aegisgatesecurity/aegisgate-rampart/releases/tag/v0.11.0)

---

## What is AegisGate Platform?

AegisGate Platform is an **enterprise AI security gateway**. It sits between your organization's users, agents, and applications — and any AI service they talk to. Every request and response is scanned for security threats, compliance violations, and adversarial attacks.

Think of it as a security checkpoint for AI traffic. When someone on your team sends a prompt to ChatGPT, an MCP agent talks to an external tool, or an A2A agent escalates across a trust boundary — Platform scans it first. If it detects a leaked API key, a prompt injection, or a compliance violation, it blocks the request before it ever reaches the AI provider.

One binary. Zero external dependencies. Fail-closed by default. **Deterministic detection only** — every finding comes from a named, inspectable pattern, not an opaque model.

### Who is it for?

- **Security teams** who need to enforce AI usage policies across the organization
- **Compliance officers** who need audit trails for 31 frameworks — HIPAA, GDPR, EU AI Act, FedRAMP, and more
- **DevOps teams** who need to integrate AI security into CI/CD, SIEM, and SOAR pipelines
- **CISOs** who need visibility into what data employees are sending to AI tools — and proof for auditors

## Verified Claims

Every headline number on this page is enforced by CI or published as an artifact you can check:

| Claim | Where the receipt lives |
|--------|-------|
| **v6.2.1 "Founder-Adjudicated IOC Bundle 341 → 2,224, x/net v0.64.0 + Go 1.27.5 CVE Chain"** | [Tagged release](https://github.com/aegisgatesecurity/aegisgate-platform/releases/tag/v6.2.1); the dashboard header displays the live version |
| **630 unified detection patterns** (Platform canonical 573) | Pattern registry, enforced by a **hard parity gate** across Platform, Scanner, and Rampart |
| **31 compliance frameworks** (EU AI Act: 120 controls) | `docs/compliance/` mappings |
| **90% per-package coverage floor** | CI-enforced against real tests — not a vanity aggregate |
| **Zero benign false positives** | [Public benign corpus](https://aegisgatesecurity.io/docs/benign-corpus/) — 121 rows, founder-blind-adjudicated |
| **Air-gap ready, zero external dependencies** | Single static binary; distroless runtime image with no shell or package manager |
| **Deterministic detection only** | ML detection withdrawn 2026-11-23; no model ships, no ML claims remain |

## Why AegisGate?

Every AI interaction is an attack surface. Prompt injections leak secrets. MCP servers exfiltrate context. A2A agents escalate privileges across trust boundaries. A single misconfigured LLM response can expose PII, violate compliance, or hand an attacker a credential.

AegisGate sits in front of all of it — one binary, zero dependencies, fail-closed by default — so you don't have to worry about what your team is sending to AI services.

- **Zero-cost proxy.** -2.8ms p99 overhead (faster than direct). Blocked requests resolve in 7.2ms p50. 23,578 RPS with 0% errors at 5,000 VUs.
- **Fail-closed.** If AegisGate can't scan a response, it blocks it. No silent failures, no pass-through on error.
- **Self-hosted.** No API keys to rotate, no third-party to trust. Your data stays in your infrastructure.
- **6 pillars, one gateway.** HTTP, MCP, A2A, ACP, Response, and Trust — no patchwork of point products.
- **630 unified detection patterns (Platform canonical 573).** Secrets, XSS, PII, prompt injection, compliance, and adversarial attack detection wired into every request and response. The same engine powers Lens and Rampart.
- **31 compliance frameworks.** From community basics (OWASP LLM, ATLAS, NIST AI RMF) to enterprise certifications (FedRAMP, HITRUST, TISAX, CMMC L2).
- **Every block comes with a reason.** Audit events carry per-category block reasons (secrets / injection / atlas / multiturn / …), so an SOC analyst never sees a bare "denied".

## Security Posture

| Metric | Value |
|--------|-------|
| CVEs | **0** |
| Fail-closed by default | ✅ |
| TRACE/CONNECT/TRACK blocked | ✅ |
| Security headers (CSP, CORP, COEP, COOP, HSTS) | ✅ |
| Private keys in git | **0** (rotated, gitignored, pre-commit blocked) |
| Code-scanning alerts open | **0** |
| Dependabot alerts open | **0** |
| Container base image | **distroless** — no shell, no package manager, runs as UID 65532 (nonroot) |
| In-image HEALTHCHECK | **Removed by design** — health probing is orchestrator-owned |
| IOC gossip rate limiting | ✅ (60/min/IP default, CIDR allow-list bypass) |
| IOC admin API bearer token auth | ✅ (defense-in-depth, `crypto/subtle`) |
| IOC keyring encryption at rest | ✅ (AES-256-GCM) |
| IOC soft quarantine | ✅ (low-reputation sources stored, not acted upon) |

## Quick Start

### 30-Second Quickstart (Guided Setup)

```bash
# Build the binary
go build -o aegisgate-platform ./cmd/aegisgate-platform/

# Generate a config file automatically (detects your environment)
./aegisgate-platform setup --non-interactive

# Start the platform
./aegisgate-platform --config aegisgate-platform.yaml --embedded-mcp
```

The setup wizard auto-detects Docker, Kubernetes, systemd, or bare metal; recommends a deploy profile; generates a validated config; and prints next steps. No YAML editing required. The dashboard header shows the **live version** (v6.2.1) so you always know what you're running.

### Deploy Profiles

Instead of writing a config from scratch, use one of 5 predefined profiles:

| Profile | TLS | Rate Limit | Use Case |
|---------|-----|-----------|----------|
| `quickstart` | Off | 60 RPM | Zero-config evaluation |
| `small-team` | Auto-gen | 300 RPM | 5-50 users |
| `production` | 1.3 (bring certs) | 1,000 RPM | Hardened production |
| `high-security` | mTLS + FIPS | 5,000 RPM | Regulated industries |
| `air-gapped` | 1.3 (bring certs) | 1,000 RPM | Isolated networks |

```bash
# List all profiles
./aegisgate-platform --profile list

# Run with a profile
./aegisgate-platform --profile quickstart --embedded-mcp

# Generate a config from a profile
./aegisgate-platform setup --profile production --output my-config.yaml
```

<details>
<summary><strong>⚙️ Configuration & Maintenance Commands</strong></summary>

### Config Validation

```bash
# Validate before deploying
./aegisgate-platform config validate aegisgate-platform.yaml

# Show effective config
./aegisgate-platform config show --format json
```

### Maintenance Windows

```bash
# Enable maintenance mode (returns 503 with Retry-After)
./aegisgate-platform maintenance enable --message "Security update"

# Schedule a future window
./aegisgate-platform maintenance schedule --start "2027-01-05T02:00:00Z" --end "2027-01-05T04:00:00Z" --reason "Quarterly patch"

# Disable
./aegisgate-platform maintenance disable
```

### Other Quick Starts

```bash
# Run with defaults (in-memory stores)
./aegisgate-platform --embedded-mcp

# Run with a specific config file
./aegisgate-platform --config configs/enterprise.yaml --embedded-mcp

# Integration tests
go test -tags=integration -timeout 300s ./tests/integration/...
```

</details>

## Architecture

```mermaid
flowchart LR
    Client["👤 Client / Agent"] -->|"HTTP · MCP · A2A"| Gateway["🛡️ AegisGate<br/>single static binary"]

    subgraph Pillars["6 Protection Pillars"]
        direction TB
        HTTP["HTTP API<br/>pkg/response/"]
        MCP["MCP<br/>embedded MCP server<br/>pkg/mcpserver/"]
        A2A["A2A<br/>pkg/a2a/"]
        ACP["ACP<br/>pkg/acp/"]
        RESP["RESPONSE<br/>pkg/response/detectors/<br/>630 deterministic patterns<br/>(Platform canonical 573)"]
        TRUST["Trust<br/>pkg/attestation/"]
    end

    Gateway --> Pillars
    Pillars -->|"Scanned ✅"| LLM["🤖 LLM / AI Service"]
    Pillars -->|"Blocked ❌ per-category reason"| Client

    LLM -->|"Response"| Gateway
    Gateway -->|"Clean"| Client
    Gateway -->|"Sanitized / Rejected"| Client

    subgraph Ops["Observability & Admin (loopback by design)"]
        DASH["📊 Dashboard<br/>loopback-only<br/>live version header"]
        METRICS["📈 Metrics :9599<br/>loopback-only<br/>Prometheus"]
        BRIDGE["🔌 /api/v1/bridge<br/>true counts from the proxy<br/>enforcement path"]
        AUDIT["🧾 Audit trail<br/>per-category block reasons<br/>secrets / injection / atlas / multiturn"]
        DATA[("/data<br/>audits · certs · logs")]
    end

    Gateway --- DASH
    Gateway --- METRICS
    METRICS --- BRIDGE
    Gateway --- AUDIT
    AUDIT --- DATA
```

**No external infrastructure required.** The gateway is a single static binary with zero external dependencies — in-memory and file persistence by default, air-gap ready. (PostgreSQL/Redis are optional enterprise add-ons, not prerequisites.)

## 6 Pillars

| Pillar | Package | Description |
|--------|---------|-------------|
| HTTP API | `pkg/response/` | Request/response scanning, PII redaction, secret masking |
| MCP | `pkg/mcpserver/` | Model Context Protocol guardrails, tool poisoning detection (34 dangerous function patterns) |
| A2A | `pkg/a2a/` | Agent-to-Agent protocol security |
| ACP | `pkg/acp/` | Agent Capability Policy enforcement |
| Response | `pkg/response/detectors/` | 630-pattern deterministic detection (secrets, XSS, PII, compliance, prompt injection) |
| Trust Framework | `pkg/attestation/` | Cryptographic attestation, CISO posture digest (enterprise deployments: full trust scoring) |

## Agent Registry (v5.0)

The Agent Registry (`pkg/agentregistry/`) is a glue layer that unifies all 6 pillars into a single queryable agent inventory with dormancy detection and automated credential revocation. It addresses the critical security gap where 76% of AI agents are dormant with live credentials (Arrakis Security finding).

**Key capabilities:**
- **Unified inventory** — discovers agents from RBAC, MCP, A2A, AIBOM, and Correlation Engine
- **Lifecycle state machine** — `provisioned → active → dormant → quarantined → revoked` with sticky quarantine/revoked states
- **Dormancy detection** — configurable thresholds for dormant/quarantine/revoke with waterfall evaluation
- **Policy enforcement** — declarative lifecycle policies with filter matching and action execution (notify, playbook, quarantine, revoke, tag)
- **AIBOM reconciliation** — drift detection between static AIBOM and live runtime agents
- **SSE event streaming** — real-time lifecycle events at `/api/v1/agents/stream`
- **Federation** — cross-deployment agent inventory sharing via signed attestation bundles (ECDSA P-256); air-gap by default, opt-in per instance
- **PostgreSQL-backed** — Row-Level Security for tenant isolation, JSONB for complex fields

**HTTP API** (13 endpoints, enterprise deployments):

| Method | Endpoint | Permission | Description |
|--------|----------|------------|-------------|
| GET | `/api/v1/agents` | Read | List agents with optional filters (status, owner, tenant, protocol) |
| GET | `/api/v1/agents/{id}` | Read | Get single agent record |
| GET | `/api/v1/agents/stream` | Read | SSE lifecycle event stream |
| GET | `/api/v1/agents/dormancy` | Read | Dormancy classification report |
| GET | `/api/v1/agents/drift` | Read | AIBOM-to-runtime drift report |
| POST | `/api/v1/agents/{id}/lifecycle` | Manage | Manual lifecycle transition |
| POST | `/api/v1/agents/refresh` | Manage | Trigger immediate discovery refresh |
| GET | `/api/v1/agent-policies` | Read | List lifecycle policies |
| POST | `/api/v1/agent-policies` | Manage | Create/update lifecycle policy |
| DELETE | `/api/v1/agent-policies/{id}` | Manage | Delete lifecycle policy |
| GET | `/api/v1/agents/federation/bundle` | Read | Export signed attestation bundle for peer instances |
| POST | `/api/v1/agents/federation/bundle` | Manage | Import attestation bundle from a peer instance |
| GET | `/api/v1/agents/federation/drift` | Read | Cross-deployment drift report (local vs federated agents) |

**Default playbook**: `pb_dormant_agent_detected` — 4-step automated response (notify → evidence → quarantine → attestation) mapped to NIST AI RMF MEASURE-2.7 and SOC2 CC6.2.

**Federation** is disabled by default (air-gap mode). Enable via `agent_registry.enable_federation: true` in the platform config. Each instance signs attestations with its ECDSA P-256 keyring and exchanges bundles with peers via the HTTP API. The cross-deployment drift report identifies agents that are dormant in one deployment but active in another, enabling coordinated credential revocation across clusters.

**Dashboard UI**: The agent registry dashboard (`ui/frontend/agents.html`) provides a visual interface for the entire feature — overview cards, filterable agent list with lifecycle actions, dormancy report, AIBOM drift, lifecycle policy CRUD, federation status with bundle export, and a live SSE event log. Accessible from the main dashboard navigation.

## Detection Engine

The platform ships 630 unified detection patterns (Platform canonical 573) — the same detection engine that powers Lens and Rampart — covering secrets, XSS, PII, compliance, prompt injection, dangerous functions, data exfiltration, malware, social engineering, and more. **Detection is deterministic only**: every pattern is a named, versioned regex with corpus-adjudicated false-positive behavior. There is no model in the loop and no pattern ships without passing the benign corpus (121 rows, zero false positives).

The `pkg/contracts` package defines canonical pattern and event contracts for cross-product interoperability. Platform serves patterns to FOSS products (Scanner, MCP, Rampart, Lens) via the telemetry endpoint (`GET /api/v1/patterns/latest`) with ETag caching. Pattern parity across Platform, Scanner, and Rampart is enforced by a **hard CI gate** — a pattern added to one product without parity across the others fails the build.

| Category | Patterns | What it catches |
|----------|----------|-----------------|
| **PII** | 64 | SSN, phone, DOB, MRN, ZIP+4, email, IP addresses, passport, driver's license |
| **Credentials** | 62 | AWS keys, GitHub PATs, Stripe keys, JWTs, GitLab tokens, Twilio, SendGrid |
| **Financial** | 20 | Credit cards (Visa/MC/Amex/Discover), IBANs, SWIFT/BIC, routing numbers |
| **Cryptographic** | 3 | RSA, EC, OpenSSH private keys |
| **Network** | 32 | OT/ICS protocols (Modbus, DNP3, OPC UA, BACnet, S7comm, EtherCAT, Profinet) |
| **Prompt Injection** | 48 | Instruction override, role-play, delimiter injection, base64 payloads, SSTI |
| **XSS** | 12 | `<script>`, event handlers, `javascript:`, SVG-based, encoded variants |
| **Compliance** | 57 | GDPR, HIPAA, PCI-DSS, CCPA, OWASP LLM Top 10, EU AI Act, MITRE ATLAS |
| **Agent Poisoning** | 5 | Tool poisoning, memory poisoning, instruction injection via agent context |

```go
import "github.com/aegisgatesecurity/aegisgate-platform/pkg/response/detectors"

// Scan all 630 unified patterns (Platform canonical 573)
matches := detectors.DetectAll(text)

// Scan by category
secrets := detectors.DetectSecrets(text)
xss := detectors.DetectXSS(text)
pii := detectors.DetectPIIUSCore(text)
compliance := detectors.DetectCompliance(text)

// Wired into ResponseGuard (default: enabled)
guard := response.NewResponseGuard()
result, _ := guard.Scan(ctx, text)
// result.DetectedXSS, result.DetectedCompliance, result.DetectedPII, result.DetectedSecrets
```

## Compliance

31 compliance frameworks ship with control mappings — from community baselines (OWASP LLM Top 10, MITRE ATLAS, NIST AI RMF) to enterprise certifications (FedRAMP, HITRUST, TISAX, CMMC L2). The EU AI Act mapping covers **120 controls**.

- Community edition: 4 community compliance frameworks with full pattern-level mappings
- Enterprise editions: the complete 31-framework set, SIEM/SOAR export formats, and auditor-ready evidence bundles
- Framework mappings live in `docs/compliance/` (e.g. [`docs/compliance/eu-ai-act.md`](docs/compliance/eu-ai-act.md))

## Deployment (Distroless)

The v6.1.1 release image is **distroless**: `gcr.io/distroless/static-debian12:nonroot`. That changes how you operate it, on purpose:

- **No shell, no package manager.** There is nothing to exec into and nothing to install — `docker exec … /bin/sh` will fail. This is a feature, not a limitation.
- **Runs as nonroot, UID 65532.** Never run it as root; the writable state is pre-owned by that UID.
- **`VOLUME /data`** — the single writable volume for audit logs, certs, and state.
- **In-image HEALTHCHECK removed.** Health probing is orchestrator-owned. Use Kubernetes probes or Docker's `--health-cmd`/Compose `healthcheck` against the binary — never a shell command.
- **Dashboard is loopback-only by design.** Access it via port-forward or a local sidecar — it is deliberately not published.
- **Metrics on `:9599` are loopback-only by default.** Set `AEGISGATE_METRICS_ALLOW_EXTERNAL=true` to bind externally (auth required).

### Docker

```bash
# Pull the tagged release (v6.1.1 "True Numbers")
docker pull ghcr.io/aegisgatesecurity/aegisgate-platform:v6.1.1

# Run it. NOTE: the in-image HEALTHCHECK was removed by design — health
# probing is orchestrator-owned. Docker's --health-cmd runs a *shell*
# command, and this image has no shell, so use exec-form healthchecks
# (Compose `test: ["CMD", ...]`) or Kubernetes httpGet probes (below).
docker run -d \
  --name aegisgate \
  -p 8080:8080 \
  -v aegisgate-data:/data \
  ghcr.io/aegisgatesecurity/aegisgate-platform:v6.1.1 \
  --embedded-mcp

# There is NO shell — these fail by design:
docker exec -it aegisgate sh                    # ❌ distroless: no shell
docker inspect --format='{{.Config.Healthcheck}}' \
  ghcr.io/aegisgatesecurity/aegisgate-platform:v6.1.1   # ❌ empty — HEALTHCHECK removed
```

### Kubernetes (recommended health model)

```yaml
apiVersion: apps/v1
kind: Deployment
metadata:
  name: aegisgate
spec:
  template:
    spec:
      containers:
        - name: aegisgate
          image: ghcr.io/aegisgatesecurity/aegisgate-platform:v6.1.1
          args: ["--embedded-mcp"]
          ports:
            - containerPort: 8080   # gateway
            - containerPort: 8443   # dashboard (loopback-only by design — do not publish)
          volumeMounts:
            - name: data
              mountPath: /data      # VOLUME /data: audits, certs, logs
          livenessProbe:
            httpGet: { path: /health, port: 8080 }
          readinessProbe:
            httpGet: { path: /health, port: 8080 }
      volumes:
        - name: data
          emptyDir: {}   # use a PVC in production
```

Access the loopback-only dashboard via `kubectl port-forward`:

```bash
kubectl port-forward deployment/aegisgate 8443:8443
# open https://127.0.0.1:8443 — header shows the live version (v6.1.1)
```

### Air-Gapped

One static binary, zero external dependencies, deterministic detection only — no model downloads, no phone-home. Copy the binary (or the image tarball) across the gap and run. The `air-gapped` deploy profile pins the hardened settings.

## Corpus & Adjudication Protocol

Every pattern is adjudicated against a founder-blind corpus protocol before it ships:

- **Benign corpus — public.** 121 rows at [aegisgatesecurity.io/docs/benign-corpus/](https://aegisgatesecurity.io/docs/benign-corpus/). **Zero benign false positives** is a hard claim: the CI gate runs the full corpus against the pattern set.
- **Founder-blind adjudication.** Pattern authors don't see benign corpus labels; adjudication is blind to authorship to kill confirmation bias.
- **Hard parity gate.** The 630 unified patterns are the same across Platform, Scanner, and Rampart — parity is a CI failure, not a best-effort promise.
- **Gate baseline:** 125 main packages + 18 upstream packages under the coverage and parity gates.
- **90% per-package coverage floor.** CI-enforced against real tests. The dashboard's metrics pipeline (`/api/v1/bridge`) reports true counts from the proxy enforcement path — the numbers you see are the numbers the gateway actually enforced.

## Ops & Metrics

- **Live metrics pipeline.** `GET /api/v1/bridge` returns true counts (blocked/allowed/scanned) read from the proxy enforcement path — not vanity counters. Prometheus metrics on `:9599` (loopback-only by default).
- **Dashboard shows the live version.** The dashboard header displays the running build's version, so a screenshot of a block event is self-verifying evidence.
- **Per-category block reasons.** Every audit event carries why it was blocked — `secrets`, `injection`, `atlas`, `multiturn`, and so on. SIEM ingestion never needs to parse free text.
- **Audit trail** persists to `VOLUME /data` (file mode) or PostgreSQL (enterprise).

## Open-Source License

AegisGate Platform is **open-source software** released under the Apache 2.0 license. All features are free to use, self-host, and modify. Enterprise support, compliance module mappings, and custom integrations are available by contacting sales@aegisgatesecurity.io.

### IP Notice

AegisGate's core technologies are patent pending with the USPTO (Provisional App. Nos. 64/153,573–64/153,577, filed September 12, 2026; 64/174,824, filed October 12, 2026; and 64/180,722, filed October 20, 2026; and 64/184,057, filed October 26, 2026). Source code is © 2025-2026 AegisGate Security, LLC. Licensed under Apache 2.0.

| Edition | License | Features |
|---------|---------|----------|
| **Community** | Apache 2.0 | HTTP/MCP/A2A/ACP/Response scanning, 630 unified detection patterns (Platform canonical 573), 4 community compliance frameworks, in-memory + file persistence |

## Roadmap-Adjacent Notes

- **Distroless hardening is done** (v6.1.1); the next hardening target is independent third-party audit.
- **Pattern growth is corpus-first:** new patterns land only with benign-corpus adjudication and full Platform/Scanner/Rampart parity.
- **Detection stays deterministic.** If a future capability can't pass the corpus protocol with inspectable rules, it doesn't ship.

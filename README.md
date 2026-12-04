<div align="center">

# 🛡️ AegisGate Security Platform

**Secure every AI interaction. Six pillars. One gateway. Zero external dependencies.**

*A self-hosted gateway that scans every request and response between your team and any AI service — catching data leaks, prompt injections, and compliance violations before they happen.*

[![GitHub stars](https://img.shields.io/github/stars/aegisgatesecurity/aegisgate-platform?style=flat&logo=github&label=Star&color=FFD700&labelColor=181717&logoColor=FFD700)](https://github.com/aegisgatesecurity/aegisgate-platform)
**Found AegisGate useful? [Star the repo](https://github.com/aegisgatesecurity/aegisgate-platform) ⭐ and [tell a colleague](https://x.com/intent/tweet?text=Securing%20every%20AI%20interaction%20with%20AegisGate%20%E2%80%94%206%20pillars%2C%201%20gateway%2C%20zero%20dependencies%3A%20https%3A%2F%2Fgithub.com%2Faegisgatesecurity%2Faegisgate-platform) — it helps other teams discover AI security tooling.**

[![Version](https://img.shields.io/badge/Version-v6.0.0-blue?logo=semver)](https://github.com/aegisgatesecurity/aegisgate-platform/releases/tag/v6.0.0)
[![License](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](LICENSE)
[![Go](https://img.shields.io/badge/Go-1.27.4-00ADD8?logo=go)](https://golang.org/)
[![Tests](https://img.shields.io/badge/Tests-11,654+_passing-brightgreen?logo=checkmarx)](https://github.com/aegisgatesecurity/aegisgate-platform/actions)
[![Coverage](https://img.shields.io/badge/Coverage-81%25-green?logo=codecov)](https://github.com/aegisgatesecurity/aegisgate-platform/actions)
[![EU AI Act](https://img.shields.io/badge/EU_AI_Act-120_controls-003399?logo=europeanunion)](docs/compliance/eu-ai-act.md)
[![Patent Pending](https://img.shields.io/badge/IP-Patent_Pending-8B5CF6?logo=uspto)](https://github.com/aegisgatesecurity/aegisgate-platform#ip-notice)
[![Published Research](https://img.shields.io/badge/Research-SSRN_Published-003399?logo=elsevier)](https://papers.ssrn.com/sol3/papers.cfm?abstract_id=7652138)
[![SIEM](https://img.shields.io/badge/SIEM-Enterprise-9333ea?logo=splunk)](#enterprise-deployment)
[![ML Detection](https://img.shields.io/badge/ML-WITHDRAWN%20(2026--11--23)-lightgrey.svg)](docs/ML-WITHDRAWN.md)
[![Lens](https://img.shields.io/badge/Lens-Browser_Extension-38bdf8?logo=googleslides&logoColor=white)](https://github.com/aegisgatesecurity/aegisgate-lens)
[![CI](https://github.com/aegisgatesecurity/aegisgate-platform/actions/workflows/ci.yml/badge.svg)](https://github.com/aegisgatesecurity/aegisgate-platform/actions/workflows/ci.yml)
[![Security](https://github.com/aegisgatesecurity/aegisgate-platform/actions/workflows/security.yml/badge.svg)](https://github.com/aegisgatesecurity/aegisgate-platform/actions/workflows/security.yml)
[![Security Policy](https://img.shields.io/badge/security-RFC%209116-blue.svg)](./SECURITY.md)

[🌐 Website](https://aegisgatesecurity.io) · [🚀 Live Demo](https://demo.aegisgatesecurity.io/) · [📚 Docs](https://aegisgatesecurity.io/docs/) · [🔒 Security](SECURITY.md) · [💬 Discussions](https://github.com/aegisgatesecurity/aegisgate-platform/discussions)



</div>

> **⚠ 2026-11-23 — ML WITHDRAWN.** The ML threat detector and all ML-based detection claims in this document are withdrawn (see [docs/ML-WITHDRAWN.md](docs/ML-WITHDRAWN.md)). Deterministic regex/pattern detection is unaffected.

> **We follow [GitHub's recommended security practices](https://securitylab.github.com/resources/five-easy-steps-to-secure-your-open-source-project/) for open source projects.** CodeQL scanning · Secret scanning with push protection · Dependabot alerts & security updates · Protected branches · RFC 9116 security policy · [Report a vulnerability →](./SECURITY.md)

---

> **🧩 Using AI without enterprise protections?** [AegisGate Lens](https://github.com/aegisgatesecurity/aegisgate-lens) is our free browser extension that brings detection patterns to everyday AI conversations — for the 95% of users who don't have a security gateway. [Install Lens →](https://github.com/aegisgatesecurity/aegisgate-lens)

> **⚡ Building AI apps with Copilot, Cursor, or Claude Code?** [AegisGate Rampart](https://github.com/aegisgatesecurity/aegisgate-rampart) is our free local proxy that intercepts AI API calls in real-time — for developers who need protection before production. [Download Rampart →](https://github.com/aegisgatesecurity/aegisgate-rampart/releases/tag/v0.11.0)

---

## What is AegisGate Platform?

AegisGate Platform is an **enterprise AI security gateway**. It sits between your organization's users, agents, and applications — and any AI service they talk to. Every request and response is scanned for security threats, compliance violations, and adversarial attacks.

Think of it as a security checkpoint for AI traffic. When someone on your team sends a prompt to ChatGPT, an MCP agent talks to an external tool, or an A2A agent escalates across a trust boundary — Platform scans it first. If it detects a leaked API key, a prompt injection, or a compliance violation, it blocks the request before it ever reaches the AI provider.

One binary. Zero external dependencies. Fail-closed by default.

### Who is it for?

- **Security teams** who need to enforce AI usage policies across the organization
- **Compliance officers** who need audit trails for HIPAA, GDPR, EU AI Act, FedRAMP, and 27 other frameworks
- **DevOps teams** who need to integrate AI security into CI/CD, SIEM, and SOAR pipelines
- **CISOs** who need visibility into what data employees are sending to AI tools — and proof for auditors

## Why AegisGate?

Every AI interaction is an attack surface. Prompt injections leak secrets. MCP servers exfiltrate context. A2A agents escalate privileges across trust boundaries. A single misconfigured LLM response can expose PII, violate compliance, or hand an attacker a credential.

AegisGate sits in front of all of it — one binary, zero dependencies, fail-closed by default — so you don't have to worry about what your team is sending to AI services.

- **Zero-cost proxy.** -2.8ms p99 overhead (faster than direct). Blocked requests resolve in 7.2ms p50. 23,578 RPS with 0% errors at 5,000 VUs.
- **Fail-closed.** If AegisGate can't scan a response, it blocks it. No silent failures, no pass-through on error.
- **Self-hosted.** No API keys to rotate, no third-party to trust. Your data stays in your infrastructure.
- **6 pillars, one gateway.** HTTP, MCP, A2A, ACP, Response, and Trust — no patchwork of point products.
- **820 detection patterns.** 303 canonical scanner patterns + 517 detector adapter patterns — secrets, XSS, PII, prompt injection, compliance, and adversarial attack detection wired into every request and response. The same engine powers Lens and Rampart.
- **30+ compliance frameworks.** From community basics (OWASP LLM, ATLAS, NIST AI RMF) to enterprise certifications (FedRAMP, HITRUST, TISAX, CMMC L2).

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

The setup wizard auto-detects Docker, Kubernetes, systemd, or bare metal; recommends a deploy profile; generates a validated config; and prints next steps. No YAML editing required.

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
./aegisgate-platform maintenance schedule --start "2026-09-01T02:00:00Z" --end "2026-09-01T04:00:00Z" --reason "Quarterly patch"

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

## Request Flow

```mermaid
flowchart LR
    Client["👤 Client / Agent"] -->|"HTTP · MCP · A2A"| Gateway["🛡️ AegisGate"]

    subgraph Pillars["6 Protection Pillars"]
        direction TB
        HTTP["HTTP API<br/>pkg/response/"]
        MCP["MCP<br/>pkg/mcpserver/"]
        A2A["A2A<br/>pkg/a2a/"]
        ACP["ACP<br/>pkg/acp/"]
        RESP["RESPONSE<br/>pkg/response/detectors/"]
        TRUST["Trust<br/>pkg/attestation/"]
    end

    Gateway --> Pillars
    Pillars -->|"Scanned ✅"| LLM["🤖 LLM / AI Service"]
    Pillars -->|"Blocked ❌"| Client

    LLM -->|"Response"| Gateway
    Gateway -->|"Clean"| Client
    Gateway -->|"Sanitized / Rejected"| Client

    subgraph Infra["Infrastructure"]
        PG[("PostgreSQL<br/>persistence")]
        Redis[("Redis<br/>rate limiting")]
    end

    Gateway --- Infra
```

## 6 Pillars

| Pillar | Package | Description |
|--------|---------|-------------|
| HTTP API | `pkg/response/` | Request/response scanning, PII redaction, secret masking |
| MCP | `pkg/mcpserver/` | Model Context Protocol guardrails, tool poisoning detection (34 dangerous function patterns) |
| A2A | `pkg/a2a/` | Agent-to-Agent protocol security |
| ACP | `pkg/acp/` | Agent Capability Policy enforcement |
| Response | `pkg/response/detectors/` | 820-pattern detection (secrets, XSS, PII, compliance, prompt injection) |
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

The `pkg/response/detectors/` package provides 303 canonical regex patterns — the same detection engine that powers Lens and Rampart. The detector adapter (`pkg/scanner/detector_adapter.go`) adds 517 additional patterns from the standalone AegisGate Scanner, covering prompt injection, dangerous functions, data exfiltration, malware, social engineering, and more:

The `pkg/contracts` package defines canonical pattern and event contracts for cross-product interoperability. Platform serves patterns to FOSS products (Scanner, MCP, Rampart, Lens) via the telemetry endpoint (`GET /api/v1/patterns/latest`) with ETag caching.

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

// Scan all 820 patterns (303 canonical + 517 detector adapter)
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

## Open-Source License

AegisGate Platform is **open-source software** released under the Apache 2.0 license. All features are free to use, self-host, and modify. Enterprise support, compliance module mappings, and custom integrations are available by contacting sales@aegisgatesecurity.io.

| Edition | License | Features |
|---------|---------|----------|
| **Community** | Apache 2.0 | HTTP/MCP/A2A/ACP/Response scanning, 820 detection patterns (303 canonical + 517 detector adapter), 4 community compliance frameworks, in-memory + file persistence |


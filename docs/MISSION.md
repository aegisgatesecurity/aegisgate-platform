# AegisGate Mission

## Mission Statement

**Secure every AI interaction. Prove it.**

## Scope

"Every AI interaction" means:

- **Inbound** — Detect and block attacks targeting AI systems: prompt injection,
  jailbreak attempts, evasion techniques, multi-turn attack patterns.
- **Outbound** — Prevent unauthorized data exfiltration: secrets, PII, credentials
  reaching AI providers or external endpoints the customer didn't authorize.
- **Tool boundary** — Secure MCP and agent-to-agent interactions: tool authorization,
  read-scope guards, output scanning, egress policy enforcement.
- **Response side** — Scan AI outputs for threats, leaked data, and policy violations.
- **Over time** — Detect behavioral drift, multi-turn attack sequences, and anomalous
  agent activity patterns.
- **Provable** — Every action audited. Compliance evidence, SARIF output, SIEM
  integration. Demonstrate to stakeholders that protection worked (or didn't).

## What we are NOT

- We are not the AI provider's content-moderation layer. Provider safety
  (toxicity, CSAM, self-harm, refusals) is the provider's domain.
- We are not trying to out-train the providers on their own models.
- We are not a "is this prompt an attack?" classifier as a standalone product.

## What this means for product decisions

Injection/jailbreak detection is part of securing the inbound interaction — it stays
in scope as a detection layer. But the enforcement priority is the tool-call/egress
boundary, because that's where customer data actually walks out. Detection without
enforcement is telemetry; enforcement without audit is trust.

## Ratified

2026-11-24 — supersedes the narrower "keeps data from reaching AI providers" framing
in research/MISSION-ALIGNMENT-2026-11-24.md.

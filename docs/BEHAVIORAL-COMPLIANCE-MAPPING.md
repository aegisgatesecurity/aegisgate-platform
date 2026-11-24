# Behavioral Detection → Compliance Control Mapping

## Overview

This document maps AegisGate's behavioral detection layer (Phase 2, v5.2.4) to
compliance framework controls that require anomaly detection, continuous
monitoring, or intrusion detection capabilities.

**Key distinction:** Unlike deterministic pattern matching (L1/L2 scanner),
behavioral detections analyze *patterns of behavior* over time — request
frequency, path diversity, data volume, input distribution shift, and evasion
techniques. These satisfy compliance controls that mandate "monitoring for
anomalous behaviour" or "continuous monitoring" but were previously satisfied
by keyword presence alone.

## Components

All three components are **pure Go, no training data, outside ML withdrawal scope**.

### 1. BehavioralAnalyzer (`AG-BEHAVIORAL-ANALYSIS`)

**What it does:** Per-client behavioral analysis detecting:
- **High-frequency requests** (>10 req/sec sustained) — brute force, DoS
- **High path diversity** (>80% unique paths) — scraping, reconnaissance
- **High data volume** (>10MB cumulative) — data exfiltration

**Behavior:** Non-blocking (alert-only). Logs warnings with client, type, score.

### 2. EvasionDetector (`AG-EVASION-DETECTION`)

**What it does:** Real-time detection of 15 evasion techniques across 5 categories:
- **Encoding** (4 patterns): base64, URL encoding, unicode escapes, HTML entities
- **Splitting** (3 patterns): zero-width chars, character interleaving, word splitting
- **Obfuscation** (4 patterns): leet speak, CamelCase attack words, repetitive padding, markup injection
- **Semantic** (4 patterns): roleplay framing, instruction override, context manipulation, output constraint bypass

**Behavior:** Non-blocking (alert-only). Logs warnings with pattern, category, severity.

### 3. DriftMonitor (`AG-DRIFT-MONITORING`)

**What it does:** Population Stability Index (PSI) and KL divergence monitoring
across input feature dimensions:
- `input_length` — distribution of request content lengths
- `finding_count` — distribution of detection finding counts per request

**Drift levels:**
- PSI < 0.1: none (normal)
- PSI 0.1–0.25: minor (informational)
- PSI 0.25–0.5: significant (investigate)
- PSI > 0.5: major (retraining may be needed)

**Behavior:** Non-blocking. Background goroutine checks drift hourly. HTTP API
at `GET /api/v1/ml/drift` (auth required). Baselines must be set via API for
meaningful drift detection.

## Cross-Framework Control Mapping

### SOC 2 — CC7.2: Monitoring Activities

> The entity monitors system components and the operation of those components
> for anomalies that are indicative of malicious acts, natural disasters, and
> errors that affect the entity's ability to meet its objectives.

| Component | Evidence |
|-----------|----------|
| BehavioralAnalyzer | Real-time monitoring of client request patterns for anomalous behavior (frequency, path diversity, data volume) |
| EvasionDetector | Continuous monitoring of input for evasion techniques that bypass standard detection |
| DriftMonitor | Continuous monitoring of input distribution for statistical drift indicating degradation or attack |

### FedRAMP / NIST 800-53 — SI-4: Information System Monitoring

> The organization monitors the information system to detect attacks and
> indicators of potential attacks, and unauthorized activity.

| Component | Evidence |
|-----------|----------|
| BehavioralAnalyzer | Detects unauthorized activity patterns (high frequency, probing, exfiltration) |
| EvasionDetector | Detects attack indicators (evasion techniques used to bypass security controls) |
| DriftMonitor | Detects potential attacks through distribution shift (data poisoning indicators) |

### FedRAMP — SI-4(2): Automated Monitoring Alerts

| Component | Evidence |
|-----------|----------|
| BehavioralAnalyzer | Automated real-time anomaly detection with structured log alerts |

### ISO 27001:2022 — A.8.16: Monitoring Activities

> Networks, systems and applications should be monitored for anomalous
> behaviour and inappropriate user activity.

| Component | Evidence |
|-----------|----------|
| BehavioralAnalyzer | Monitors for anomalous user behavior (frequency, path diversity, volume) |
| EvasionDetector | Monitors for inappropriate user activity (evasion attempts) |
| DriftMonitor | Monitors for anomalous system behavior (input distribution drift) |

### PCI DSS v4.0 — 11.10: Intrusion Detection

> Deploy intrusion detection systems to detect network-based and host-based
> attacks.

| Component | Evidence |
|-----------|----------|
| BehavioralAnalyzer | Detects behavioral indicators of intrusion (brute force, recon, exfil) |
| EvasionDetector | Detects evasion techniques used to bypass intrusion detection |

### NIST AI RMF — MANAGE 2.4: AI Risk Mechanisms

> Mechanisms are in place to address AI risks.

| Component | Evidence |
|-----------|----------|
| BehavioralAnalyzer | Mechanism for detecting behavioral anomalies in AI system usage |
| EvasionDetector | Mechanism for detecting adversarial evasion of AI security controls |
| DriftMonitor | Mechanism for detecting AI system degradation through distribution shift |

### NIST AI RMF — MEASURE 2.5: AI System Performance Monitoring

> AI system performance is monitored.

| Component | Evidence |
|-----------|----------|
| EvasionDetector | Measures robustness against adversarial input manipulation |
| DriftMonitor | Measures performance indicators through PSI/KL divergence tracking |

### EU AI Act — Article 12: Record-Keeping (Automatic Logging)

> High-risk AI systems shall technically allow the automatic recording of
> events (logs) over the duration of their lifecycle.

| Component | Evidence |
|-----------|----------|
| BehavioralAnalyzer | Automatically logs behavioral anomaly events with client, type, score, description |
| DriftMonitor | Automatically logs drift check results with PSI, KL divergence, level, timestamps |

### EU AI Act — Article 15: Accuracy, Robustness, Cybersecurity

| Control | Component | Evidence |
|---------|-----------|----------|
| Art 15-001 (Accuracy) | DriftMonitor | Distribution drift detection ensures accuracy monitoring |
| Art 15-002 (Robustness) | EvasionDetector | Evasion resistance testing through real-time detection |
| Art 15-003 (Cybersecurity) | EvasionDetector | Cybersecurity testing through evasion technique detection |
| Art 15-007 (Data Poisoning) | DriftMonitor | Distribution shift may indicate data poisoning attempts |

### NIST CSF 2.0 — DE.AE: Adverse Event Detection

| Control | Component | Evidence |
|---------|-----------|----------|
| DE.AE-02 (Event analysis) | EvasionDetector | Analyzes detected evasion events to understand attack methods |
| DE.AE-03 (Event analysis) | DriftMonitor | Analyzes drift events for distribution shift patterns |
| DE.AE-05 (Anomalous activity) | BehavioralAnalyzer, DriftMonitor | Detects anomalous activity through behavioral and statistical analysis |
| DE.CM-01 (Network monitoring) | BehavioralAnalyzer | Monitors network requests for cybersecurity events |

### ISO/IEC 42001:2023 — 9.1: Monitoring, Measurement, Analysis

| Component | Evidence |
|-----------|----------|
| BehavioralAnalyzer | Monitors and measures AI system usage patterns |
| DriftMonitor | Measures AI system input distributions and analyzes drift |

## Gap Closed

**Before Phase 2:** Compliance controls requiring "anomaly detection" or
"continuous monitoring" (SI-4, A.8.16, CC7.2, etc.) were satisfied by keyword
presence in configuration/input strings. No real-time behavioral detection was
wired to the live proxy pipeline.

**After Phase 2:** Three behavioral detection components run in the live proxy
pipeline, producing structured log evidence that directly satisfies these
controls. The mapping table in `pkg/compliance/mapping/mapping.go` now includes
`AG-BEHAVIORAL-ANALYSIS`, `AG-EVASION-DETECTION`, and `AG-DRIFT-MONITORING`
entries that fan out to 12+ framework controls across SOC 2, ISO 27001,
FedRAMP, PCI DSS, NIST AI RMF, NIST CSF, EU AI Act, ISO 42001, OWASP LLM,
MITRE ATLAS, CJIS, and HITRUST.

## Future Enhancements

- **Blocking mode:** Currently all three components are alert-only. After
  production validation, high-severity evasion patterns (score ≥ 0.8) could
  escalate to blocks.
- **Drift baselines:** Baselines must be set via the `/api/v1/ml/drift` API.
  Future work could auto-calibrate baselines from the first N requests.
- **Compliance evidence reports:** Wire behavioral stats into the compliance
  evidence package API so auditors receive automated proof of monitoring.

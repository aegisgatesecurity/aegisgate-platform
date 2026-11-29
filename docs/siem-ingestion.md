# SIEM Ingestion Guide

How to get AegisGate Platform audit and enforcement events into your SIEM.
Applies to AegisGate Platform v6.0.0+. SIEM fan-out is a **Professional+**
tier feature; Community and Developer tiers record events to the internal
audit ring buffer and Postgres only.

---

## 1. Where the events are

Every proxy enforcement action (request-side scanner/ATLAS/detector blocks,
response-guard blocks, rate limits) fans out to **three pipelines**:

| Pipeline | Destination | Contents |
|---|---|---|
| Audit trail | `audit_entries` (Postgres) + XChaCha20-encrypted audit file | Append-only, hash-chained (tamper-evident), tenant-scoped |
| Correlation | `correlation_events` (Postgres) | Normalized security events for the Lens correlation engine |
| SIEM | Ring buffer → dispatcher → configured platforms | RFC 5424 syslog, CEF, LEEF, or JSON per platform |

## 2. Configuration

```yaml
siem:
  enabled: true
  poll_interval: 5s        # ring buffer poll cadence (default 5s)
  batch_size: 100         # max event summaries per poll (default 100)
  source: aegisgate       # source field on every event (default)
  buffer_max_size: 10000  # internal dispatcher buffer (default 10000)
  platforms:
    - platform: splunk        # splunk | elasticsearch | qradar | sentinel |
      enabled: true          # sumologic | logrhythm | cloudwatch |
      format: cef            # securityhub | arcsight | syslog | custom
      endpoint: "https://splunk.example.com:8088"
      # auth, retry and per-platform settings: see pkg/platformconfig
    - platform: syslog
      enabled: true
      format: syslog          # RFC 5424 structured syslog
      endpoint: "tcp://siem.example.com:6514"  # TLS per RFC 5425
```

## 3. Event schema (`logging.Event`)

| Field | JSON key | Example | Notes |
|---|---|---|---|
| Time | `time` | RFC 3339 UTC | Set at ring-buffer add time if omitted |
| ID | `id` | `evt_1795933933135385088_http` | Unique per event |
| Type | `type` | `security_block`, `response_scan` | Event taxonomy |
| Action | `action` | `block`, `allow` | Enforcement decision |
| Severity | `severity` | `critical`, `high`, `medium`, `low`, `info` | |
| Message | `message` | `proxy blocked secrets: secrets/critical data detected` | Human-readable; carries classification, never payload content |
| Source IP | `sourceIP` | Client address of the offending request | |
| Threat type | `threatType` | `secrets`, `atlas`, `prompt_injection` | Reason family |
| Pattern | `pattern` | Request path / matched rule context | |
| Framework refs | `frameworkRefs` | `mitre_atlas`, `nist_ai_rmf`, `owasp_llm`, `cwe`, `cve` | Precomputed cross-references |

**Content hygiene:** audit and SIEM events carry the detection
*classification* (e.g. `secrets/critical data detected`), never the matched
payload. A blocked API key does not enter the SIEM pipeline.

## 4. Field mapping

### Elastic Common Schema (ECS)

| AegisGate | ECS field |
|---|---|
| `time` | `@timestamp` |
| `id` | `event.id` |
| `type` | `event.category` / `event.action` |
| `action` | `event.outcome` (`block` → `failure` with `event.action: denied`) |
| `severity` | `event.severity` (map: critical=99, high=73, medium=47, low=21, info=7) |
| `message` | `message` |
| `sourceIP` | `source.ip` / `source.address` |
| `threatType` | `rule.name` |
| `frameworkRefs.mitre_atlas` | `threat.technique.id` |

### CEF (ArcSight and compatible)

```
CEF:0|AegisGate|Security Platform|6.0.0|<threatType>|<message>|<severity 0-10>|
  src=<sourceIP> request=<path> cs1=<reason> cs1Label=BlockReason
  cat=<type> outcome=blocked
```

### LEEF (QRadar)

```
LEEF:1.0|AegisGate|Security Platform|6.0.0|<threatType>|
  src=<sourceIP> eventType=<type> sev=<0-10> msg=<message> request=<path>
```

### Microsoft Sentinel

Ingest via syslog (AMA/DCR) or the CEF connector; map `sourceIP` →
`SourceIP`, `threatType` → `AttackTechnique`, `type` → `Category`.

## 5. Postgres fallback (any tier)

For deployments without SIEM fan-out, query directly:

```sql
SELECT timestamp, level, event_type, message, source, data, tenant_id
FROM audit_entries
WHERE event_type = 'security.block'
ORDER BY timestamp DESC;
```

`data` is always a JSON object and `compliance_tags` always a JSON array
(guaranteed since v6.0.0). Rows are hash-chained; integrity can be verified
via the compliance audit API (`VerifyIntegrity`).

## 6. Integrity and retention

- **Tamper evidence:** every audit entry chains `hash`/`previous_hash`;
  `VerifyChainIntegrity()` / `VerifyIntegrity()` report any break.
- **At rest:** Postgres rows are tenant-scoped (RLS); the audit file is
  XChaCha20-encrypted with per-entry-salt PBKDF2 (600K iterations).
- **Timestamps:** RFC 3339, UTC.
- **Retention:** configured via the platform retention policy
  (`RetentionPeriod`); SIEM-side retention follows your SIEM's norms.

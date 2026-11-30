"""Regenerated SDK wire types — 2026-11-30 type-drift alignment.

These six families replace the drifted definitions earlier in
models/__init__.py, which were written against designed-but-never-built
wire formats and decoded ZERO fields of real server responses. They are
imported LAST in __init__.py so they shadow the old definitions; the old
definitions remain in place for reference until the next SDK major
version removes them.

Wire sources (verified against server source):
- scan:      cmd/aegisgate-platform/scan_http.go + pkg/output/json.go
- audit:     pkg/audit/handler.go + pkg/logging/types.go
- compliance: pkg/compliance/api.go (camelCase scan envelope)
- bridge:    cmd/aegisgate-platform/main.go:2721-2730
- attestation: pkg/attestation/attestation.go + attestation_subcommand.go
- incident:  pkg/incident/types.go (full 23-field wire)
"""

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional


@dataclass
class ScanRequest:
    """POST /api/v1/scan/artifact request body."""
    content: str
    path: str = ""
    min_severity: str = ""

    def to_dict(self) -> Dict[str, Any]:
        out: Dict[str, Any] = {"content": self.content, "path": self.path}
        if self.min_severity:
            out["min_severity"] = self.min_severity
        return out


@dataclass
class ScanFinding:
    """pkg/output/json.go jsonFinding."""
    artifact: str = ""
    artifact_class: str = ""
    rule_id: str = ""
    category: str = ""
    severity: str = ""
    confidence: float = 0.0
    message: str = ""
    line: int = 0
    column: int = 0
    end_line: int = 0

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "ScanFinding":
        return cls(
            artifact=data.get("artifact", ""),
            artifact_class=data.get("artifact_class", ""),
            rule_id=data.get("rule_id", ""),
            category=data.get("category", ""),
            severity=data.get("severity", ""),
            confidence=float(data.get("confidence", 0.0)),
            message=data.get("message", ""),
            line=int(data.get("line", 0)),
            column=int(data.get("column", 0)),
            end_line=int(data.get("end_line", 0)),
        )


@dataclass
class ScanResult:
    """pkg/output/json.go jsonReport: {tool, scan, findings, stats}."""
    tool_name: str = ""
    tool_version: str = ""
    scan_root: str = ""
    scan_timestamp: str = ""
    scan_duration: str = ""
    findings: List[ScanFinding] = field(default_factory=list)
    files_scanned: int = 0
    files_with_findings: int = 0
    total_findings: int = 0
    ml_inferences: int = 0
    by_severity: Dict[str, int] = field(default_factory=dict)
    by_category: Dict[str, int] = field(default_factory=dict)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "ScanResult":
        tool = data.get("tool", {})
        scan = data.get("scan", {})
        stats = data.get("stats", {})
        return cls(
            tool_name=tool.get("name", ""),
            tool_version=tool.get("version", ""),
            scan_root=scan.get("root", ""),
            scan_timestamp=scan.get("timestamp", ""),
            scan_duration=scan.get("duration", ""),
            findings=[ScanFinding.from_dict(f) for f in data.get("findings", [])],
            files_scanned=int(stats.get("files_scanned", 0)),
            files_with_findings=int(stats.get("files_with_findings", 0)),
            total_findings=int(stats.get("total_findings", 0)),
            ml_inferences=int(stats.get("ml_inferences", 0)),
            by_severity=dict(stats.get("by_severity", {})),
            by_category=dict(stats.get("by_category", {})),
        )


@dataclass
class AuditEntry:
    """pkg/logging/types.go Event wire."""
    id: str = ""
    time: str = ""
    type: str = ""
    action: str = ""
    severity: str = ""
    message: str = ""
    sourceIP: str = ""
    destination: str = ""
    user: str = ""
    clientID: str = ""
    threatType: str = ""
    pattern: str = ""

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "AuditEntry":
        return cls(
            id=data.get("id", ""),
            time=data.get("time", ""),
            type=data.get("type", ""),
            action=data.get("action", ""),
            severity=data.get("severity", ""),
            message=data.get("message", ""),
            sourceIP=data.get("sourceIP", ""),
            destination=data.get("destination", ""),
            user=data.get("user", ""),
            clientID=data.get("clientID", ""),
            threatType=data.get("threatType", ""),
            pattern=data.get("pattern", ""),
        )


@dataclass
class AuditQueryResult:
    """pkg/audit/handler.go: {events, total, limit, offset}."""
    events: List[AuditEntry] = field(default_factory=list)
    total: int = 0
    limit: int = 0
    offset: int = 0

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "AuditQueryResult":
        return cls(
            events=[AuditEntry.from_dict(e) for e in data.get("events", [])],
            total=int(data.get("total", 0)),
            limit=int(data.get("limit", 0)),
            offset=int(data.get("offset", 0)),
        )


@dataclass
class ComplianceFrameworkResult:
    """pkg/compliance/scanner.go FrameworkScanResult."""
    framework: str = ""
    displayName: str = ""
    enforced: bool = False
    score: float = 0.0
    controlsTotal: int = 0
    controlsEnforced: int = 0
    compliancePct: float = 0.0
    implementationReady: bool = False

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "ComplianceFrameworkResult":
        return cls(
            framework=data.get("framework", ""),
            displayName=data.get("displayName", ""),
            enforced=bool(data.get("enforced", False)),
            score=float(data.get("score", 0.0)),
            controlsTotal=int(data.get("controlsTotal", 0)),
            controlsEnforced=int(data.get("controlsEnforced", 0)),
            compliancePct=float(data.get("compliancePct", 0.0)),
            implementationReady=bool(data.get("implementationReady", False)),
        )


@dataclass
class ComplianceReport:
    """pkg/compliance/api.go camelCase scan envelope."""
    customerTier: str = ""
    customerModules: List[str] = field(default_factory=list)
    frameworks: List[ComplianceFrameworkResult] = field(default_factory=list)
    overallScore: float = 0.0
    overallCompliancePct: float = 0.0
    generatedAt: str = ""
    scanDurationMs: int = 0
    hasLicense: bool = False
    licenseValid: bool = False

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "ComplianceReport":
        return cls(
            customerTier=data.get("customerTier", ""),
            customerModules=list(data.get("customerModules", [])),
            frameworks=[ComplianceFrameworkResult.from_dict(f)
                        for f in data.get("frameworks", [])],
            overallScore=float(data.get("overallScore", 0.0)),
            overallCompliancePct=float(data.get("overallCompliancePct", 0.0)),
            generatedAt=data.get("generatedAt", ""),
            scanDurationMs=int(data.get("scanDurationMs", 0)),
            hasLicense=bool(data.get("hasLicense", False)),
            licenseValid=bool(data.get("licenseValid", False)),
        )


@dataclass
class BridgeResult:
    """cmd/.../main.go:2721-2730 {enabled, total_requests, allowed, blocked}."""
    enabled: bool = False
    total_requests: int = 0
    allowed: int = 0
    blocked: int = 0

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "BridgeResult":
        return cls(
            enabled=bool(data.get("enabled", False)),
            total_requests=int(data.get("total_requests", 0)),
            allowed=int(data.get("allowed", 0)),
            blocked=int(data.get("blocked", 0)),
        )


@dataclass
class AttestationRequest:
    """POST /api/v1/attestation/verify — the raw signed Envelope."""
    id: str = ""
    type: str = ""
    issued_at: str = ""
    subject: str = ""
    issuer: str = ""
    payload: Dict[str, Any] = field(default_factory=dict)
    signature: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "type": self.type,
            "issued_at": self.issued_at,
            "subject": self.subject,
            "issuer": self.issuer,
            "payload": self.payload,
            "signature": self.signature,
        }


@dataclass
class AttestationResult:
    """cmd/.../attestation_subcommand.go buildVerifyResultJSON wire."""
    valid: bool = False
    type: str = ""
    subject: str = ""
    issuer: str = ""
    issued_at: str = ""
    valid_until: Optional[str] = None
    key_id: str = ""
    reason: str = ""

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "AttestationResult":
        return cls(
            valid=bool(data.get("valid", False)),
            type=data.get("type", ""),
            subject=data.get("subject", ""),
            issuer=data.get("issuer", ""),
            issued_at=data.get("issued_at", ""),
            valid_until=data.get("valid_until"),
            key_id=data.get("key_id", ""),
            reason=data.get("reason", ""),
        )


@dataclass
class IncidentCreate:
    """POST /api/v1/incidents — server accepts source/agent_id/session_id;
    assignee and metadata are silently dropped (drift fix 2026-11-30)."""
    title: str = ""
    description: str = ""
    severity: str = "low"
    source: str = "api"
    agent_id: str = ""
    session_id: str = ""
    tags: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        out: Dict[str, Any] = {
            "title": self.title,
            "description": self.description,
            "severity": self.severity,
            "source": self.source,
            "tags": self.tags,
        }
        if self.agent_id:
            out["agent_id"] = self.agent_id
        if self.session_id:
            out["session_id"] = self.session_id
        return out


@dataclass
class ComplianceMapping:
    """pkg/incident types.ComplianceMapping."""
    framework: str = ""
    control: str = ""

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "ComplianceMapping":
        return cls(framework=data.get("framework", ""),
                   control=data.get("control", ""))


@dataclass
class Incident:
    """pkg/incident/types.go — full 23-field wire."""
    id: str = ""
    title: str = ""
    description: str = ""
    severity: str = ""
    status: str = ""
    source: str = ""
    session_id: str = ""
    agent_id: str = ""
    correlation_event_ids: List[str] = field(default_factory=list)
    compliance_mappings: List[ComplianceMapping] = field(default_factory=list)
    playbook_id: str = ""
    escalation_policy_id: str = ""
    escalated_at: str = ""
    escalated_to: str = ""
    assignee: str = ""
    tags: List[str] = field(default_factory=list)
    metadata: Dict[str, str] = field(default_factory=dict)
    tenant_id: str = ""
    created_at: str = ""
    updated_at: str = ""
    resolved_at: str = ""
    closed_at: str = ""

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "Incident":
        return cls(
            id=data.get("id", ""),
            title=data.get("title", ""),
            description=data.get("description", ""),
            severity=data.get("severity", ""),
            status=data.get("status", ""),
            source=data.get("source", ""),
            session_id=data.get("session_id", ""),
            agent_id=data.get("agent_id", ""),
            correlation_event_ids=list(data.get("correlation_event_ids", [])),
            compliance_mappings=[ComplianceMapping.from_dict(m)
                                 for m in data.get("compliance_mappings", [])],
            playbook_id=data.get("playbook_id", ""),
            escalation_policy_id=data.get("escalation_policy_id", ""),
            escalated_at=data.get("escalated_at", ""),
            escalated_to=data.get("escalated_to", ""),
            assignee=data.get("assignee", ""),
            tags=list(data.get("tags", [])),
            metadata=dict(data.get("metadata", {})),
            tenant_id=data.get("tenant_id", ""),
            created_at=data.get("created_at", ""),
            updated_at=data.get("updated_at", ""),
            resolved_at=data.get("resolved_at", ""),
            closed_at=data.get("closed_at", ""),
        )


@dataclass
class AIBOMResult:
    """AIBOM endpoint responses. The server's generate endpoint returns
    a CycloneDX SBOM document and verify returns a verify envelope;
    until per-endpoint models are authored, the raw wire payload is
    preserved losslessly (P2 import fix, 2026-11-30)."""
    raw: Dict[str, Any] = field(default_factory=dict)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "AIBOMResult":
        return cls(raw=data)

    def to_dict(self) -> Dict[str, Any]:
        return self.raw

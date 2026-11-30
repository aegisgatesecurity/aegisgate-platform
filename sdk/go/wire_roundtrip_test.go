package aegisgate

import (
	"encoding/json"
	"testing"
)

// Round-trip pins for the regenerated wire types (2026-11-30 drift
// alignment). Each fixture is the SERVER's actual wire shape — decoding
// must populate fields losslessly.

func TestScanResultRoundTrip(t *testing.T) {
	fixture := `{"tool":{"name":"aegisgate","version":"6.0.0"},"scan":{"root":".","timestamp":"2026-11-30T00:00:00Z","duration":"10ms"},` +
		`"findings":[{"artifact":"app.py","artifact_class":"file","rule_id":"secret_aws_key","category":"secret","severity":"critical","confidence":0.95,"message":"AWS key","line":3,"column":1,"end_line":3}],` +
		`"stats":{"files_scanned":1,"files_with_findings":1,"total_findings":1,"ml_inferences":0,"by_severity":{"critical":1},"by_category":{"secret":1}}}`
	var r ScanResult
	if err := json.Unmarshal([]byte(fixture), &r); err != nil {
		t.Fatal(err)
	}
	if r.Tool.Name != "aegisgate" || r.Stats.TotalFindings != 1 || r.Findings[0].RuleID != "secret_aws_key" || r.Findings[0].EndLine != 3 {
		t.Fatalf("scan round-trip lossy: %+v %+v %+v", r.Tool, r.Stats, r.Findings)
	}
}

func TestAuditEntryRoundTrip(t *testing.T) {
	fixture := `{"events":[{"id":"e1","time":"2026-11-30T00:00:00Z","type":"security_block","action":"block","severity":"critical","message":"blocked","user":"u","threatType":"pii"}],"total":1,"limit":10,"offset":0}`
	var r AuditQueryResult
	if err := json.Unmarshal([]byte(fixture), &r); err != nil {
		t.Fatal(err)
	}
	if len(r.Events) != 1 || r.Events[0].ThreatType != "pii" || r.Total != 1 || r.Limit != 10 {
		t.Fatalf("audit round-trip lossy: %+v", r)
	}
}

func TestComplianceReportRoundTrip(t *testing.T) {
	fixture := `{"customerTier":"enterprise","customerModules":["m"],"frameworks":[{"framework":"hipaa","displayName":"HIPAA","enforced":true,"score":80,"controlsTotal":10,"controlsEnforced":8,"compliancePct":80,"implementationReady":true}],"overallScore":80,"overallCompliancePct":80,"generatedAt":"2026-11-30T00:00:00Z","scanDurationMs":5,"hasLicense":true,"licenseValid":true}`
	var r ComplianceReport
	if err := json.Unmarshal([]byte(fixture), &r); err != nil {
		t.Fatal(err)
	}
	if r.CustomerTier != "enterprise" || r.Frameworks[0].ControlsTotal != 10 || r.OverallCompliancePct != 80 {
		t.Fatalf("compliance round-trip lossy: %+v", r)
	}
}

func TestBridgeResultRoundTrip(t *testing.T) {
	for _, fx := range []string{`{"enabled":true,"total_requests":10,"allowed":8,"blocked":2}`, `{"enabled":false}`} {
		var r BridgeResult
		if err := json.Unmarshal([]byte(fx), &r); err != nil {
			t.Fatal(err)
		}
		if !r.Enabled && fx == `{"enabled":true,"total_requests":10,"allowed":8,"blocked":2}` {
			t.Fatal("bridge enabled lost")
		}
	}
}

func TestAttestationResultRoundTrip(t *testing.T) {
	fixture := `{"valid":true,"type":"model.provenance.v1","subject":"aegisgate://model/m1","issuer":"inst:k1","issued_at":"2026-11-30T00:00:00Z","key_id":"k1"}`
	var r AttestationResult
	if err := json.Unmarshal([]byte(fixture), &r); err != nil {
		t.Fatal(err)
	}
	if !r.Valid || r.Subject != "aegisgate://model/m1" || r.KeyID != "k1" {
		t.Fatalf("attestation round-trip lossy: %+v", r)
	}
}

func TestIncidentRoundTrip(t *testing.T) {
	fixture := `{"id":"i1","title":"t","description":"d","severity":"high","status":"open","source":"api","session_id":"s1","agent_id":"a1","correlation_event_ids":["e1"],"compliance_mappings":[{"framework":"pci","control":"10.6"}],"tenant_id":"t1","created_at":"2026-11-30T00:00:00Z"}`
	var i Incident
	if err := json.Unmarshal([]byte(fixture), &i); err != nil {
		t.Fatal(err)
	}
	if i.CorrelationEventIDs[0] != "e1" || i.ComplianceMappings[0].Framework != "pci" || i.SessionID != "s1" || i.TenantID != "t1" {
		t.Fatalf("incident round-trip lossy: %+v", i)
	}
}

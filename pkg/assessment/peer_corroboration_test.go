package assessment

import (
	"context"
	"testing"
	"time"

	ioc "github.com/aegisgatesecurity/aegisgate-platform/pkg/ioc"
)

// Coverage 95% stretch: the deeper corroboration lift — peer-sourced
// and external-source gap IOCs must register as corroborated (1),
// self-sourced ones must not (0). Seeds the store at the exact
// fingerprint checkGapCorroboration computes.
func TestCheckGapCorroborationPeerAndExternal(t *testing.T) {
	sr := ScenarioResult{ScenarioID: "gap-peer-1", OWASP: "LLM01"}

	// Compute the same fingerprint the feedback loop derives.
	d := ioc.Detection{
		Type:                "assessment_gap",
		Severity:            ioc.Severity(owaspSeverity(sr.OWASP)),
		Pattern:             "assessment_gap:" + sr.ScenarioID,
		ThreatType:          sr.OWASP,
		ComplianceFramework: "OWASP_LLM_Top10",
		ComplianceControl:   sr.OWASP,
	}
	fp := ioc.Fingerprint(d)
	if fp == "" {
		t.Skip("fingerprint empty — detection fields incomplete")
	}

	mk := func(source string) *ioc.IOC {
		return &ioc.IOC{
			Fingerprint: fp,
			Type:        ioc.IOCTypeComplianceViolation,
			Severity:    ioc.Severity(owaspSeverity(sr.OWASP)),
			Count:       1,
			FirstSeen:   time.Now(),
			LastSeen:    time.Now(),
			Source:      source,
		}
	}

	// Peer-sourced: corroborated (1).
	store := ioc.NewStoreAdapter(newTestIOCStore(t))
	seeded, err := store.Observe(context.Background(), *mk("peer:us-west-2:instance-a"))
	if err != nil {
		t.Fatalf("seed peer: %v", err)
	}
	_ = seeded
	fb := NewIOCFeedbackLoop(DefaultIOCFeedbackConfig(), store)
	if got := fb.checkGapCorroboration(sr); got != 1 {
		t.Fatalf("peer source must corroborate, got %d", got)
	}

	// External source with weight >= 0.5: corroborated (1).
	store2 := ioc.NewStoreAdapter(newTestIOCStore(t))
	if _, err := store2.Observe(context.Background(), *mk("external:Mandiant:flash:0.9")); err != nil {
		t.Fatalf("seed external: %v", err)
	}
	fb2 := NewIOCFeedbackLoop(DefaultIOCFeedbackConfig(), store2)
	if got := fb2.checkGapCorroboration(sr); got != 1 {
		t.Fatalf("high-weight external source must corroborate, got %d", got)
	}

	// Self-sourced (assessment): not corroborated (0).
	store3 := ioc.NewStoreAdapter(newTestIOCStore(t))
	if _, err := store3.Observe(context.Background(), *mk("assessment")); err != nil {
		t.Fatalf("seed self: %v", err)
	}
	fb3 := NewIOCFeedbackLoop(DefaultIOCFeedbackConfig(), store3)
	if got := fb3.checkGapCorroboration(sr); got != 0 {
		t.Fatalf("self source must not corroborate, got %d", got)
	}
}

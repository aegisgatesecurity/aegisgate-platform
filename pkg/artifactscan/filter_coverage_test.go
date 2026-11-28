// SPDX-License-Identifier: Apache-2.0
// artifactscan residual coverage: filterBySeverity + ScanArtifacts
// min-severity and progress paths.

package artifactscan

import (
	"testing"

	platformdetectors "github.com/aegisgatesecurity/aegisgate-platform/pkg/detectors"
	"github.com/aegisgatesecurity/aegisgate-platform/pkg/scanner"

	platformartifacts "github.com/aegisgatesecurity/aegisgate-platform/pkg/artifacts"

	"github.com/aegisgatesecurity/aegisgate-platform/pkg/config"
)

func TestFilterBySeverity(t *testing.T) {
	findings := []scanner.GitFinding{
		{Severity: platformdetectors.SeverityCritical},
		{Severity: platformdetectors.SeverityHigh},
		{Severity: platformdetectors.SeverityMedium},
		{Severity: platformdetectors.SeverityLow},
		{Severity: platformdetectors.SeverityInfo},
	}

	if got := filterBySeverity(findings, platformdetectors.SeverityHigh); len(got) != 2 {
		t.Errorf("min=high: kept %d, want 2 (critical+high)", len(got))
	}
	if got := filterBySeverity(findings, platformdetectors.SeverityInfo); len(got) != 5 {
		t.Errorf("min=info: kept %d, want 5", len(got))
	}
	if got := filterBySeverity(findings, "bogus-severity"); len(got) != 5 {
		t.Errorf("min=unknown: kept %d, want all (no filtering)", len(got))
	}
	if got := filterBySeverity(nil, platformdetectors.SeverityHigh); got != nil {
		t.Errorf("nil findings: %v", got)
	}
}

// ScanArtifacts with MinSeverity set exercises the severity filter
// through the public path, and the progress callback fires per artifact.
func TestScanArtifacts_MinSeverityAndProgress(t *testing.T) {
	e := New()
	arts := []platformartifacts.Artifact{
		artWith(`aws_secret_access_key = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"`, "a.py"),
		artWith("nothing suspicious here\n", "b.md"),
	}
	calls := 0
	opts := config.ScanOptions{MinSeverity: platformdetectors.SeverityHigh}
	report := e.ScanArtifacts(arts, opts, nil, func(done, total int) { calls++ })
	if calls == 0 {
		t.Error("progress callback never fired")
	}
	for _, f := range report.Findings {
		switch f.Severity {
		case platformdetectors.SeverityCritical, platformdetectors.SeverityHigh:
		default:
			t.Errorf("finding below MinSeverity leaked: %v", f.Severity)
		}
	}
	// A MinSeverity of Info keeps everything.
	reportAll := e.ScanArtifacts(arts, config.ScanOptions{MinSeverity: platformdetectors.SeverityInfo}, nil, nil)
	if reportAll.Stats.TotalFindings < report.Stats.TotalFindings {
		t.Error("filtered report has more findings than unfiltered")
	}
}

// SPDX-License-Identifier: Apache-2.0
// Tests for the file-based SARIF formatter (Phase 1D wiring).

package output

import (
	"encoding/json"
	"testing"

	platformartifacts "github.com/aegisgatesecurity/aegisgate-platform/pkg/artifacts"
	platformdetectors "github.com/aegisgatesecurity/aegisgate-platform/pkg/detectors"
	"github.com/aegisgatesecurity/aegisgate-platform/pkg/scanner"
)

func sarifFixtureReport() *Report {
	return &Report{
		Findings: []scanner.GitFinding{
			{
				Artifact:    "config/prod.yml",
				RuleID:      "secret_aws_key",
				Category:    "secret_aws_key",
				Severity:    platformdetectors.SeverityCritical,
				Message:     "critical: detected secret_aws_key pattern",
				Line:        42,
				Column:      10,
				EndLine:     42,
				EndColumn:   30,
				MatchedText: "AKIAIOSFODNN7EXAMPLE",
			},
			{
				Artifact:       "docs/notes.md",
				RuleID:         "entropy_high_string",
				Category:       "entropy",
				Severity:       platformdetectors.SeverityMedium,
				Message:        "High-entropy string detected",
				Line:           3,
				DetectionLayer: "entropy",
			},
		},
	}
}

func TestFormatSARIF_ValidStructure(t *testing.T) {
	out, err := FormatSARIF(sarifFixtureReport(), "5.3.0")
	if err != nil {
		t.Fatalf("FormatSARIF: %v", err)
	}

	var log sarifLog
	if err := json.Unmarshal(out, &log); err != nil {
		t.Fatalf("output is not valid JSON: %v", err)
	}
	if log.Version != "2.1.0" {
		t.Errorf("version = %q, want 2.1.0", log.Version)
	}
	if len(log.Runs) != 1 {
		t.Fatalf("runs = %d, want 1", len(log.Runs))
	}
	run := log.Runs[0]
	if run.Tool.Driver.Name != "aegisgate-platform" {
		t.Errorf("driver name = %q", run.Tool.Driver.Name)
	}
	if run.Tool.Driver.Version != "5.3.0" {
		t.Errorf("driver version = %q", run.Tool.Driver.Version)
	}
	if len(run.Results) != 2 {
		t.Fatalf("results = %d, want 2", len(run.Results))
	}

	// First result: precise location.
	r0 := run.Results[0]
	if r0.RuleID != "secret_aws_key" {
		t.Errorf("ruleId = %q", r0.RuleID)
	}
	if r0.Level != "error" {
		t.Errorf("critical severity must map to error, got %q", r0.Level)
	}
	loc := r0.Locations[0].PhysicalLocation
	if loc.ArtifactLocation.URI != "config/prod.yml" {
		t.Errorf("uri = %q", loc.ArtifactLocation.URI)
	}
	if loc.Region.StartLine != 42 || loc.Region.StartColumn != 10 {
		t.Errorf("region = %+v", loc.Region)
	}
	if r0.PartialFingerprints.PrimaryLocationLineHash == "" {
		t.Error("partialFingerprint required for GitHub dedup")
	}

	// Second result: medium severity → warning.
	if run.Results[1].Level != "warning" {
		t.Errorf("medium severity must map to warning, got %q", run.Results[1].Level)
	}

	// Rules must be present, deduped, and sorted.
	if len(run.Tool.Driver.Rules) != 2 {
		t.Errorf("rules = %d, want 2 (deduped per rule ID)", len(run.Tool.Driver.Rules))
	}
	for i := 1; i < len(run.Tool.Driver.Rules); i++ {
		if run.Tool.Driver.Rules[i-1].ID > run.Tool.Driver.Rules[i].ID {
			t.Error("rules must be sorted by ID for deterministic output")
		}
	}
}

func TestFormatSARIF_EmptyReport(t *testing.T) {
	out, err := FormatSARIF(&Report{}, "5.3.0")
	if err != nil {
		t.Fatalf("FormatSARIF: %v", err)
	}
	var log sarifLog
	if err := json.Unmarshal(out, &log); err != nil {
		t.Fatalf("output is not valid JSON: %v", err)
	}
	if len(log.Runs[0].Results) != 0 {
		t.Errorf("expected zero results, got %d", len(log.Runs[0].Results))
	}
}

func TestArtifactClassToSARIFTags(t *testing.T) {
	if got := ArtifactClassToSARIFTags(platformartifacts.ClassRAGDocument); len(got) != 2 {
		t.Errorf("RAG tags = %v", got)
	}
	if got := ArtifactClassToSARIFTags(platformartifacts.ArtifactClass("unknown")); got[0] != "generic" {
		t.Errorf("unknown class tags = %v", got)
	}
}

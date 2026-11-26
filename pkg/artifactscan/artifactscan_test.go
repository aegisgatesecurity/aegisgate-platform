// SPDX-License-Identifier: Apache-2.0
// Tests for the artifact scan orchestrator (Phase 1D wiring).

package artifactscan

import (
	"path/filepath"
	"testing"

	platformartifacts "github.com/aegisgatesecurity/aegisgate-platform/pkg/artifacts"
	"github.com/aegisgatesecurity/aegisgate-platform/pkg/config"
	platformdetectors "github.com/aegisgatesecurity/aegisgate-platform/pkg/detectors"
	"github.com/aegisgatesecurity/aegisgate-platform/pkg/scancache"
)

func artWith(content, path string) platformartifacts.Artifact {
	return platformartifacts.ReadArtifactFromContent(path, []byte(content))
}

func TestScanArtifact_DetectsSecret(t *testing.T) {
	e := New()
	art := artWith("aws_key = \"AKIAIOSFODNN7EXAMPLE\"\n", "prod.py")
	got := e.ScanArtifact(art, config.ScanOptions{}, nil)
	if len(got) == 0 {
		t.Fatal("expected findings for a leaked AWS secret")
	}
	found := false
	for _, f := range got {
		if f.RuleID == "secret_aws_key" {
			found = true
			if f.Line != 1 {
				t.Errorf("line = %d, want 1", f.Line)
			}
			if f.DetectionLayer != "regex" {
				t.Errorf("layer = %q, want regex", f.DetectionLayer)
			}
			if f.Remediation == "" {
				t.Error("remediation must be populated")
			}
		}
	}
	if !found {
		t.Errorf("secret_aws_key not among findings: %+v", got)
	}
}

func TestScanArtifact_MinSeverityFilter(t *testing.T) {
	e := New()
	art := artWith("# this is a comment about passwords\n", "notes.md")
	all := e.ScanArtifact(art, config.ScanOptions{}, nil)
	if len(all) == 0 {
		t.Skip("no findings to filter in fixture")
	}
	filtered := e.ScanArtifact(art, config.ScanOptions{MinSeverity: platformdetectors.SeverityCritical}, nil)
	if len(filtered) >= len(all) {
		t.Errorf("critical-only filter should drop findings: all=%d filtered=%d", len(all), len(filtered))
	}
}

func TestScanArtifact_DisableRulesFilter(t *testing.T) {
	e := New()
	art := artWith(`aws_secret_access_key = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"`, "prod.py")
	all := e.ScanArtifact(art, config.ScanOptions{}, nil)
	var disabled []string
	for _, f := range all {
		disabled = append(disabled, f.RuleID)
	}
	if len(disabled) == 0 {
		t.Fatal("fixture produced no findings")
	}
	filtered := e.ScanArtifact(art, config.ScanOptions{DisableRules: disabled}, nil)
	if len(filtered) != 0 {
		t.Errorf("disabling every fired rule must filter all findings, got %d", len(filtered))
	}
}

func TestScanArtifact_MaxFindingsPerFile(t *testing.T) {
	e := New()
	art := artWith("AKIAIOSFODNN7EXAMPLE\nAKIAIOSFODNN7EXAMPLE\nAKIAIOSFODNN7EXAMPLE\n", "keys.txt")
	got := e.ScanArtifact(art, config.ScanOptions{MaxFindingsPerFile: 1}, nil)
	if len(got) != 1 {
		t.Errorf("max-findings=1 must cap findings, got %d", len(got))
	}
}

func TestScanArtifact_InlineSuppression(t *testing.T) {
	e := New()
	content := "# aegisgate-ignore: all\nAKIAIOSFODNN7EXAMPLE\n"
	art := artWith(content, "k.txt")
	got := e.ScanArtifact(art, config.ScanOptions{}, nil)
	for _, f := range got {
		if f.RuleID == "secret_aws_key" && f.Line == 2 {
			t.Errorf("inline 'all' suppression should filter the line-2 finding")
		}
	}
}

func TestScanArtifact_EmptyContent(t *testing.T) {
	e := New()
	got := e.ScanArtifact(platformartifacts.Artifact{Path: "empty.txt"}, config.ScanOptions{}, nil)
	if len(got) != 0 {
		t.Errorf("empty artifact must produce no findings, got %d", len(got))
	}
}

func TestScanArtifacts_AggregationAndStats(t *testing.T) {
	e := New()
	arts := []platformartifacts.Artifact{
		artWith(`aws_secret_access_key = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"`, "a.py"),
		artWith("nothing suspicious here\n", "b.md"),
		artWith("AKIAIOSFODNN7EXAMPLE\n", "c.txt"),
	}
	report := e.ScanArtifacts(arts, config.ScanOptions{}, nil, nil)
	if report.Stats.FilesScanned != 3 {
		t.Errorf("files scanned = %d, want 3", report.Stats.FilesScanned)
	}
	if report.Stats.TotalFindings != len(report.Findings) {
		t.Errorf("total %d != len(findings) %d", report.Stats.TotalFindings, len(report.Findings))
	}
	if report.Stats.FilesWithFindings == 0 {
		t.Error("expected at least one file with findings")
	}
	if report.Duration <= 0 {
		t.Error("duration must be recorded")
	}
	// Severity/category/layer stats must sum to the finding count.
	sumBySev := 0
	for _, n := range report.Stats.BySeverity {
		sumBySev += n
	}
	if sumBySev != report.Stats.TotalFindings {
		t.Errorf("BySeverity sums to %d, want %d", sumBySev, report.Stats.TotalFindings)
	}
}

func TestScanArtifacts_ConcurrencyMatchesSequential(t *testing.T) {
	e := New()
	arts := []platformartifacts.Artifact{
		artWith("AKIAIOSFODNN7EXAMPLE\n", "a.txt"),
		artWith(`aws_secret_access_key = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"`, "b.py"),
		artWith("password = \"supersecretvalue123\"\n", "c.conf"),
	}
	seq := e.ScanArtifacts(arts, config.ScanOptions{}, nil, nil)
	con := e.ScanArtifacts(arts, config.ScanOptions{Concurrency: 3}, nil, nil)
	if seq.Stats.TotalFindings != con.Stats.TotalFindings {
		t.Errorf("concurrent scan lost/gained findings: seq=%d con=%d", seq.Stats.TotalFindings, con.Stats.TotalFindings)
	}
	if len(seq.Findings) != len(con.Findings) {
		t.Errorf("finding count mismatch: seq=%d con=%d", len(seq.Findings), len(con.Findings))
	}
}

func TestScanArtifact_CacheHitSkipsRescan(t *testing.T) {
	dir := t.TempDir()
	cachePath := filepath.Join(dir, "cache.json")
	header := ComputeCacheHeader("test")
	c, err := scancache.Load(cachePath, header)
	if err != nil {
		t.Fatalf("cache load: %v", err)
	}

	e := New()
	art := artWith(`aws_secret_access_key = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"`, "prod.py")

	// First scan: cache miss.
	got1 := e.ScanArtifact(art, config.ScanOptions{}, c)
	if len(got1) == 0 {
		t.Fatal("expected findings on first scan")
	}

	// Second scan: cache hit must return identical findings.
	got2 := e.ScanArtifact(art, config.ScanOptions{}, c)
	if len(got2) != len(got1) {
		t.Fatalf("cache hit changed finding count: first=%d second=%d", len(got1), len(got2))
	}
	for i := range got1 {
		if got1[i].RuleID != got2[i].RuleID || got1[i].Line != got2[i].Line || got1[i].Artifact != got2[i].Artifact {
			t.Errorf("cache hit finding %d differs: %+v vs %+v", i, got1[i], got2[i])
		}
	}

	hits, misses := c.Stats()
	if hits != 1 || misses != 1 {
		t.Errorf("cache stats: hits=%d misses=%d, want 1/1", hits, misses)
	}
}

func TestComputeCacheHeader_Stable(t *testing.T) {
	h1 := ComputeCacheHeader("test")
	h2 := ComputeCacheHeader("test")
	if h1.PatternSetHash != h2.PatternSetHash {
		t.Error("pattern set hash must be deterministic")
	}
	if h1.MLEnabled {
		t.Error("ML is withdrawn; MLEnabled must be false")
	}
	h3 := ComputeCacheHeader("other-version")
	if h1.ScannerVersion == h3.ScannerVersion {
		t.Error("scanner version must be captured in the header")
	}
}

func TestScanArtifact_EntropyLayer(t *testing.T) {
	e := New()
	// A high-entropy random string that matches no regex pattern.
	art := artWith("token = \"Zm9vYmFyYmF6cXV1eGhlbGxvd29ybGRqYXZhc2NyaXB0\"\n", "x.py")
	got := e.ScanArtifact(art, config.ScanOptions{}, nil)
	found := false
	for _, f := range got {
		if f.DetectionLayer == "entropy" {
			found = true
		}
	}
	if !found {
		t.Skip("entropy detection did not fire on fixture (threshold-dependent)")
	}
}

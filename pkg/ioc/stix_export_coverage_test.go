// SPDX-License-Identifier: Apache-2.0
// AegisGate Platform — STIX Export / Conversion Coverage Tests
//
// Covers the STIX exporter's negative paths (nil inputs, path
// traversal, unwritable targets, failing writers) and the IOC ↔
// STIX conversion branches, with round-trip assertions for the
// happy paths.
package ioc

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// failWriter is an io.Writer that always errors (drives the encoder
// error branches in the exporters).
type failWriter struct{}

func (failWriter) Write(p []byte) (int, error) {
	return 0, errors.New("covtest: write failure")
}

func TestSTIXExporter_NegativePaths(t *testing.T) {
	exp := NewSTIXExporter(STIXExportConfig{})
	b := NewBundle("covtest")
	dir := t.TempDir()
	okPath := filepath.Join(dir, "out.json")

	// nil bundle / empty path / path traversal are rejected up front.
	if err := exp.ExportToSTIX(nil, okPath); err == nil {
		t.Error("ExportToSTIX(nil bundle): expected error")
	}
	if err := exp.ExportToSTIX(b, ""); err == nil {
		t.Error("ExportToSTIX(empty path): expected error")
	}
	if err := exp.ExportToSTIX(b, "../escape.json"); err == nil ||
		!strings.Contains(err.Error(), "path traversal") {
		t.Errorf("ExportToSTIX(traversal): %v", err)
	}
	if err := exp.ExportToJSONLines(nil, okPath); err == nil {
		t.Error("ExportToJSONLines(nil bundle): expected error")
	}
	if err := exp.ExportToJSONLines(b, ""); err == nil {
		t.Error("ExportToJSONLines(empty path): expected error")
	}
	if err := exp.ExportToJSONLines(b, "../../escape.jsonl"); err == nil {
		t.Error("ExportToJSONLines(traversal): expected error")
	}

	// Writers: nil bundle, nil writer, and failing writer.
	if err := exp.ExportToSTIXWriter(nil, os.Stdout); err == nil {
		t.Error("ExportToSTIXWriter(nil bundle): expected error")
	}
	if err := exp.ExportToSTIXWriter(b, nil); err == nil {
		t.Error("ExportToSTIXWriter(nil writer): expected error")
	}
	if err := exp.ExportToSTIXWriter(b, failWriter{}); err == nil {
		t.Error("ExportToSTIXWriter(failing writer): expected error")
	}
	if err := exp.ExportToJSONLinesWriter(nil, os.Stdout); err == nil {
		t.Error("ExportToJSONLinesWriter(nil bundle): expected error")
	}
	if err := exp.ExportToJSONLinesWriter(b, nil); err == nil {
		t.Error("ExportToJSONLinesWriter(nil writer): expected error")
	}
	// IOC-007 (fixed): ExportToJSONLinesWriter used to buffer all writes and
	// discard the deferred bw.Flush() error, silently accepting a failing
	// writer for small bundles. It now flushes explicitly and returns the
	// flush error.
	if err := exp.ExportToJSONLinesWriter(b, failWriter{}); err == nil ||
		!strings.Contains(err.Error(), "flush") {
		t.Errorf("ExportToJSONLinesWriter must surface flush errors (IOC-007 fixed): %v", err)
	}

	// An unwritable target directory must surface the create error.
	blocked := filepath.Join(dir, "blocked")
	if err := os.WriteFile(blocked, []byte("x"), 0o600); err != nil {
		t.Fatalf("seed blocker: %v", err)
	}
	if err := exp.ExportToSTIX(b, filepath.Join(blocked, "nested", "out.json")); err == nil {
		t.Error("ExportToSTIX under a file: expected error")
	}
	if err := exp.ExportToJSONLines(b, filepath.Join(blocked, "nested", "out.jsonl")); err == nil {
		t.Error("ExportToJSONLines under a file: expected error")
	}
}

func TestSTIXExporter_RoundTrips(t *testing.T) {
	dir := t.TempDir()
	pretty := NewSTIXExporter(STIXExportConfig{PrettyPrint: true})
	compact := NewSTIXExporter(STIXExportConfig{})
	b := NewBundle("covtest-rt")

	stixPath := filepath.Join(dir, "bundle.json")
	if err := pretty.ExportToSTIX(b, stixPath); err != nil {
		t.Fatalf("ExportToSTIX: %v", err)
	}
	raw, err := os.ReadFile(stixPath)
	if err != nil {
		t.Fatalf("read back: %v", err)
	}
	if !strings.Contains(string(raw), `"type"`) {
		t.Error("pretty export missing bundle envelope")
	}
	if !strings.Contains(string(raw), "\n") {
		t.Error("PrettyPrint output must be indented")
	}

	jsonlPath := filepath.Join(dir, "bundle.jsonl")
	if err := compact.ExportToJSONLines(b, jsonlPath); err != nil {
		t.Fatalf("ExportToJSONLines: %v", err)
	}
	lines, err := os.ReadFile(jsonlPath)
	if err != nil {
		t.Fatalf("read jsonl: %v", err)
	}
	if !strings.HasPrefix(string(lines), `{"type":"bundle"`) {
		t.Errorf("jsonl header wrong: %s", lines)
	}
}

func TestIOCToSTIXIndicator_Branches(t *testing.T) {
	if _, err := IOCToSTIXIndicator(nil); err == nil {
		t.Error("nil IOC: expected error")
	}
	if _, err := IOCToSTIXIndicator(&IOC{}); err == nil ||
		!strings.Contains(err.Error(), "invalid IOC") {
		t.Errorf("invalid IOC: %v", err)
	}

	// IOC-006 (fixed): the zero-timestamp fallback in
	// IOCToSTIXIndicator was dead code — IOC.Valid() (called first)
	// rejects any IOC with a zero FirstSeen or LastSeen. The dead
	// fallback was removed; zero-timestamp IOCs are the documented
	// contract and are rejected above.
	if _, err := IOCToSTIXIndicator(&IOC{
		Fingerprint: strings.Repeat("99", 32),
		Type:        IOCTypePromptInjection,
		Severity:    SeverityHigh,
		Count:       1,
		Source:      "covtest",
	}); err == nil || !strings.Contains(err.Error(), "invalid IOC") {
		t.Errorf("IOC with zero timestamps must be rejected: %v", err)
	}
	now := time.Now().UTC()
	ioc := IOC{
		Fingerprint: strings.Repeat("99", 32),
		Type:        IOCTypePromptInjection,
		Severity:    SeverityHigh,
		FirstSeen:   now,
		LastSeen:    now.Add(time.Hour),
		Count:       1,
		Source:      "covtest",
	}
	ind, err := IOCToSTIXIndicator(&ioc)
	if err != nil {
		t.Fatalf("IOCToSTIXIndicator: %v", err)
	}
	if ind.ValidFrom.Sub(now) > time.Minute {
		t.Errorf("ValidFrom must match FirstSeen, got %v", ind.ValidFrom)
	}

	// Fully specified IOC of another type.
	ioc2 := IOC{
		Fingerprint: strings.Repeat("77", 32),
		Type:        IOCTypeXSSDetected,
		Severity:    SeverityCritical,
		FirstSeen:   now,
		LastSeen:    now.Add(time.Hour),
		Count:       3,
		Source:      "covtest-src",
	}
	ind2, err := IOCToSTIXIndicator(&ioc2)
	if err != nil {
		t.Fatalf("IOCToSTIXIndicator: %v", err)
	}
	if ind2.ValidFrom.Sub(now) > time.Minute {
		t.Error("ValidFrom must match FirstSeen")
	}
}

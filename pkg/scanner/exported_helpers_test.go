// SPDX-License-Identifier: Apache-2.0
// Exported-helper wrappers + dialMCP coverage (Phase 1D wiring surface).

package scanner

import (
	"testing"

	platformdetectors "github.com/aegisgatesecurity/aegisgate-platform/pkg/detectors"
)

func TestExportedHelpers(t *testing.T) {
	content := "line one\nline two\nline three"
	if line, col := ByteOffsetToLineCol(content, 9); line != 2 || col != 1 {
		t.Errorf("ByteOffsetToLineCol(9) = %d,%d; want 2,1", line, col)
	}
	if line, col := ByteOffsetToLineCol(content, 10); line != 2 || col != 2 {
		t.Errorf("ByteOffsetToLineCol(10) = %d,%d; want 2,2", line, col)
	}
	if line, col := ByteOffsetToLineCol(content, 0); line != 1 || col != 1 {
		t.Errorf("ByteOffsetToLineCol(0) = %d,%d; want 1,1", line, col)
	}
	if line, col := ByteOffsetToLineCol(content, 100); line == 0 && col == 0 {
		t.Log("offset past end zeroes (acceptable)")
	}

	if got := TruncateMatchText("abcdef", 3); got != "abc" {
		t.Errorf("TruncateMatchText = %q", got)
	}
	if got := TruncateMatchText("ab", 10); got != "ab" {
		t.Errorf("TruncateMatchText short = %q", got)
	}

	rem := RemediationFor("secret_aws_key", "secret-aws-access-key", platformdetectors.SeverityCritical)
	if rem == "" {
		t.Error("RemediationFor empty")
	}
	msg := FormatRegexMessage("xss-script-tag", platformdetectors.SeverityHigh)
	if msg == "" {
		t.Error("FormatRegexMessage empty")
	}
}

// dialMCP: failure paths (refused TCP and TLS dials) without an MCP server;
// success path is exercised by the artifactscan integration tests.
func TestDialMCP_Failures(t *testing.T) {
	s := NewAegisGuardMCPScanner(nil)
	s.config.Address = "127.0.0.1:1" // nothing listens here
	if _, err := s.dialMCP(); err == nil {
		t.Error("dialMCP refused TCP: want error")
	}
	sTLS := NewAegisGuardMCPScanner(nil)
	sTLS.config.UseTLS = true
	sTLS.config.Address = "127.0.0.1:1"
	if _, err := sTLS.dialMCP(); err == nil {
		t.Error("dialMCP refused TLS: want error")
	}
}

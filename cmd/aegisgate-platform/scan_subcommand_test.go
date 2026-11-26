// SPDX-License-Identifier: Apache-2.0
// Tests for the scan subcommand argument handling (Phase 1D wiring).

package main

import (
	"testing"
)

func TestReorderScanArgs_FlagsAfterPositional(t *testing.T) {
	bools := map[string]bool{"quiet": true, "no-color": true}
	got := reorderScanArgs([]string{"/path", "--format", "json", "--quiet"}, bools)
	want := []string{"--format", "json", "--quiet", "/path"}
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("got %v, want %v", got, want)
		}
	}
}

func TestReorderScanArgs_EqualsForm(t *testing.T) {
	bools := map[string]bool{}
	got := reorderScanArgs([]string{"dir", "--format=json"}, bools)
	want := []string{"--format=json", "dir"}
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("got %v, want %v", got, want)
		}
	}
}

func TestReorderScanArgs_BoolFlagDoesNotConsumeNextPositional(t *testing.T) {
	bools := map[string]bool{"quiet": true}
	got := reorderScanArgs([]string{"--quiet", "/path"}, bools)
	if got[0] != "--quiet" || got[1] != "/path" {
		t.Errorf("bool flag must not swallow the path: %v", got)
	}
}

func TestReorderScanArgs_StdinDashIsPositional(t *testing.T) {
	bools := map[string]bool{}
	got := reorderScanArgs([]string{"-", "--format", "json"}, bools)
	if got[len(got)-1] != "-" {
		t.Errorf("stdin dash must stay positional: %v", got)
	}
}

func TestParseScanArgs_DefaultPathAndOverrides(t *testing.T) {
	opts, err := parseScanArgs([]string{"--format", "sarif", "--fail-on", "high", "/home/chaos/Desktop/AegisGate/.workingdirectory/x"})
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if opts.path != "/home/chaos/Desktop/AegisGate/.workingdirectory/x" {
		t.Errorf("path = %q, want /tmp/x", opts.path)
	}
	if opts.format != "sarif" {
		t.Errorf("format = %q", opts.format)
	}
	if opts.failOn != "high" {
		t.Errorf("failOn = %q", opts.failOn)
	}
}

func TestParseScanArgs_TooManyPositionals(t *testing.T) {
	if _, err := parseScanArgs([]string{"a", "b"}); err == nil {
		t.Error("two positionals must be rejected")
	}
}

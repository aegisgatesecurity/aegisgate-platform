// SPDX-License-Identifier: Apache-2.0
//
// Soak telemetry item 1 (2026-12-14): the behavioral observation stream's
// config surface — security.behavioral_observation_log. DEFAULT EMPTY =
// stream disabled; a path enables the per-exchange JSONL shadow record.

package platformconfig

import (
	"os"
	"path/filepath"
	"testing"
)

// TestBehavioralObservationLog_DefaultOff pins the disabled-by-default
// contract: the zero value keeps the observation stream off.
func TestBehavioralObservationLog_DefaultOff(t *testing.T) {
	t.Setenv("AEGISGATE_BEHAVIORAL_OBSERVATION_LOG", "")

	cfg := DefaultConfig()
	if cfg.Security.BehavioralObservationLog != "" {
		t.Errorf("behavioral_observation_log must default empty (disabled), got %q",
			cfg.Security.BehavioralObservationLog)
	}
}

// TestBehavioralObservationLog_YamlOverride proves the path loads from the
// config FILE — the soak rig's enablement surface.
func TestBehavioralObservationLog_YamlOverride(t *testing.T) {
	t.Setenv("AEGISGATE_BEHAVIORAL_OBSERVATION_LOG", "")

	dir := t.TempDir()
	path := filepath.Join(dir, "aegisgate-platform.yaml")
	yaml := `security:
  behavioral_observation_log: /var/log/aegisgate/behavioral-observations.jsonl
`
	if err := os.WriteFile(path, []byte(yaml), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	cfg, err := LoadFromFile(path)
	if err != nil {
		t.Fatalf("LoadFromFile: %v", err)
	}
	if cfg.Security.BehavioralObservationLog != "/var/log/aegisgate/behavioral-observations.jsonl" {
		t.Errorf("behavioral_observation_log = %q, want the yaml path",
			cfg.Security.BehavioralObservationLog)
	}
}

// TestBehavioralObservationLog_EnvOverride pins the env override surface.
func TestBehavioralObservationLog_EnvOverride(t *testing.T) {
	t.Setenv("AEGISGATE_BEHAVIORAL_OBSERVATION_LOG", "/tmp/env-obs.jsonl")

	cfg := DefaultConfig()
	cfg.applyEnvOverrides()
	if cfg.Security.BehavioralObservationLog != "/tmp/env-obs.jsonl" {
		t.Errorf("env override not applied: %q", cfg.Security.BehavioralObservationLog)
	}
}

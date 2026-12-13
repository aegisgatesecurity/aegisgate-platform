// SPDX-License-Identifier: Apache-2.0
// =========================================================================
// AegisGate Platform — behavioral P1 config schema tests
// =========================================================================
//
// P1 (founder GO 2026-12-12, BUILD-ONLY): the per-source tiering
// thresholds and window knobs are CONFIG, never constants (design §3
// FP-tuning doctrine). This file pins the schema surface:
// security.behavioral_window, security.behavioral_shingle_k,
// security.behavioral_source_alert_z,
// security.behavioral_source_critical_z — plus their env overrides.
// A config change alters tiering behavior with zero code change.
// =========================================================================

package platformconfig

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// TestBehavioralP1Config_Defaults pins the zero-value defaults: the
// knobs exist in the schema and default to "founder-owned profile /
// proxy safe defaults" (fail-to-monitor).
func TestBehavioralP1Config_Defaults(t *testing.T) {
	t.Setenv("AEGISGATE_BEHAVIORAL_WINDOW", "")
	t.Setenv("AEGISGATE_BEHAVIORAL_SHINGLE_K", "")
	t.Setenv("AEGISGATE_BEHAVIORAL_SOURCE_ALERT_Z", "")
	t.Setenv("AEGISGATE_BEHAVIORAL_SOURCE_CRITICAL_Z", "")

	cfg := DefaultConfig()
	if cfg.Security.BehavioralWindow != 0 {
		t.Errorf("behavioral_window must default 0 (= 60s in the proxy), got %v", cfg.Security.BehavioralWindow)
	}
	if cfg.Security.BehavioralShingleK != 0 {
		t.Errorf("behavioral_shingle_k must default 0 (= 8 in the proxy), got %d", cfg.Security.BehavioralShingleK)
	}
	if cfg.Security.BehavioralSourceAlertZ != 0 || cfg.Security.BehavioralSourceCriticalZ != 0 {
		t.Errorf("P1 z-cutoffs must default 0 (profile defaults), got %v/%v",
			cfg.Security.BehavioralSourceAlertZ, cfg.Security.BehavioralSourceCriticalZ)
	}
}

// TestBehavioralP1Config_YamlOverride proves the tiering thresholds
// load from the config FILE — the founder FP-tuning surface.
func TestBehavioralP1Config_YamlOverride(t *testing.T) {
	t.Setenv("AEGISGATE_BEHAVIORAL_WINDOW", "")
	t.Setenv("AEGISGATE_BEHAVIORAL_SHINGLE_K", "")
	t.Setenv("AEGISGATE_BEHAVIORAL_SOURCE_ALERT_Z", "")
	t.Setenv("AEGISGATE_BEHAVIORAL_SOURCE_CRITICAL_Z", "")

	dir := t.TempDir()
	path := filepath.Join(dir, "aegisgate-platform.yaml")
	yaml := `security:
  behavioral_window: 120s
  behavioral_shingle_k: 5
  behavioral_source_alert_z: 4.5
  behavioral_source_critical_z: 7.0
`
	if err := os.WriteFile(path, []byte(yaml), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	cfg, err := LoadFromFile(path)
	if err != nil {
		t.Fatalf("LoadFromFile: %v", err)
	}
	if cfg.Security.BehavioralWindow != 120*time.Second {
		t.Errorf("behavioral_window = %v, want 2m", cfg.Security.BehavioralWindow)
	}
	if cfg.Security.BehavioralShingleK != 5 {
		t.Errorf("behavioral_shingle_k = %d, want 5", cfg.Security.BehavioralShingleK)
	}
	if cfg.Security.BehavioralSourceAlertZ != 4.5 {
		t.Errorf("behavioral_source_alert_z = %v, want 4.5", cfg.Security.BehavioralSourceAlertZ)
	}
	if cfg.Security.BehavioralSourceCriticalZ != 7.0 {
		t.Errorf("behavioral_source_critical_z = %v, want 7.0", cfg.Security.BehavioralSourceCriticalZ)
	}
}

// TestBehavioralP1Config_EnvOverride pins the env-var override pattern
// on top of the schema — and that INVALID values are ignored
// (fail-to-monitor: a bad override can never silently retune tiering).
func TestBehavioralP1Config_EnvOverride(t *testing.T) {
	t.Setenv("AEGISGATE_BEHAVIORAL_WINDOW", "90")
	t.Setenv("AEGISGATE_BEHAVIORAL_SHINGLE_K", "6")
	t.Setenv("AEGISGATE_BEHAVIORAL_SOURCE_ALERT_Z", "2.25")
	t.Setenv("AEGISGATE_BEHAVIORAL_SOURCE_CRITICAL_Z", "4.75")
	cfg := DefaultConfig()
	cfg.applyEnvOverrides()
	if cfg.Security.BehavioralWindow != 90*time.Second {
		t.Errorf("env behavioral_window: got %v, want 90s", cfg.Security.BehavioralWindow)
	}
	if cfg.Security.BehavioralShingleK != 6 {
		t.Errorf("env behavioral_shingle_k: got %d, want 6", cfg.Security.BehavioralShingleK)
	}
	if cfg.Security.BehavioralSourceAlertZ != 2.25 {
		t.Errorf("env alert_z: got %v, want 2.25", cfg.Security.BehavioralSourceAlertZ)
	}
	if cfg.Security.BehavioralSourceCriticalZ != 4.75 {
		t.Errorf("env critical_z: got %v, want 4.75", cfg.Security.BehavioralSourceCriticalZ)
	}

	// Invalid overrides keep the schema values (fail-to-monitor).
	t.Setenv("AEGISGATE_BEHAVIORAL_SOURCE_ALERT_Z", "not-a-number")
	t.Setenv("AEGISGATE_BEHAVIORAL_WINDOW", "-5")
	cfg2 := DefaultConfig()
	cfg2.applyEnvOverrides()
	if cfg2.Security.BehavioralSourceAlertZ != 0 {
		t.Errorf("invalid env alert_z must be ignored, got %v", cfg2.Security.BehavioralSourceAlertZ)
	}
	if cfg2.Security.BehavioralWindow != 0 {
		t.Errorf("invalid env window must be ignored, got %v", cfg2.Security.BehavioralWindow)
	}
}

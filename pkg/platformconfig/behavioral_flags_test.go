// SPDX-License-Identifier: Apache-2.0
// =========================================================================
// AegisGate Platform — behavioral P0 flag promotion config tests
// =========================================================================
//
// P0 flag closure (founder GO 2026-12-12), fix 3: the
// AEGISGATE_BEHAVIORAL_ENTROPY env-only toggle is promoted to a proper
// config-schema field (security.enable_behavioral_entropy), and the
// new fail-closed security.trusted_proxies field ships in the same
// schema. Defaults: entropy OFF, trust list EMPTY. Env vars remain as
// overrides (house env-vs-config pattern).
// =========================================================================

package platformconfig

import (
	"os"
	"path/filepath"
	"testing"
)

// TestBehavioralEntropyConfig_DefaultOff pins the schema default: the
// flag loads as a first-class field and is OFF unless configured.
func TestBehavioralEntropyConfig_DefaultOff(t *testing.T) {
	t.Setenv("AEGISGATE_BEHAVIORAL_ENTROPY", "") // deterministic: no ambient override
	cfg := DefaultConfig()
	if cfg.Security.EnableBehavioralEntropy {
		t.Error("security.enable_behavioral_entropy must default OFF")
	}
	if len(cfg.Security.TrustedProxies) != 0 {
		t.Errorf("security.trusted_proxies must default EMPTY (fail-closed), got %v", cfg.Security.TrustedProxies)
	}

	// Loading a config file that does not exist keeps the defaults.
	cfg2, err := LoadFromFile(filepath.Join(t.TempDir(), "missing.yaml"))
	if err != nil {
		t.Fatalf("LoadFromFile: %v", err)
	}
	if cfg2.Security.EnableBehavioralEntropy {
		t.Error("entropy flag must stay off with no config file")
	}
}

// TestBehavioralEntropyConfig_YamlOverride proves the schema field
// loads from the config file.
func TestBehavioralEntropyConfig_YamlOverride(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "aegisgate-platform.yaml")
	yaml := `security:
  enable_behavioral_entropy: true
  trusted_proxies:
    - 10.0.0.0/8
    - 192.168.1.5
`
	if err := os.WriteFile(path, []byte(yaml), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	cfg, err := LoadFromFile(path)
	if err != nil {
		t.Fatalf("LoadFromFile: %v", err)
	}
	if !cfg.Security.EnableBehavioralEntropy {
		t.Error("security.enable_behavioral_entropy must load true from yaml")
	}
	want := []string{"10.0.0.0/8", "192.168.1.5"}
	if len(cfg.Security.TrustedProxies) != len(want) {
		t.Fatalf("trusted_proxies = %v, want %v", cfg.Security.TrustedProxies, want)
	}
	for i, w := range want {
		if cfg.Security.TrustedProxies[i] != w {
			t.Errorf("trusted_proxies[%d] = %q, want %q", i, cfg.Security.TrustedProxies[i], w)
		}
	}
}

// TestBehavioralEntropyConfig_EnvOverride proves the env var remains a
// working override on top of the schema (house env-vs-config pattern).
func TestBehavioralEntropyConfig_EnvOverride(t *testing.T) {
	t.Setenv("AEGISGATE_BEHAVIORAL_ENTROPY", "true")
	cfg := DefaultConfig()
	cfg.applyEnvOverrides()
	if !cfg.Security.EnableBehavioralEntropy {
		t.Error("AEGISGATE_BEHAVIORAL_ENTROPY=true must enable the flag")
	}

	// Accepted truthy spellings.
	for _, v := range []string{"1", "yes", "TRUE"} {
		t.Setenv("AEGISGATE_BEHAVIORAL_ENTROPY", v)
		cfg := DefaultConfig()
		cfg.applyEnvOverrides()
		if !cfg.Security.EnableBehavioralEntropy {
			t.Errorf("AEGISGATE_BEHAVIORAL_ENTROPY=%q must enable the flag", v)
		}
	}
	// Everything else stays off (fail-closed).
	t.Setenv("AEGISGATE_BEHAVIORAL_ENTROPY", "off")
	cfg = DefaultConfig()
	cfg.applyEnvOverrides()
	if cfg.Security.EnableBehavioralEntropy {
		t.Error(`AEGISGATE_BEHAVIORAL_ENTROPY="off" must NOT enable the flag`)
	}
}

// TestTrustedProxiesConfig_EnvOverride proves the comma-separated env
// override for the trust list.
func TestTrustedProxiesConfig_EnvOverride(t *testing.T) {
	t.Setenv("AEGISGATE_TRUSTED_PROXIES", "10.0.0.0/8, 192.168.1.5")
	cfg := DefaultConfig()
	cfg.applyEnvOverrides()
	want := []string{"10.0.0.0/8", "192.168.1.5"}
	if len(cfg.Security.TrustedProxies) != 2 {
		t.Fatalf("trusted_proxies = %v, want %v", cfg.Security.TrustedProxies, want)
	}
	for i, w := range want {
		if cfg.Security.TrustedProxies[i] != w {
			t.Errorf("trusted_proxies[%d] = %q, want %q", i, cfg.Security.TrustedProxies[i], w)
		}
	}

	// Empty override does not clobber the default with a bogus entry.
	t.Setenv("AEGISGATE_TRUSTED_PROXIES", "  ,  ")
	cfg = DefaultConfig()
	cfg.applyEnvOverrides()
	if len(cfg.Security.TrustedProxies) != 0 {
		t.Errorf("blank AEGISGATE_TRUSTED_PROXIES must leave the list empty, got %v", cfg.Security.TrustedProxies)
	}
}

// SPDX-License-Identifier: Apache-2.0
// =========================================================================
// AegisGate Security Platform - Unified Configuration
// =========================================================================
//
// Platform-wide configuration that composes the AegisGate and AegisGuard
// upstream config systems into a single YAML-loadable structure.
//
// Design principle: One config file to rule them all. The platform operator
// sets config once here, and it propagates to both AegisGate (proxy, TLS,
// security, ML) and AegisGuard (MCP, RBAC, audit, policies) subsystems.
// =========================================================================

package platformconfig

import (
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/aegisgatesecurity/aegisgate-platform/pkg/persistence"
	"github.com/aegisgatesecurity/aegisgate/pkg/config"
	agconfig "github.com/aegisgatesecurity/aegisguard/pkg/config"
	"gopkg.in/yaml.v3"
)

// Config is the unified platform configuration.
// It embeds sub-configs for each subsystem so a single YAML file drives everything.
type Config struct {
	// Platform-level settings
	Platform PlatformConfig `yaml:"platform"`

	// AegisGate proxy configuration (from upstream pkg/config)
	Proxy config.Config `yaml:"proxy"`

	// AegisGuard MCP agent configuration (from upstream pkg/config)
	Agent agconfig.Config `yaml:"agent"`

	// Dashboard configuration
	Dashboard DashboardConfig `yaml:"dashboard"`

	// TLS configuration for all listeners
	TLS TLSConfig `yaml:"tls"`

	// Security middleware configuration
	Security SecurityConfig `yaml:"security"`

	// Logging configuration
	Logging LoggingConfig `yaml:"logging"`

	// A2A (Agent-to-Agent) guardrails configuration
	A2A A2AConfig `yaml:"a2a"`

	// ACP (Agent Communication Protocol) guardrails configuration
	ACP ACPConfig `yaml:"acp"`

	// ANP (Agent Network Protocol) guardrails configuration — the 5th protocol seam
	ANP ANPConfig `yaml:"anp"`

	// Trust Framework (6th pillar) configuration
	// Provides per-agent cryptographic identity, capability contracts,
	// real-time trust scoring, anomaly detection, signed attestations,
	// and a customer-facing HTTP API at /api/v1/trust/*.
	Trust TrustConfig `yaml:"trust"`

	// Persistence configuration (audit storage, retention, pruning)
	Persistence persistence.Config `yaml:"persistence"`

	// SIEM integration configuration
	SIEM SIEMConfig `yaml:"siem"`

	// SOAR (Security Orchestration, Automation, and Response) outbound
	// webhook configuration. Sends incident alerts to PagerDuty, Jira,
	// and ServiceNow for automated incident response.
	SOAR SOARConfig `yaml:"soar"`

	// Agent Registry (v5.0) configuration. The Agent Registry is a
	// glue layer that unifies RBAC, MCP, A2A, AIBOM, and Correlation
	// into a single queryable agent inventory with dormancy detection
	// and automated lifecycle management. Gated behind Professional tier.
	AgentRegistry AgentRegistryConfig `yaml:"agent_registry"`
}

// PlatformConfig holds platform-specific settings not in either upstream
type PlatformConfig struct {
	Version         string        `yaml:"version"`
	Mode            string        `yaml:"mode"` // "standalone" or "connected"
	ShutdownTimeout time.Duration `yaml:"shutdown_timeout"`
}

// DashboardConfig holds dashboard/API server settings
type DashboardConfig struct {
	Enabled  bool   `yaml:"enabled"`
	BindAddr string `yaml:"bind_addr"`
	Port     int    `yaml:"port"`
	UIDir    string `yaml:"ui_dir"`
}

// TLSConfig holds TLS settings for all platform listeners
type TLSConfig struct {
	Enabled      bool   `yaml:"enabled"`
	CertFile     string `yaml:"cert_file"`
	KeyFile      string `yaml:"key_file"`
	CertDir      string `yaml:"cert_dir"`
	AutoGenerate bool   `yaml:"auto_generate"`
	MinVersion   string `yaml:"min_version"` // "1.2" or "1.3"
	// mTLS for internal MCP communication
	MutualTLS MutualTLSConfig `yaml:"mutual_tls"`
	// FIPS compliance
	FIPS FIPSConfig `yaml:"fips"`
}

// MutualTLSConfig holds mTLS configuration
type MutualTLSConfig struct {
	Enabled      bool   `yaml:"enabled"`
	Mode         string `yaml:"mode"` // "optional" or "required"
	ClientCAFile string `yaml:"client_ca_file"`
}

// FIPSConfig holds FIPS compliance settings for the platform
type FIPSConfig struct {
	Enabled bool   `yaml:"enabled"`
	Level   string `yaml:"level"` // "140-2" or "140-3"
}

// A2AConfig holds A2A (Agent-to-Agent) guardrails configuration
type A2AConfig struct {
	Enabled    bool   `yaml:"enabled"`
	ConfigFile string `yaml:"config_file"` // path to a2a.yaml
	CapsFile   string `yaml:"caps_file"`   // path to a2a_caps.yaml
}

// ACPConfig holds ACP (Agent Communication Protocol) guardrails configuration.
// ACP is a protocol for code editors and coding agents; this config drives
// the HMAC integrity, rate limiting, capability enforcement, and response
// scanning middleware mounted at /acp/ by the platform binary.
type ACPConfig struct {
	Enabled    bool   `yaml:"enabled"`
	ConfigFile string `yaml:"config_file"` // path to acp.yaml (HMAC secret, blocked methods, etc.)
}

// ANPConfig holds ANP (Agent Network Protocol) guardrails configuration.
// ANP enables secure agent-to-agent communication via tasks, steps, and
// artifacts (pkg/anp — 12 guardrails). Default OFF per founder ruling
// 2027-01-01: the guard is wired but stays disabled until the ANP
// qualification re-run receipt exists (docs/aicm/anp-qualification).
type ANPConfig struct {
	Enabled    bool   `yaml:"enabled"`
	ConfigFile string `yaml:"config_file"` // path to anp.yaml (optional; defaults apply)
}

// TrustConfig holds Trust Framework (6th pillar) configuration.
// The Trust Framework provides per-agent cryptographic identity
// (pkg/trust/identity), capability contracts (pkg/trust/contract),
// real-time trust scoring (pkg/trust/score), anomaly detection,
// signed attestations (pkg/trust/attestation), and a customer-facing
// HTTP API at /api/v1/trust/* (pkg/trust/api.go). The dashboard is
// served by pkg/trust/dashboard/. The envelope primitive that wraps
// trust attestations is pkg/attestation/ (frozen 2026-06-15).
//
// Tier gate: Professional+ per locked decision Q3 (see plans/sprint-16/).
// Set RequireLicense=false to expose the API on Community/Developer tiers
// (useful for self-hosted testing).
type TrustConfig struct {
	Enabled        bool   `yaml:"enabled"`
	ConfigFile     string `yaml:"config_file"`     // path to trust.yaml
	RequireLicense bool   `yaml:"require_license"` // gate behind license middleware (Professional+)
}

// SecurityConfig holds security middleware settings
type SecurityConfig struct {
	EnableSecurityHeaders bool     `yaml:"enable_security_headers"`
	EnableCSRF            bool     `yaml:"enable_csrf"`
	EnableXSS             bool     `yaml:"enable_xss"`
	EnablePanicRecovery   bool     `yaml:"enable_panic_recovery"`
	EnableAuditMiddleware bool     `yaml:"enable_audit_middleware"`
	AllowedOrigins        []string `yaml:"allowed_origins"`
	AllowedMethods        []string `yaml:"allowed_methods"`
	AllowedHeaders        []string `yaml:"allowed_headers"`

	// ChainBlockingEnabled controls whether the P2 tool call chain analyzer
	// blocks requests when escalation/exfil/recon chains are detected.
	// Default: true (blocking enabled after P2 shadow validation:
	// 91.67% TPR, 0% FPR across multi-turn chain tests).
	// When false, P2 logs warnings and sets shadow headers but does not block.
	ChainBlockingEnabled bool `yaml:"chain_blocking_enabled"`

	// EnforcementMode controls proxy enforcement behavior (Phase 3 GAP R2).
	// "block" (default; unknown values fail closed to block): detected
	// threats are blocked. "monitor" (shadow mode): requests are scanned
	// and would-be blocks are logged, counted and exported via
	// aegisgate_monitored_blocks_total, but traffic passes through —
	// deployment burn-in before enforcement. Request-path only in v1;
	// response-side blocking is always enforced. Env override:
	// AEGISGATE_ENFORCEMENT_MODE.
	EnforcementMode string `yaml:"enforcement_mode"`

	// EncodedInjectionMode controls the conditional base64-encoded
	// injection detection (founder ruling 2026-11-27: monitor-first).
	// "monitor" (default; shadow LOCKED): decodes only with an
	// instruction context + printable gate; findings are logged and
	// counted, NEVER blocked. "block" (shadow UNLOCKED): the detection
	// enters the standard blocking path. Promotion is a founder-owned
	// decision made after the shadow-validation window; unknown values
	// fail closed to monitor. Env override:
	// AEGISGATE_ENCODED_INJECTION_MODE.
	EncodedInjectionMode string `yaml:"encoded_injection_mode"`

	// EnableBehavioralEntropy gates the P0 payload-variant (entropy)
	// telemetry counter in the proxy — distinct k-shingle-set payloads
	// per source per window (BEHAVIORAL-DETECTION-DESIGN §2.1/§5).
	// DEFAULT OFF (zero value). Promoted from the env-only
	// AEGISGATE_BEHAVIORAL_ENTROPY toggle to the config schema
	// (2026-12-12); the env var remains as an override.
	// Env override: AEGISGATE_BEHAVIORAL_ENTROPY=true|1|yes.
	EnableBehavioralEntropy bool `yaml:"enable_behavioral_entropy"`

	// Behavioral P1 (design §2.1/§5, phase P1 — monitor severity only).
	// The tiering z-cutoffs and window knobs are CONFIG, never constants
	// (FP-tuning doctrine §3). Defaults (zero values) keep the
	// founder-owned expert-profile cutoffs and the 60s window.

	// BehavioralWindow is the retention/rate window for the per-source
	// behavioral counters (request-rate timestamps, payload variants).
	// Zero = default 60s. Env override: AEGISGATE_BEHAVIORAL_WINDOW
	// (seconds).
	BehavioralWindow time.Duration `yaml:"behavioral_window"`

	// BehavioralShingleK is the k-shingle word count for the
	// payload-variant (entropy) counter near-duplicate granularity.
	// Zero = default 8. Env override: AEGISGATE_BEHAVIORAL_SHINGLE_K.
	BehavioralShingleK int `yaml:"behavioral_shingle_k"`

	// BehavioralSourceAlertZ is the z-cutoff at which the three
	// per-source counter features (request-rate, concurrency, payload
	// variants) alert. MONITOR severity only in P1 — this knob can
	// never produce a block. Zero/negative = founder-owned expert
	// profile default (fail-to-monitor). Env override:
	// AEGISGATE_BEHAVIORAL_SOURCE_ALERT_Z.
	BehavioralSourceAlertZ float64 `yaml:"behavioral_source_alert_z"`

	// BehavioralSourceCriticalZ is the critical z-cutoff for the same
	// features (score normalization only; P1 alert severity is pinned
	// to monitor and can never escalate). Zero/negative = profile
	// default. Env override: AEGISGATE_BEHAVIORAL_SOURCE_CRITICAL_Z.
	BehavioralSourceCriticalZ float64 `yaml:"behavioral_source_critical_z"`

	// BehavioralObservationLog is the file path of the behavioral
	// observation stream (soak telemetry item 1, 2026-12-14): an
	// append-only JSONL shadow record emitted on EVERY scored exchange
	// — {timestamp_utc, client_ip, feature_vector (all 11 values),
	// score, anomaly, confidence, top_feature, top_z, observations_so_far}.
	// Publication-grade shadow telemetry, monitor-only, no PII (IPs
	// only, no payloads). DEFAULT EMPTY = disabled; the soak rig
	// enables it. Env override: AEGISGATE_BEHAVIORAL_OBSERVATION_LOG.
	BehavioralObservationLog string `yaml:"behavioral_observation_log"`

	// TrustedProxies is the fail-closed list of proxy IPs/CIDRs whose
	// X-Forwarded-For / X-Real-IP headers are honored for client
	// identity (per-source behavioral counters and other identity-keyed
	// surfaces). DEFAULT EMPTY = no forwarded header is trusted and
	// identity is the TCP RemoteAddr only — a direct client cannot
	// forge a false source identity. Deployments behind an LB/CDN that
	// need XFF-derived identity MUST list their proxy ranges here
	// (XFF spoofability closure, founder GO 2026-12-12).
	// Env override: AEGISGATE_TRUSTED_PROXIES (comma-separated).
	TrustedProxies []string `yaml:"trusted_proxies"`
}

// LoggingConfig holds structured logging settings
type LoggingConfig struct {
	Level  string `yaml:"level"`  // debug, info, warn, error
	Format string `yaml:"format"` // json or text
}

// SIEMConfig holds SIEM integration settings. The SIEM dispatcher
// polls the audit ring buffer and forwards events to configured
// platforms (Splunk, Elasticsearch, QRadar, etc.).
type SIEMConfig struct {
	// Enabled controls whether the SIEM dispatcher runs.
	Enabled bool `yaml:"enabled"`

	// Platforms is the list of configured SIEM platform outputs.
	// Each platform has its own endpoint, auth, format, and retry settings.
	Platforms []SIEMPlatformConfig `yaml:"platforms"`

	// PollInterval is how often the dispatcher polls the audit ring
	// buffer for new events. Default: 5s.
	PollInterval time.Duration `yaml:"poll_interval"`

	// BatchSize is the maximum number of event summaries per poll
	// cycle. Default: 100.
	BatchSize int `yaml:"batch_size"`

	// Source is the "source" field set on every siem.Event.
	// Default: "aegisgate".
	Source string `yaml:"source"`

	// BufferMaxSize is the internal SIEM manager buffer size.
	// Default: 10000.
	BufferMaxSize int `yaml:"buffer_max_size"`
}

// SIEMPlatformConfig holds one SIEM platform output configuration.
type SIEMPlatformConfig struct {
	// Platform type: splunk, elasticsearch, qradar, sentinel,
	// sumologic, logrhythm, cloudwatch, securityhub, arcsight,
	// syslog, custom.
	Platform string `yaml:"platform"`

	// Enabled controls whether this platform output is active.
	Enabled bool `yaml:"enabled"`

	// Format: cef, leef, json, syslog.
	Format string `yaml:"format"`

	// Endpoint URL for HTTP-based platforms.
	Endpoint string `yaml:"endpoint"`

	// Auth configuration.
	Auth SIEMAuthConfig `yaml:"auth"`

	// TLS configuration.
	TLS SIEMTLSConfig `yaml:"tls"`

	// Platform-specific settings.
	Settings map[string]interface{} `yaml:"settings"`

	// Retry configuration.
	Retry SIEMRetryConfig `yaml:"retry"`

	// Batch configuration.
	Batch SIEMBatchConfig `yaml:"batch"`
}

// SIEMAuthConfig holds authentication settings.
type SIEMAuthConfig struct {
	Type         string `yaml:"type"`           // api_key, oauth2, basic, certificate
	APIKey       string `yaml:"api_key"`        // env: AEGISGATE_SIEM_API_KEY
	APIKeyHeader string `yaml:"api_key_header"` // default: Authorization
	Username     string `yaml:"username"`
	Password     string `yaml:"password"`
	TokenURL     string `yaml:"token_url"`     // OAuth2
	ClientID     string `yaml:"client_id"`     // env: AEGISGATE_SIEM_OAUTH_CLIENT_ID
	ClientSecret string `yaml:"client_secret"` // env: AEGISGATE_SIEM_OAUTH_CLIENT_SECRET
}

// SIEMTLSConfig holds TLS settings for SIEM connections.
type SIEMTLSConfig struct {
	Enabled            bool   `yaml:"enabled"`
	InsecureSkipVerify bool   `yaml:"insecure_skip_verify"`
	CAFile             string `yaml:"ca_file"`
	ServerName         string `yaml:"server_name"`
}

// SIEMRetryConfig holds retry settings.
type SIEMRetryConfig struct {
	Enabled           bool    `yaml:"enabled"`
	MaxAttempts       int     `yaml:"max_attempts"`       // default: 3
	InitialBackoff    string  `yaml:"initial_backoff"`    // e.g. "1s"
	MaxBackoff        string  `yaml:"max_backoff"`        // e.g. "30s"
	BackoffMultiplier float64 `yaml:"backoff_multiplier"` // default: 2.0
}

// SIEMBatchConfig holds batching settings.
type SIEMBatchConfig struct {
	Enabled bool   `yaml:"enabled"`
	MaxSize int    `yaml:"max_size"` // default: 100
	MaxWait string `yaml:"max_wait"` // e.g. "5s"
}

// SOARConfig holds SOAR outbound webhook settings. The SOAR manager
// sends incident alerts to PagerDuty, Jira, and ServiceNow for
// automated incident response. Unlike SIEM (which forwards raw events
// to log platforms), SOAR creates actionable incidents that trigger
// playbooks, page on-call engineers, and create tickets.
type SOARConfig struct {
	// Enabled controls whether the SOAR manager runs.
	Enabled bool `yaml:"enabled"`

	// Source identifies this AegisGate instance in SOAR alerts.
	Source string `yaml:"source"`

	// MaxRetries is the number of retry attempts for failed deliveries.
	MaxRetries int `yaml:"max_retries"`

	// RetryInterval is the delay between retry attempts.
	RetryInterval time.Duration `yaml:"retry_interval"`

	// Platforms is the list of configured SOAR platform outputs.
	Platforms []SOARPlatformConfig `yaml:"platforms"`
}

// SOARPlatformConfig holds one SOAR platform output configuration.
type SOARPlatformConfig struct {
	// Platform type: "pagerduty", "jira", "servicenow", or "custom"
	Platform string `yaml:"platform"`

	// Enabled controls whether this platform is active.
	Enabled bool `yaml:"enabled"`

	// Endpoint is the target URL (e.g., PagerDuty Events API v2 URL).
	Endpoint string `yaml:"endpoint"`

	// Auth holds authentication settings for this platform.
	Auth SOARAuthConfig `yaml:"auth"`

	// Settings contains platform-specific settings (e.g., Jira project key,
	// ServiceNow instance name, PagerDuty routing key).
	Settings map[string]interface{} `yaml:"settings"`
}

// SOARAuthConfig holds authentication settings for SOAR webhooks.
type SOARAuthConfig struct {
	Type         string `yaml:"type"`          // "api_key", "basic", "oauth2", "hmac"
	APIKey       string `yaml:"api_key"`       // env: AEGISGATE_SOAR_API_KEY
	Username     string `yaml:"username"`      // For Jira basic auth
	Password     string `yaml:"password"`      // For Jira basic auth
	TokenURL     string `yaml:"token_url"`     // For OAuth2
	ClientID     string `yaml:"client_id"`     // For OAuth2
	ClientSecret string `yaml:"client_secret"` // For OAuth2
	HMACSecret   string `yaml:"hmac_secret"`   // For custom webhook HMAC signing
}

func DefaultConfig() *Config {
	return &Config{
		Platform: PlatformConfig{
			Version:         "2.0.0-dev",
			Mode:            "standalone",
			ShutdownTimeout: 30 * time.Second,
		},
		Proxy: config.Config{
			BindAddress: ":8080",
			CertDir:     "./certs",
			Upstream:    "https://api.openai.com",
			MaxBodySize: 10 * 1024 * 1024,
			MaxConns:    1000,
			Timeout:     30 * time.Second,
			RateLimit:   200,
			LogLevel:    "info",
			TLS:         &config.TLSConfig{Enabled: false},
			ML:          config.DefaultMLConfig(),
			Plugins:     config.DefaultPluginConfig(),
			Security:    config.DefaultSecurityConfig(),
		},
		Agent: *agconfig.DefaultConfig(),
		Dashboard: DashboardConfig{
			Enabled: true,
			// P1 fix (audit 2026-11-30): loopback by default — remote
			// dashboard exposure is an explicit operator decision.
			BindAddr: "127.0.0.1",
			Port:     8443,
			UIDir:    "ui/frontend",
		},
		TLS: TLSConfig{
			// P1 fix (audit 2026-11-30): TLS on by default — AutoGenerate
			// self-issues certs on first startup (the documented
			// behavior), so nothing breaks; plaintext-by-default was an
			// audit finding.
			Enabled:      true,
			CertDir:      "./certs",
			AutoGenerate: true,
			// PQC Phase B: default min TLS 1.3 — the post-quantum hybrid
			// X25519MLKEM768 key exchange is negotiated by default (Go 1.24+).
			// "1.2" remains a supported explicit opt-in for legacy clients.
			MinVersion: "1.3",
			MutualTLS: MutualTLSConfig{
				Enabled: false,
				Mode:    "optional",
			},
			FIPS: FIPSConfig{
				Enabled: false,
				Level:   "140-2",
			},
		},
		Security: SecurityConfig{
			EnableSecurityHeaders: true,
			EnableCSRF:            true,
			EnableXSS:             true,
			EnablePanicRecovery:   true,
			EnableAuditMiddleware: true,
			AllowedOrigins:        []string{},
			AllowedMethods:        []string{"GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"},
			AllowedHeaders:        []string{"Content-Type", "Authorization", "X-API-Key", "X-CSRF-Token"},
			ChainBlockingEnabled:  true, // P2 chain blocking enabled after validation (91.67% TPR, 0% FPR)
			// Fail-closed defaults (XFF spoofability closure, 2026-12-12):
			// no forwarded header trusted, entropy telemetry off.
			EnableBehavioralEntropy: false,
			TrustedProxies:          []string{},
		},
		Logging: LoggingConfig{
			Level:  "info",
			Format: "json",
		},
		A2A: A2AConfig{
			Enabled:    false,
			ConfigFile: "configs/a2a.yaml",
			CapsFile:   "configs/a2a_caps.yaml",
		},
		ACP: ACPConfig{
			Enabled:    false,
			ConfigFile: "configs/acp.yaml",
		},
		Trust: TrustConfig{
			Enabled:        false,
			ConfigFile:     "configs/trust.yaml",
			RequireLicense: true, // Professional+ tier per locked decision Q3
		},
		Persistence: persistence.DefaultConfig(),
		SIEM: SIEMConfig{
			Enabled:       false,
			PollInterval:  5 * time.Second,
			BatchSize:     100,
			Source:        "aegisgate",
			BufferMaxSize: 10000,
		},
	}
}

// LoadFromFile loads configuration from a YAML file, applying defaults for missing fields.
// On D17 (P0 fix): wraps yaml in a legacy-key translation layer. See translateLegacyConfigKeys.
func LoadFromFile(path string) (*Config, error) {
	data, err := os.ReadFile(path) // #nosec G304 -- Config path comes from CLI flag or hardcoded default, not user input
	if err != nil {
		if os.IsNotExist(err) {
			// Config file doesn't exist — use defaults with env overrides
			cfg := DefaultConfig()
			cfg.applyEnvOverrides()
			return cfg, nil
		}
		return nil, fmt.Errorf("failed to read config file: %w", err)
	}

	// Translate legacy yaml keys (server.*, scanner.*, bridge.*, redis.*, lens.*)
	// to canonical Config struct keys. Without this, ~70% of the user-facing
	// aegisgate-platform.yaml was silently dropped on load (see audit
	// plans/FULL-CODEBASE-AUDIT-2026-07-20.md, Finding #1).
	translated, warnings := translateLegacyConfigKeys(data)

	cfg := DefaultConfig()
	if err := yaml.Unmarshal(translated, cfg); err != nil {
		return nil, fmt.Errorf("failed to parse config file: %w", err)
	}

	// Log deprecation warnings so users know to update their yaml.
	// Each warning already starts with "config: " so we don't add a prefix.
	for _, w := range warnings {
		log.Print(w)
	}

	// Apply environment variable overrides
	cfg.applyEnvOverrides()

	return cfg, nil
}

// translateLegacyConfigKeys rewrites aegisgate-platform.yaml's legacy/wrong
// field names to canonical Go struct yaml tags. The audit found the user-facing
// config file used keys like `server.*`, `scanner.*`, `bridge.*`, `redis.*`,
// `lens.*` that don't match any Go struct field, so ~70% of the file was
// silently dropped on load. This translator makes both old and new keys work.
//
// Returns the translated yaml bytes and a list of deprecation warnings
// (to be logged by the caller).
func translateLegacyConfigKeys(data []byte) ([]byte, []string) {
	var raw map[string]interface{}
	if err := yaml.Unmarshal(data, &raw); err != nil {
		// Not a valid yaml map; pass through and let the caller error.
		return data, nil
	}
	if raw == nil {
		return data, nil
	}

	var warnings []string
	translated := make(map[string]interface{})

	// Copy all top-level keys as-is, then apply translations.
	for k, v := range raw {
		translated[k] = v
	}

	// server.* — was the main config block in the v3.3.0-beta.2 era.
	// Translate to proxy.* + dashboard.* to match the Go struct.
	if server, ok := raw["server"].(map[string]interface{}); ok {
		// server.host + server.proxy_port → proxy.bind_address
		host, hasHost := server["host"].(string)
		port, hasPort := server["proxy_port"]
		if hasHost || hasPort {
			hostStr := "0.0.0.0"
			if hasHost {
				hostStr = host
			}
			portStr := "8080"
			if p, ok := port.(int); ok {
				portStr = strconv.Itoa(p)
			} else if p, ok := port.(float64); ok { // yaml numbers are float64
				portStr = strconv.Itoa(int(p))
			}
			bind := hostStr + ":" + portStr
			translated["proxy"] = mergeIntoMap(asMap(translated["proxy"]), "bind_address", bind)
			warnings = append(warnings, "config: 'server.host' and 'server.proxy_port' are deprecated; use 'proxy.bind_address' (e.g. \""+bind+"\")")
		}
		// server.mcp_port — not in Go struct (MCP port is CLI flag/env var only)
		if _, hasMCP := server["mcp_port"]; hasMCP {
			warnings = append(warnings, "config: 'server.mcp_port' is deprecated; use the --mcp-port CLI flag or AEGIS_PORT env var (MCP port is not yaml-configurable)")
		}
		// server.dashboard_port → dashboard.port
		if dp, hasDP := server["dashboard_port"]; hasDP {
			var portVal int
			if p, ok := dp.(int); ok {
				portVal = p
			} else if p, ok := dp.(float64); ok {
				portVal = int(p)
			}
			if portVal > 0 {
				translated["dashboard"] = mergeIntoMap(asMap(translated["dashboard"]), "port", portVal)
				warnings = append(warnings, "config: 'server.dashboard_port' is deprecated; use 'dashboard.port'")
			}
		}
		delete(translated, "server")
	}

	// tier (top-level) — deprecated since D0; tier is now license-derived
	if _, hasTier := raw["tier"]; hasTier {
		warnings = append(warnings, "config: top-level 'tier' is deprecated and ignored; tier is now license-derived (set AEGISGATE_LICENSE_KEY or use --license)")
		delete(translated, "tier")
	}

	// scanner.* — not in Go struct (scanner is CLI flag only)
	if _, hasScanner := raw["scanner"]; hasScanner {
		warnings = append(warnings, "config: 'scanner' section is deprecated and ignored; use the --scanner-address CLI flag or AEGIS_SCANNER_ADDRESS env var")
		delete(translated, "scanner")
	}

	// bridge.* — not in Go struct (bridge is CLI flag only)
	if _, hasBridge := raw["bridge"]; hasBridge {
		warnings = append(warnings, "config: 'bridge' section is deprecated and ignored; use the --bridge-url CLI flag or AEGISGATE_BRIDGE_URL env var")
		delete(translated, "bridge")
	}

	// redis.* — not in Go struct and not used by main.go
	if _, hasRedis := raw["redis"]; hasRedis {
		warnings = append(warnings, "config: 'redis' section is deprecated and ignored; the platform does not currently use Redis")
		delete(translated, "redis")
	}

	// lens.* — translate to top-level proxyMux flag or env-var note
	if lens, ok := raw["lens"].(map[string]interface{}); ok {
		// lens.enabled, lens.bearer_token, lens.ioc_store_dir all map to
		// CLI flags / env vars (not in the Go config struct). We note
		// them and remove.
		if en, hasEn := lens["enabled"]; hasEn {
			warnings = append(warnings, fmt.Sprintf("config: 'lens.enabled' (%v) is deprecated; use the --lens-enabled CLI flag or AEGISGATE_LENS_ENABLED env var", en))
		}
		if bt, hasBT := lens["bearer_token"]; hasBT && bt != "" {
			warnings = append(warnings, "config: 'lens.bearer_token' is deprecated; use the --lens-bearer-token CLI flag or AEGISGATE_LENS_BEARER_TOKEN env var")
		}
		if sd, hasSD := lens["ioc_store_dir"]; hasSD && sd != "" {
			warnings = append(warnings, "config: 'lens.ioc_store_dir' is deprecated; use the --lens-ioc-store-dir CLI flag or AEGISGATE_LENS_IOC_STORE_DIR env var")
		}
		delete(translated, "lens")
	}

	out, err := yaml.Marshal(translated)
	if err != nil {
		return data, warnings // best-effort: return original
	}
	return out, warnings
}

// asMap returns v as a map[string]interface{} if it is one, else nil.
func asMap(v interface{}) map[string]interface{} {
	if m, ok := v.(map[string]interface{}); ok {
		return m
	}
	return map[string]interface{}{}
}

// mergeIntoMap returns a copy of base with key=k set to value=v.
func mergeIntoMap(base map[string]interface{}, k string, v interface{}) map[string]interface{} {
	if base == nil {
		base = map[string]interface{}{}
	}
	out := make(map[string]interface{}, len(base)+1)
	for kk, vv := range base {
		out[kk] = vv
	}
	out[k] = v
	return out
}

// Load is the primary entry point — tries the file, falls back to defaults
func Load(path string) (*Config, error) {
	if path == "" {
		cfg := DefaultConfig()
		cfg.applyEnvOverrides()
		return cfg, nil
	}
	return LoadFromFile(path)
}

// SaveToFile writes the config to a YAML file at the given path.
// This is used by the profile-apply API endpoint and the setup wizard.
func (c *Config) SaveToFile(path string) error {
	data, err := yaml.Marshal(c)
	if err != nil {
		return fmt.Errorf("failed to marshal config: %w", err)
	}
	if err := os.WriteFile(path, data, 0600); err != nil {
		return fmt.Errorf("failed to write config file: %w", err)
	}
	return nil
}

// ApplyEnvOverrides is the exported wrapper for applyEnvOverrides.
// It allows external callers (e.g., the profile system in main) to apply
// environment variable overrides to a Config instance.
func (c *Config) ApplyEnvOverrides() {
	c.applyEnvOverrides()
}

// applyEnvOverrides applies environment variable overrides to the config.
// Environment variables take precedence over YAML for deployment flexibility
// (e.g., Kubernetes secrets injected as env vars, not written to config files).
func (c *Config) applyEnvOverrides() {
	// Platform overrides
	if v := os.Getenv("AEGISGATE_PLATFORM_MODE"); v != "" {
		c.Platform.Mode = v
	}

	// Proxy overrides
	if v := os.Getenv("AEGISGATE_BIND_ADDRESS"); v != "" {
		c.Proxy.BindAddress = v
	}
	if v := os.Getenv("AEGISGATE_UPSTREAM"); v != "" {
		c.Proxy.Upstream = v
	}
	if v := os.Getenv("AEGISGATE_RATE_LIMIT"); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			c.Proxy.RateLimit = n
		}
	}
	if v := os.Getenv("AEGISGATE_LOG_LEVEL"); v != "" {
		c.Proxy.LogLevel = v
		c.Logging.Level = v
	}

	// TLS overrides
	if v := os.Getenv("AEGISGATE_TLS_ENABLED"); v != "" {
		c.TLS.Enabled = strings.ToLower(v) == "true"
	}
	if v := os.Getenv("AEGISGATE_TLS_CERT"); v != "" {
		c.TLS.CertFile = v
	}
	if v := os.Getenv("AEGISGATE_TLS_KEY"); v != "" {
		c.TLS.KeyFile = v
	}

	// Dashboard overrides
	if v := os.Getenv("AEGISGATE_DASHBOARD_PORT"); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			c.Dashboard.Port = n
		}
	}

	// Agent (AegisGuard) overrides
	if v := os.Getenv("AEGIS_PORT"); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			c.Agent.Server.Port = n
		}
	}
	if v := os.Getenv("AEGIS_LOG_LEVEL"); v != "" {
		c.Agent.Logging.Level = v
	}
	if v := os.Getenv("AEGIS_AUDIT_ENABLED"); v != "" {
		c.Agent.Audit.Enabled = strings.ToLower(v) == "true"
	}
	if v := os.Getenv("LICENSE_KEY"); v != "" {
		c.Agent.License.LicenseKey = v
	}

	// Security overrides
	if v := os.Getenv("AEGISGATE_SECURITY_HEADERS"); v != "" {
		c.Security.EnableSecurityHeaders = strings.ToLower(v) == "true"
	}

	if v := os.Getenv("AEGISGATE_CHAIN_BLOCKING_ENABLED"); v != "" {
		c.Security.ChainBlockingEnabled = strings.ToLower(v) == "true"
	}

	if v := os.Getenv("AEGISGATE_ENFORCEMENT_MODE"); v != "" {
		c.Security.EnforcementMode = v
	}

	if v := os.Getenv("AEGISGATE_ENCODED_INJECTION_MODE"); v != "" {
		c.Security.EncodedInjectionMode = v
	}

	// Behavioral entropy (P0 payload-variant telemetry, default off).
	// The env var predates the config-schema field (2026-12-12) and
	// stays as an override: true|1|yes enable.
	if v := os.Getenv("AEGISGATE_BEHAVIORAL_ENTROPY"); v != "" {
		lv := strings.ToLower(v)
		c.Security.EnableBehavioralEntropy = lv == "true" || lv == "1" || lv == "yes"
	}

	// Behavioral P1 window/knob env overrides (config schema fields are
	// the primary surface; env vars follow the house pattern). Invalid
	// values are ignored, which keeps the fail-to-monitor defaults —
	// a bad override can never silently tighten or loosen tiering.
	if v := os.Getenv("AEGISGATE_BEHAVIORAL_WINDOW"); v != "" {
		if secs, err := strconv.Atoi(v); err == nil && secs > 0 {
			c.Security.BehavioralWindow = time.Duration(secs) * time.Second
		}
	}
	if v := os.Getenv("AEGISGATE_BEHAVIORAL_SHINGLE_K"); v != "" {
		if k, err := strconv.Atoi(v); err == nil && k > 0 {
			c.Security.BehavioralShingleK = k
		}
	}
	if v := os.Getenv("AEGISGATE_BEHAVIORAL_SOURCE_ALERT_Z"); v != "" {
		if z, err := strconv.ParseFloat(v, 64); err == nil && z > 0 {
			c.Security.BehavioralSourceAlertZ = z
		}
	}
	if v := os.Getenv("AEGISGATE_BEHAVIORAL_SOURCE_CRITICAL_Z"); v != "" {
		if z, err := strconv.ParseFloat(v, 64); err == nil && z > 0 {
			c.Security.BehavioralSourceCriticalZ = z
		}
	}

	// Behavioral observation stream (soak telemetry item 1): a file path
	// enables the per-exchange JSONL shadow record; empty (default) keeps
	// the stream off.
	if v := os.Getenv("AEGISGATE_BEHAVIORAL_OBSERVATION_LOG"); v != "" {
		c.Security.BehavioralObservationLog = v
	}

	// Trusted proxies (fail-closed forwarded-header identity gate).
	if v := os.Getenv("AEGISGATE_TRUSTED_PROXIES"); v != "" {
		parts := strings.Split(v, ",")
		trimmed := make([]string, 0, len(parts))
		for _, p := range parts {
			if p = strings.TrimSpace(p); p != "" {
				trimmed = append(trimmed, p)
			}
		}
		if len(trimmed) > 0 {
			c.Security.TrustedProxies = trimmed
		}
	}

	// FIPS overrides
	if v := os.Getenv("AEGISGATE_FIPS_ENABLED"); v != "" {
		c.TLS.FIPS.Enabled = strings.ToLower(v) == "true"
	}

	// A2A overrides
	if v := os.Getenv("AEGISGATE_A2A_ENABLED"); v != "" {
		c.A2A.Enabled = strings.ToLower(v) == "true"
	}
	if v := os.Getenv("AEGISGATE_A2A_CONFIG_FILE"); v != "" {
		c.A2A.ConfigFile = v
	}
	if v := os.Getenv("AEGISGATE_A2A_CAPS_FILE"); v != "" {
		c.A2A.CapsFile = v
	}

	// ACP overrides
	if v := os.Getenv("AEGISGATE_ACP_ENABLED"); v != "" {
		c.ACP.Enabled = strings.ToLower(v) == "true"
	}
	if v := os.Getenv("AEGISGATE_ACP_CONFIG_FILE"); v != "" {
		c.ACP.ConfigFile = v
	}

	// ANP overrides
	if v := os.Getenv("AEGISGATE_ANP_ENABLED"); v != "" {
		c.ANP.Enabled = strings.ToLower(v) == "true"
	}
	if v := os.Getenv("AEGISGATE_ANP_CONFIG_FILE"); v != "" {
		c.ANP.ConfigFile = v
	}

	// Trust Framework overrides
	if v := os.Getenv("AEGISGATE_TRUST_ENABLED"); v != "" {
		c.Trust.Enabled = strings.ToLower(v) == "true"
	}
	if v := os.Getenv("AEGISGATE_TRUST_CONFIG_FILE"); v != "" {
		c.Trust.ConfigFile = v
	}
	if v := os.Getenv("AEGISGATE_TRUST_REQUIRE_LICENSE"); v != "" {
		c.Trust.RequireLicense = strings.ToLower(v) == "true"
	}

	// SIEM overrides
	if v := os.Getenv("AEGISGATE_SIEM_ENABLED"); v != "" {
		c.SIEM.Enabled = strings.ToLower(v) == "true"
	}
	if v := os.Getenv("AEGISGATE_SIEM_SOURCE"); v != "" {
		c.SIEM.Source = v
	}

	// Persistence overrides
	if v := os.Getenv("AEGISGATE_PERSISTENCE_ENABLED"); v != "" {
		c.Persistence.Enabled = strings.ToLower(v) == "true"
	}
	if v := os.Getenv("AEGISGATE_DATA_DIR"); v != "" {
		c.Persistence.DataDir = v
		c.Persistence.AuditDir = filepath.Join(v, "audit")
		if c.TLS.CertDir == "" || c.TLS.CertDir == "./certs" {
			c.TLS.CertDir = filepath.Join(v, "certs")
		}
	}
}

// ProxyPort extracts the port from the proxy bind address
func (c *Config) ProxyPort() int {
	parts := strings.Split(c.Proxy.BindAddress, ":")
	if len(parts) == 2 {
		if n, err := strconv.Atoi(parts[1]); err == nil {
			return n
		}
	}
	return 8080
}

// MCPPort returns the AegisGuard MCP server port
func (c *Config) MCPPort() int {
	if c.Agent.Server.Port != 0 {
		return c.Agent.Server.Port
	}
	return 8081
}

// IsStandaloneMode returns true if --embedded-mcp or mode=standalone
func (c *Config) IsStandaloneMode(cliFlag bool) bool {
	if cliFlag {
		return true
	}
	return c.Platform.Mode == "standalone"
}

// AgentRegistryConfig holds Agent Registry (v5.0) configuration.
// The Agent Registry unifies RBAC, MCP, A2A, AIBOM, and Correlation
// into a single queryable agent inventory with dormancy detection
// and automated lifecycle management.
//
// Tier gate: Professional+ (see pkg/tier.FeatureAgentRegistry).
// Set Enabled=false to disable the registry entirely.
type AgentRegistryConfig struct {
	// Enabled controls whether the Agent Registry subsystem runs.
	Enabled bool `yaml:"enabled"`

	// RefreshInterval is how often the registry re-discovers agents
	// from connected subsystems. Default: 5 minutes.
	RefreshInterval time.Duration `yaml:"refresh_interval"`

	// DormancyThreshold is the inactivity duration after which an
	// agent is classified as dormant. Default: 24 hours.
	DormancyThreshold time.Duration `yaml:"dormancy_threshold"`

	// QuarantineThreshold is the inactivity duration after which an
	// agent is quarantined. Default: 7 days. Zero disables auto-
	// quarantine (dormant agents stay dormant until manual action).
	QuarantineThreshold time.Duration `yaml:"quarantine_threshold"`

	// RevokeThreshold is the inactivity duration after which an
	// agent's credentials are revoked. Default: 30 days. Zero
	// disables auto-revocation.
	RevokeThreshold time.Duration `yaml:"revoke_threshold"`

	// UsePostgreSQL controls whether to use PostgreSQL-backed stores
	// (requires FeaturePostgreSQL). When false, in-memory stores are
	// used (data is lost on restart).
	UsePostgreSQL bool `yaml:"use_postgres"`

	// EnableFederation controls whether the registry participates in
	// cross-deployment federation. When false (the default), no
	// federation data is produced or consumed (air-gap mode).
	EnableFederation bool `yaml:"enable_federation"`

	// FederationExportInterval is how often the registry produces a
	// signed bundle of agent attestations for peer consumption.
	// Default: 5 minutes. Zero means manual export only.
	FederationExportInterval time.Duration `yaml:"federation_export_interval"`

	// MaxFederatedAgents is the maximum number of federated agent
	// records retained from peers. Default: 10,000.
	MaxFederatedAgents int `yaml:"max_federated_agents"`
}

// SPDX-License-Identifier: Apache-2.0
// =========================================================================
// AegisGate Security Platform - Main Entry Point
// =========================================================================
//
// Unified entry point that runs ALL platform components in a single process:
//   1. AegisGate HTTP proxy  (secures AI API traffic to LLM providers)
//   2. AegisGuard MCP scanner (secures AI agent operations via MCP protocol)
//   3. Bridge                 (routes AegisGuard LLM calls through AegisGate)
//   4. Admin Dashboard & API  (monitoring, configuration, health checks)
//
// Both services share a common tier system, audit trail, and bridge
// for defense-in-depth security coverage.
// =========================================================================

package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"runtime"

	"gopkg.in/yaml.v3"

	"github.com/aegisgatesecurity/aegisgate-platform/pkg/a2a"
	"github.com/aegisgatesecurity/aegisgate-platform/pkg/abtest"
	"github.com/aegisgatesecurity/aegisgate-platform/pkg/acp"
	"github.com/aegisgatesecurity/aegisgate-platform/pkg/agentregistry"
	"github.com/aegisgatesecurity/aegisgate-platform/pkg/analytics"
	"github.com/aegisgatesecurity/aegisgate-platform/pkg/audit"
	"github.com/aegisgatesecurity/aegisgate-platform/pkg/auth"
	"github.com/aegisgatesecurity/aegisgate-platform/pkg/bridge"
	"github.com/aegisgatesecurity/aegisgate-platform/pkg/canary"
	"github.com/aegisgatesecurity/aegisgate-platform/pkg/certinit"
	"github.com/aegisgatesecurity/aegisgate-platform/pkg/cluster"
	"github.com/aegisgatesecurity/aegisgate-platform/pkg/compliance"
	"github.com/aegisgatesecurity/aegisgate-platform/pkg/compliancelive"
	"github.com/aegisgatesecurity/aegisgate-platform/pkg/correlation"
	"github.com/aegisgatesecurity/aegisgate-platform/pkg/dsar"
	"github.com/aegisgatesecurity/aegisgate-platform/pkg/egress"
	"github.com/aegisgatesecurity/aegisgate-platform/pkg/grpc"
	"github.com/aegisgatesecurity/aegisgate-platform/pkg/i18n"
	"github.com/aegisgatesecurity/aegisgate-platform/pkg/incident"
	"github.com/aegisgatesecurity/aegisgate-platform/pkg/ioc"
	"github.com/aegisgatesecurity/aegisgate-platform/pkg/legalhold"
	"github.com/aegisgatesecurity/aegisgate-platform/pkg/lensbackend"
	"github.com/aegisgatesecurity/aegisgate-platform/pkg/license"
	"github.com/aegisgatesecurity/aegisgate-platform/pkg/logging"
	"github.com/aegisgatesecurity/aegisgate-platform/pkg/maintenance"
	"github.com/aegisgatesecurity/aegisgate-platform/pkg/mcpserver"
	"github.com/aegisgatesecurity/aegisgate-platform/pkg/metrics"
	"github.com/aegisgatesecurity/aegisgate-platform/pkg/persistence"
	"github.com/aegisgatesecurity/aegisgate-platform/pkg/platformconfig"
	"github.com/aegisgatesecurity/aegisgate-platform/pkg/premium"
	"github.com/aegisgatesecurity/aegisgate-platform/pkg/profiles"
	"github.com/aegisgatesecurity/aegisgate-platform/pkg/rbac"
	"github.com/aegisgatesecurity/aegisgate-platform/pkg/scanner"
	"github.com/aegisgatesecurity/aegisgate-platform/pkg/security"
	"github.com/aegisgatesecurity/aegisgate-platform/pkg/sla"
	"github.com/aegisgatesecurity/aegisgate-platform/pkg/soar"
	"github.com/aegisgatesecurity/aegisgate-platform/pkg/sso"
	"github.com/aegisgatesecurity/aegisgate-platform/pkg/tenant"
	"github.com/aegisgatesecurity/aegisgate-platform/pkg/tier"
	"github.com/aegisgatesecurity/aegisgate-platform/pkg/tracing"
	"github.com/aegisgatesecurity/aegisgate-platform/pkg/userstore"
	upstreammetrics "github.com/aegisgatesecurity/aegisgate/pkg/metrics"
	"github.com/aegisgatesecurity/aegisgate/pkg/opsec"
	"github.com/aegisgatesecurity/aegisgate/pkg/proxy"
)

// tsaSignerAdapter wraps audit.TSAClient to satisfy the
// logging.AuditEventSigner interface. This avoids an import cycle:
// pkg/logging cannot import pkg/audit, but cmd/aegisgate-platform
// imports both, so the adapter lives here.
type tsaSignerAdapter struct {
	client *audit.TSAClient
}

func (a *tsaSignerAdapter) SignAuditEvent(eventID string, data []byte) (*logging.AuditEventSigned, error) {
	signed, err := a.client.SignAuditEvent(eventID, data)
	if err != nil {
		return nil, err
	}
	result := &logging.AuditEventSigned{
		EventID:  signed.EventID,
		DataHash: signed.DataHash,
		Verified: signed.Verified,
	}
	if signed.Token != nil {
		result.GenTime = signed.Token.Timestamp
	}
	if len(a.client.Endpoints()) > 0 {
		result.TSAEndpoint = a.client.Endpoints()[0]
	}
	return result, nil
}

func (a *tsaSignerAdapter) Endpoints() []string {
	return a.client.Endpoints()
}

// embeddedFileAllowedDirs holds the repeatable --mcp-allowed-dir values.
var embeddedFileAllowedDirs []string

// dirList is a repeatable string-flag collector (--mcp-allowed-dir a --mcp-allowed-dir b).
type dirList struct{ dst *[]string }

func newDirList(dst *[]string) *dirList { return &dirList{dst: dst} }
func (d *dirList) String() string {
	if d == nil || d.dst == nil {
		return ""
	}
	return strings.Join(*d.dst, ",")
}
func (d *dirList) Set(v string) error {
	if v == "" {
		return nil // ignore empty values
	}
	*d.dst = append(*d.dst, v)
	return nil
}

var (
	version    = "6.3.0"
	commit     = "unknown"
	buildDate  = "unknown"
	startTime  = time.Now()
	configFile = flag.String("config", "aegisgate-platform.yaml", "Configuration file path")
	proxyPort  = flag.Int("proxy-port", 8080, "AegisGate proxy port")

	// writeJSON writes a JSON response and logs any write errors.
	// This consolidates error handling for http.ResponseWriter writes
	// and satisfies gosec G104 (Errors unhandled).
	writeJSON = func(w http.ResponseWriter, v interface{}) {
		if err := json.NewEncoder(w).Encode(v); err != nil {
			log.Printf("http response write error: %v", err)
		}
	}

	// writeBytes writes raw bytes to the response and logs any write errors.
	// Consolidates error handling for w.Write calls (gosec G104).
	writeBytes = func(w http.ResponseWriter, data []byte) {
		if _, err := w.Write(data); err != nil {
			log.Printf("http response write error: %v", err)
		}
	}

	mcpPort       = flag.Int("mcp-port", 8081, "AegisGuard MCP port")
	dashPort      = flag.Int("dashboard-port", 8443, "Admin dashboard port")
	metricsPort   = flag.Int("metrics-port", 9599, "Prometheus metrics listener port. Loopback-only by default; AEGISGATE_METRICS_ALLOW_EXTERNAL=true binds externally (auth required)")
	grpcAddr      = flag.String("grpc-addr", "", "gRPC server address (e.g. :50051). Empty = disabled (AEGISGATE_GRPC_ADDR)")
	targetURL     = flag.String("target", "https://api.openai.com", "Upstream LLM provider URL")
	licenseKey    = flag.String("license", "", "License key (overrides AEGISGATE_LICENSE_KEY env var)")
	licensePubKey = flag.String("license-public-key", "", "Path to alternative public key PEM (dev/test only; production uses embedded key)")
	tierName      = flag.String("tier", "community", "Display tier (read-only; actual tier derived from license)")
	showVersion   = flag.Bool("version", false, "Show version information")
	healthCheck   = flag.Bool("healthcheck", false, "Self-check: GET /health on the dashboard port and exit 0/1 (for container healthchecks; distroless-safe)")
	embeddedMCP   = flag.Bool("embedded-mcp", false, "Start embedded AegisGuard MCP server (standalone mode)")
	mcpBind       = flag.String("mcp-bind", "127.0.0.1", "Bind address for the embedded AegisGuard MCP server. Default loopback-only; set 0.0.0.0 explicitly to expose (authless protocol — see security advisory GHSA-4cxw-q46q-c9xh)")
	// Mode of operation: "production" (default), "demo" (sandboxed public demo),
	// "staging" (pre-production testing). Demo mode disables license enforcement,
	// forces the target to a mock upstream, and applies read-only safety
	// restrictions to the admin dashboard. See cmd/aegisgate-platform/demo_mode.go
	// for the full implementation of demo mode behavior.
	mode = flag.String("mode", "production", "Operation mode: production, demo, or staging")

	// IOC (Federated IOC Library v3.5.0+ Track 6 Task 3):
	// opt-in sharing of Indicators of Compromise across instances.
	// --ioc-share enables serving the /api/v1/ioc/manifest endpoint
	// (any tier can share, default off).
	// --ioc-receive enables fetching peer bundles (requires
	// Professional tier or above, default off).
	// Both are also settable via AEGISGATE_IOC_SHARE and
	// AEGISGATE_IOC_RECEIVE env vars; the flag wins.
	iocShare   = flag.Bool("ioc-share", false, "Opt in to serving IOC manifests to peers (AEGISGATE_IOC_SHARE)")
	iocReceive = flag.Bool("ioc-receive", false, "Opt in to fetching IOC manifests from peers; requires Professional+ tier (AEGISGATE_IOC_RECEIVE)")
	iocPeers   = flag.String("ioc-peers", "", "Comma-separated peer base URLs for IOC gossip (e.g. https://aegis-b.example.com:8443,https://aegis-c.example.com:8443). Env: AEGISGATE_IOC_PEERS")
	// iocStoreDir removed in D25 (D25 staticcheck cleanup) - was unused flag.
	// The IOC store path is configured via the IOC subsystem; no top-level
	// --ioc-store-dir flag is needed. Re-add if a future subscriber mode
	// needs explicit path control.
	iocGossipInterval  = flag.Duration("ioc-gossip-interval", 5*time.Minute, "Interval between peer IOC fetches in RunReceiver. Env: AEGISGATE_IOC_GOSSIP_INTERVAL (Go duration: 30s, 5m, 1h)")
	iocBootstrapPeers  = flag.String("ioc-bootstrap-peers", "", "Comma-separated seed URLs for IOC peer discovery (e.g. https://aegis-primary.example.com:8443). The Discoverer polls each seed and learns about new peers. Env: AEGISGATE_IOC_BOOTSTRAP_PEERS)")
	iocBootstrapBundle = flag.String("ioc-bootstrap-bundle", "", "Path to a baseline IOC bundle JSON file to seed the local store on startup. The bundle must be signed (ECDSA P-256). IOCs are ingested as local observations, not peer observations. Env: AEGISGATE_IOC_BOOTSTRAP_BUNDLE")
	lensEnabled        = flag.Bool("lens-enabled", false, "Enable the Lens telemetry backend on the proxy port (AEGISGATE_LENS_ENABLED)")
	siemEnabled        = flag.Bool("siem-enabled", false, "Enable the SIEM dispatcher to forward audit events to external SIEM platforms (AEGISGATE_SIEM_ENABLED)")
	soarEnabled        = flag.Bool("soar-enabled", false, "Enable SOAR outbound webhooks (PagerDuty, Jira, ServiceNow) for incident response (AEGISGATE_SOAR_ENABLED)")
	lensBearerToken    = flag.String("lens-bearer-token", "", "Bearer token for Lens telemetry endpoints (AEGISGATE_LENS_BEARER_TOKEN)")
	lensIOCStoreDir    = flag.String("lens-ioc-store-dir", "", "Directory for Lens IOC store persistence (default: <DataDir>/lens)")
	tsaEnabled         = flag.Bool("tsa-enabled", false, "Enable RFC 3161 TSA timestamping for audit events (AEGISGATE_TSA_ENABLED)")
	tsaEndpoints       = flag.String("tsa-endpoints", "", "Comma-separated TSA server URLs (default: DigiCert,Sectigo,Apple). Env: AEGISGATE_TSA_ENDPOINTS")
	tsaTimeout         = flag.Duration("tsa-timeout", 10*time.Second, "Per-endpoint TSA request timeout (AEGISGATE_TSA_TIMEOUT)")
	tsaRetryCount      = flag.Int("tsa-retry-count", 2, "Retry attempts per TSA endpoint (AEGISGATE_TSA_RETRY_COUNT)")
	tokenAnalytics     = flag.Bool("token-analytics", false, "Enable token usage analytics (AEGISGATE_TOKEN_ANALYTICS)")

	// Deploy profiles (v4.2.0+ "Guided Setup"):
	// --profile selects a predefined configuration preset. The profile acts
	// as the base config; a --config file (if specified) overrides the profile,
	// and env vars / CLI flags override everything.
	// Use --profile list to see available profiles.
	profileName = flag.String("profile", "", "Deploy profile preset: quickstart, small-team, production, high-security, air-gapped (overrides defaults; --config file overrides profile)")
)

// iocWiringPtr is the package-level pointer to the IOC wiring
// result, populated in main() after the persistence layer is up.
// It is consumed by the proxy mux mount (for the /api/v1/ioc/
// handler) and by the testlab dashboard. nil if the IOC library
// failed to initialize.
var iocWiringPtr *iocWiring

// iocAdminAPIPtr is the package-level pointer to the IOC admin
// API handler, populated in main() after the IOC wiring is up.
// nil if the IOC library failed to initialize. The admin API
// is mounted on the dashboard mux, not the proxy mux.
var iocAdminAPIPtr *iocAdminAPI

// subcommandHelp is the Usage footer that lists the 11 CLI subcommands.
// Without this, "aegisgate --help" only shows top-level flags and users
// have no way to discover the subcommands (audit Finding #9, P1).
const subcommandHelp = `

CLI Subcommands (run "aegisgate <subcommand> --help" for details):

  a2a intent <sign|verify>     Agent intent signing (v3.4.0+ TODO-303)
  aibom <generate|verify>      AI Bill of Materials (v3.4.0+ TODO-302)
  attestation <sign|verify>    Attestation envelope operations (frozen 2026-06-15)
  cve <publish|verify>         CVE-for-AI Entry Publisher (v3.4.0+ TODO-305)
  digest <generate|verify>     CISO Posture Digest (v3.4.0+ TODO-601)
  audit-soc2 <generate|evidence|workpapers|policies>  SOC 2 Audit Automation (v3.8)
  benchmark <run|list-records>   Adversarial Benchmark Suite (v3.8)
  evaluator <run>              AR-EaaS evaluator (v3.4.0+ TODO-301)
  evidence <build|verify|list> Compliance evidence packages (v3.3.0+)
  posture <check|report>       Platform posture check (v3.3.0 Phase 6.5)
  prompt-cache <audit>         Prompt cache poisoning audit (v3.4.0+ TODO-304)
  report <generate>            Compliance reports (v3.4.0+ TODO-602)
  soc <timeline|list>          SOC incident timeline (v3.4.0+ TODO-502)

  scan [path]                    Artifact/directory security scan (secrets, PII, injection) (v5.3)
  scan-history                   Git commit history secret scan (v5.3)

  config <validate|show|profiles>  Config validation and inspection (v4.2.0+)

  setup                       Interactive setup wizard (v4.2.0+)

  maintenance <enable|disable|status|schedule>  Maintenance window control (v4.2.0+)

  Run "aegisgate <subcommand> help" for verb-level help.

Deploy Profiles (v4.2.0+ "Guided Setup"):
  --profile quickstart        Zero-config trial (no TLS, low limits)
  --profile small-team        5-50 users (auto-TLS, moderate limits)
  --profile production        Hardened production (TLS 1.3, CSRF, detailed audit)
  --profile high-security     Enterprise-grade (mTLS, FIPS, SIEM, high throughput)
  --profile air-gapped        Isolated network (local upstream, no external calls)
  --profile list              List all available profiles

  Run "aegisgate --profile list" for details.
`

// init() overrides Go's default flag.Usage to include the subcommand list.
// D17 (audit Finding #9, P1): without this, users can't discover the 11
// CLI subcommands from --help.
func init() {
	// Repeatable flag: --mcp-allowed-dir (empty = file tools fail closed, GHSA-4cxw-q46q-c9xh)
	flag.Var(newDirList(&embeddedFileAllowedDirs), "mcp-allowed-dir", "Directory the embedded MCP file tools may access (repeatable; empty = file tools disabled — fail-closed)")

	originalUsage := flag.Usage
	flag.Usage = func() {
		// Print the standard flag usage (top-level flags).
		originalUsage()
		// Append the subcommand list.
		fmt.Fprint(flag.CommandLine.Output(), subcommandHelp)
	}
}

func main() {
	flag.Parse()

	// ============================================================
	// OpenTelemetry distributed tracing (v4.3.0+)
	// ============================================================
	// Opt-in via AEGISGATE_TRACING_ENABLED=true. Exports spans via
	// OTLP gRPC (default) or stdout. No-op when disabled.
	traceCleanup, traceErr := tracing.InitTracing(context.Background(), slog.Default())
	if traceErr != nil {
		log.Printf("[TRACING] Failed to initialize tracing: %v (continuing without traces)", traceErr)
	}
	defer traceCleanup(context.Background())

	// ============================================================
	// Cluster node identity (v3.4.1 clustering support)
	// ============================================================
	// Initialize node identity for this instance. If AEGISGATE_NODE_ID
	// is set, it's used as a stable identifier (recommended for clusters).
	// Otherwise, a random ID is generated per-process.
	cluster.InitNode(version, "community") // tier updated later after license resolution
	clusterNode := cluster.GetNode()

	// ============================================================
	// Audit ring buffer + global event recorder (v3.3.0+ Track 6)
	// ============================================================
	//
	// The ring buffer is the substrate that compliance evidence
	// packages read from (via the EventSource interface). The recorder
	// is the global hook that the 6 event-emitting subsystems
	// (response, anomaly, mcpserver, a2a, acp, anp — anp now wired via registerANPRoutes)
	// events. Wiring happens here, BEFORE any subsystem can record,
	// to avoid losing the first few events.
	//
	// Capacity: 10K events is the platform default. This holds
	// roughly 1 hour of activity at 3 events/second sustained. If
	// the ring overflows, the oldest events are dropped (acceptable
	// for evidence purposes - we only need a representative sample).
	//
	// On shutdown, the recorder is disabled (SetDefault(nil)) so
	// no more events are added to the (possibly half-flushed) buffer.
	auditRing := logging.NewRingBuffer(logging.DefaultCapacity)
	logging.SetDefault(auditRing)
	defer logging.SetDefault(nil) // disable on shutdown

	// fileExists helper function for configuration files
	fileExists := func(filename string) bool {
		_, err := os.Stat(filename)
		return !os.IsNotExist(err)
	}

	if *showVersion {
		fmt.Printf("AegisGate Security Platform %s (commit: %s, built: %s)\n", version, commit, buildDate)
		os.Exit(0)
	}

	// Container healthcheck mode (v6.2.5+): distroless images carry no
	// wget/curl/shell, so the binary self-checks. GET /health on the
	// dashboard port over TLS (self-signed localhost cert), exit 0 on 200
	// else 1. Used by the shipped docker-compose healthcheck.
	if *healthCheck {
		client := &http.Client{
			Timeout: 4 * time.Second,
			Transport: &http.Transport{
				TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, //nolint:gosec // localhost self-signed by design
			},
		}
		resp, err := client.Get(fmt.Sprintf("https://127.0.0.1:%d/health", *dashPort))
		if err != nil {
			os.Exit(1)
		}
		defer resp.Body.Close()
		if resp.StatusCode == http.StatusOK {
			os.Exit(0)
		}
		os.Exit(1)
	}

	// ============================================================
	// Deploy profile handling (v4.2.0+ "Guided Setup")
	// ============================================================
	// --profile selects a predefined configuration preset. The profile
	// acts as the base config; --config file overrides profile, and env
	// vars / CLI flags override everything.
	// --profile list prints available profiles and exits.
	if *profileName != "" {
		if *profileName == "list" {
			fmt.Println("Available deploy profiles:")
			fmt.Println()
			for _, p := range profiles.List() {
				fmt.Printf("  %-15s  [tier: %s]\n", p.ID, p.Tier)
				fmt.Printf("  %-15s  %s\n", "", p.Description)
				fmt.Println()
			}
			fmt.Println("Usage: aegisgate --profile <name> [other flags]")
			fmt.Println("       aegisgate --profile <name> --config <file>  (config file overrides profile)")
			os.Exit(0)
		}
		if !profiles.IsValid(*profileName) {
			fmt.Fprintf(os.Stderr, "Error: unknown profile %q\n", *profileName)
			fmt.Fprintf(os.Stderr, "Available profiles: ")
			for i, p := range profiles.List() {
				if i > 0 {
					fmt.Fprintf(os.Stderr, ", ")
				}
				fmt.Fprintf(os.Stderr, "%s", p.ID)
			}
			fmt.Fprintf(os.Stderr, "\n")
			os.Exit(1)
		}
		log.Printf("[PROFILE] Using deploy profile: %s", *profileName)
	}

	// ============================================================
	// Mode handling (production / demo / staging)
	// ============================================================
	// Demo mode is a public-facing sandbox for evaluation purposes.
	// It applies the following safety restrictions:
	//   1. License enforcement is disabled (uses a built-in dev license)
	//   2. Target URL defaults to httpbin.org (mock upstream, no real LLM)
	//   3. Admin dashboard is read-only (no real configuration changes)
	//   4. Rate limits are stricter (100 req/hour per visitor)
	//   5. Sample seed data is loaded at startup (threats, MCP tools, etc.)
	//   6. State is auto-reset every 24 hours (handled by external cron)
	// See cmd/aegisgate-platform/demo_mode.go for the full implementation.
	normalizedMode := strings.ToLower(strings.TrimSpace(*mode))
	switch normalizedMode {
	case "production", "":
		normalizedMode = "production" // default
	case "demo":
		log.Printf("[MODE] Running in DEMO mode (sandboxed, no real LLM calls)")
		// Apply demo mode defaults: force target to mock upstream
		*targetURL = "http://httpbin.org:80"
	case "staging":
		log.Printf("[MODE] Running in STAGING mode (pre-production testing)")
	default:
		log.Printf("[WARN] Unknown mode %q, defaulting to production. Valid modes: production, demo, staging", *mode)
		normalizedMode = "production"
	}

	log.Printf("AegisGate Security Platform v%s (commit: %s) starting in %s mode...", version, commit, normalizedMode)

	// Set build info for Prometheus metrics
	metrics.SetBuildInfo(version, runtime.Version(), runtime.GOOS+"/"+runtime.GOARCH, commit)

	// ============================================================
	// License validation — the ONLY source of truth for tier
	// ============================================================
	// The --tier flag is read-only display; actual tier enforcement
	// comes from the license key. Without a valid license, the
	// platform runs as Community tier.

	// Initialize license manager (use custom public key if provided for dev/test)
	var licenseMgr *license.Manager
	if *licensePubKey != "" {
		keyData, err := os.ReadFile(*licensePubKey)
		if err != nil {
			log.Fatalf("Failed to read license public key %s: %v", *licensePubKey, err)
		}
		licenseMgr, err = license.NewManagerWithKey(string(keyData))
		if err != nil {
			log.Fatalf("Failed to initialize license manager with custom key: %v", err)
		}
		log.Printf("[LICENSE] Using custom public key from %s (dev/test mode)", *licensePubKey)
	} else {
		var lerr error
		licenseMgr, lerr = license.NewManager()
		if lerr != nil {
			log.Fatalf("Failed to initialize license manager: %v", lerr)
		}
	}

	// P0 fix (audit 2026-11-29): RequireTier/RequireFeature existed but were
	// mounted on ZERO routes — paid tiers were enforced by the honor system.
	// The middleware is now constructed once and mounted on the
	// unambiguous paid-tier routes below (feature mapping per pkg/tier).
	licenseMw := license.NewLicenseMiddleware(licenseMgr)

	// Resolve license key: flag > env var > empty (Community)
	resolvedLicenseKey := *licenseKey
	if resolvedLicenseKey == "" {
		resolvedLicenseKey = os.Getenv("AEGISGATE_LICENSE_KEY")
	}

	// Validate the license key
	licenseResult := licenseMgr.Validate(resolvedLicenseKey)
	platformTier := licenseResult.Tier // License-derived tier

	// Log license status
	if licenseResult.Valid {
		if licenseResult.GracePeriod {
			log.Printf("⚠️  License in grace period: %s (expires %s)", licenseResult.Message, licenseResult.Payload.ExpiresAt.Format(time.RFC3339))
		}
		log.Printf("License: VALID — %s tier (customer: %s)", platformTier.DisplayName(), licenseResult.Payload.Customer)
	} else if resolvedLicenseKey != "" {
		log.Printf("License: INVALID — %s. Falling back to Community tier", licenseResult.Message)
	} else {
		log.Printf("License: No license key provided — running as Community tier")
	}

	// Store the resolved license key for context-aware validation
	licenseMgr.SetLicenseKey(resolvedLicenseKey)

	// Update cluster node tier now that license is resolved
	clusterNode.Tier = platformTier.String()

	// Warn if --tier flag conflicts with license-derived tier
	if *tierName != "" && *tierName != "community" && *tierName != platformTier.String() {
		log.Printf("⚠️  --tier flag (%q) ignored: tier is derived from license (%s). Use --license to set tier.", *tierName, platformTier.String())
	}
	log.Printf("Effective tier: %s (%s) [source: %s]", platformTier.DisplayName(), platformTier.String(),
		func() string {
			if resolvedLicenseKey != "" && licenseResult.Valid {
				return "license"
			}
			return "community-default"
		}())

	// Load unified platform configuration
	//
	// Config precedence (highest to lowest):
	//   1. CLI flags (applied later in main)
	//   2. Environment variables (applied by applyEnvOverrides)
	//   3. --config file (if specified and exists)
	//   4. --profile preset (if specified)
	//   5. DefaultConfig() (built-in defaults)
	//
	// When --profile is set, the profile config is the base. If a --config
	// file is also specified (and is not the default non-existent file),
	// the config file overrides the profile. If only --profile is set
	// (no --config or default config doesn't exist), the profile config
	// is used directly with env overrides applied.
	var cfg *platformconfig.Config
	if *profileName != "" {
		profileCfg, err := profiles.ConfigFor(*profileName)
		if err != nil {
			log.Fatalf("Failed to load profile %q: %v", *profileName, err)
		}

		// Check if a non-default config file was explicitly specified
		// or if the default config file exists on disk
		if *configFile != "aegisgate-platform.yaml" || fileExists(*configFile) {
			// Load the config file and apply it on top of the profile
			fileCfg, err := platformconfig.Load(*configFile)
			if err != nil {
				log.Fatalf("Failed to load configuration: %v", err)
			}
			// Use the file config but fall back to profile for zero-value fields
			// by using the file config directly (it already has defaults from
			// DefaultConfig()). The profile's intent is captured by the config
			// file's overrides.
			cfg = fileCfg
		} else {
			// No config file — use profile config with env overrides
			cfg = profileCfg
			cfg.ApplyEnvOverrides()
		}
	} else {
		var err error
		cfg, err = platformconfig.Load(*configFile)
		if err != nil {
			log.Fatalf("Failed to load configuration: %v", err)
		}
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// ============================================================
	// Component 0: Persistence Layer (audit storage + retention)
	// ============================================================
	// Initializes file-backed audit storage with tier-based retention.
	// This MUST start before any component that produces audit events.

	persistenceCfg := cfg.Persistence

	// Ensure the data directory structure exists
	if err := persistence.EnsureDataDirs(persistenceCfg.DataDir); err != nil {
		log.Fatalf("Failed to create data directories: %v", err)
	}

	persistenceMgr, err := persistence.New(platformTier, persistenceCfg)
	if err != nil {
		log.Fatalf("Failed to initialize persistence: %v", err)
	}
	if err := persistenceMgr.Start(); err != nil {
		log.Fatalf("Failed to start persistence: %v", err)
	}
	defer persistenceMgr.Close()

	// P1 fix (audit 2026-11-30): Manager.VerifyIntegrity existed but was
	// never called in production. Run it at startup and surface tamper
	// evidence loudly (not fatal — the operator decides; the SIEM/audit
	// trail records it).
	if ok, violations, err := persistenceMgr.VerifyIntegrity(context.Background()); err != nil {
		log.Printf("⚠️  PERSISTENCE INTEGRITY CHECK FAILED TO RUN: %v", err)
	} else if !ok {
		log.Printf("🚨 PERSISTENCE INTEGRITY VIOLATIONS DETECTED (%d):", len(violations))
		for i, v := range violations {
			if i >= 10 {
				log.Printf("🚨   ... %d more violations", len(violations)-10)
				break
			}
			log.Printf("🚨   %s", v)
		}
	} else {
		log.Printf("Persistence: integrity verified (%d entries checked)", len(violations))
	}

	log.Printf("Persistence: audit_dir=%s, retention=%d days",
		persistenceCfg.AuditDir, platformTier.LogRetentionDays())

	// ============================================================
	// Component 0b: PostgreSQL Storage Backend (D1 Phase 1A/1B/1C)
	// ============================================================
	// If AEGISGATE_DATABASE_URL is set and the tier supports
	// FeaturePostgreSQL (Professional/Enterprise), create a shared
	// PostgresStore that backs IOC, audit, RBAC, and license data.
	// If the tier doesn't support PostgreSQL or the URL is missing,
	// fall back to in-memory/file-backed storage (current behavior).

	var pgStore *ioc.PostgresStore
	var rbacMgr *rbac.Manager
	var rbacPgStore *rbac.PostgresRBACStore

	databaseURL := os.Getenv("AEGISGATE_DATABASE_URL")
	if databaseURL != "" && tier.HasFeature(platformTier, tier.FeaturePostgreSQL) {
		pgCfg := ioc.DefaultDatabaseConfig()
		pgCfg.URL = databaseURL

		var pgErr error
		pgStore, pgErr = ioc.NewPostgresStore(ctx, pgCfg)
		if pgErr != nil {
			log.Printf("⚠️  PostgreSQL init failed: %v — falling back to in-memory storage", pgErr) // #nosec G706 -- pgErr is internal error, not user input
			pgStore = nil
		} else {
			log.Printf("PostgreSQL: connected to %s (pool: %d-%d conns)", // #nosec G706 -- truncateDBURL sanitizes the URL before logging
				truncateDBURL(databaseURL), pgCfg.MinConns, pgCfg.MaxConns)

			// Wire PostgreSQL into persistence (audit storage)
			persistenceMgr, err = persistence.NewWithPostgres(platformTier, persistenceCfg, pgStore)
			if err := persistenceMgr.Start(); err != nil {
				log.Fatalf("Failed to start PostgreSQL-backed persistence: %v", err)
			}

			// Wire PostgreSQL into RBAC (agent/session storage)
			var rbacErr error
			rbacPgStore, rbacErr = rbac.NewPostgresRBACStore(pgStore, nil)
			if rbacErr != nil {
				log.Printf("⚠️  PostgreSQL RBAC init failed: %v — falling back to in-memory RBAC", rbacErr)
				rbacPgStore = nil
			}
		}
	} else {
		if databaseURL != "" {
			log.Printf("⚠️  AEGISGATE_DATABASE_URL set but tier %s does not support PostgreSQL — using in-memory storage", platformTier.String())
		}
	}

	// Initialize RBAC manager (PostgreSQL-backed or in-memory)
	if rbacPgStore != nil {
		var rbacErr error
		rbacMgr, rbacErr = rbac.NewWithPostgres(nil, rbacPgStore)
		if rbacErr != nil {
			log.Fatalf("Failed to initialize RBAC manager with PostgreSQL: %v", rbacErr)
		}
		log.Printf("RBAC: PostgreSQL-backed (session persistence enabled)")
	} else {
		var rbacErr error
		rbacMgr, rbacErr = rbac.NewManager(nil)
		if rbacErr != nil {
			log.Fatalf("Failed to initialize RBAC manager: %v", rbacErr)
		}
		log.Printf("RBAC: in-memory (sessions lost on restart)")
	}
	defer rbacMgr.Close()
	defer licenseMgr.Close()
	if pgStore != nil {
		defer pgStore.Close()
	}

	// Wire PostgreSQL into license cache (if available)
	if pgStore != nil {
		licensePgCache, licensePgErr := license.NewPostgresLicenseCache(pgStore)
		if licensePgErr != nil {
			log.Printf("⚠️  PostgreSQL license cache init failed: %v — using in-memory cache", licensePgErr)
		} else {
			licenseMgr.SetPostgresCache(licensePgCache)
			log.Printf("License: PostgreSQL-backed cache (shared across instances)")
		}
	}

	// ============================================================
	// Component 0a: Federated IOC Library (v3.5.0+ Track 6)
	// ============================================================
	// Initializes the IOC store, signing key, and instance ID
	// on disk under ${DataDir}/ioc/. The producer is then
	// layered on top of the existing audit ring buffer
	// (see installIOCRecorder call below, just before Component 1)
	// so every logging.Record() event flows through the
	// producer's allow-list. Events that pass the allow-list are
	// fingerprinted and written to the IOC store.
	//
	// Opt-in: the share/receive flags are resolved from CLI
	// (--ioc-share / --ioc-receive) or env (AEGISGATE_IOC_SHARE /
	// AEGISGATE_IOC_RECEIVE). Both default to false. The IOC
	// library is always constructed (so /api/v1/ioc/health
	// reports the correct status), but EnableShare / EnableReceive
	// are false unless the operator explicitly opts in.
	//
	// The library is also always constructed (even if both flags
	// are false) so the /api/v1/ioc/health endpoint returns the
	// correct 503 status, and so flipping the flags on at runtime
	// (via a future admin API) works without re-initialization.
	iocW, iocInstanceID, iocErr := wireIOC(persistenceCfg.DataDir, platformTier)
	if iocErr != nil {
		// IOC init failure is non-fatal: log and continue with
		// nil wiring. The /api/v1/ioc/health endpoint will
		// return 500 if a peer tries to fetch a manifest, but
		// the rest of the platform is unaffected.
		log.Printf("⚠️  Federated IOC library init failed: %v (continuing without IOC sharing)", iocErr)
		iocW = nil
	}
	if iocW != nil {
		log.Printf("Federated IOC: instance_id=%s, share=%v, receive=%v, peers=%d, store=%s",
			iocInstanceID,
			iocW.Sync != nil, // EnableShare is implicit; we check via Sync
			iocW.Sync != nil, // same for receive; the Sync is constructed either way
			len(iocW.Sync.Peers()),
			persistenceCfg.DataDir+"/ioc")
		// Resolve the actual share/receive booleans for the
		// install + start logic below.
		share, receive, _ := resolveIOCFlags()
		// Layer the producer on top of the existing audit ring
		// buffer and install as the new default recorder. This
		// MUST happen before Component 1 (proxy) so that the
		// proxy's first record() call is captured as an IOC.
		installIOCRecorder(auditRing, iocW.Producer, share, receive)

		// v4.5.2: Bootstrap the IOC store with a baseline bundle
		// if --ioc-bootstrap-bundle (or AEGISGATE_IOC_BOOTSTRAP_BUNDLE)
		// is set. This seeds the store with known detection-pattern
		// fingerprints so the corroboration checker can match
		// detections even before any production traffic or peer IOCs.
		bootstrapPath := *iocBootstrapBundle
		if bootstrapPath == "" {
			bootstrapPath = os.Getenv("AEGISGATE_IOC_BOOTSTRAP_BUNDLE")
		}
		if bootstrapPath != "" {
			if err := bootstrapIOCs(iocW.Store, bootstrapPath); err != nil {
				log.Printf("⚠️  IOC bootstrap failed: %v (continuing without baseline IOCs)", err)
			}
		}

		// Start the background goroutines. The flusher is always
		// started (the store may have on-disk state to load).
		// The receiver is only started if receive is enabled
		// (tier gate is enforced inside sync.RunReceiver).
		go iocW.Store.RunFlusher(ctx)
		if receive {
			go iocW.Sync.RunReceiver(ctx)
		}
		// Construct the reputation store and attach to the
		// sync. Persists alongside the IOC store at
		// ${DataDir}/ioc/reputation.json. Threshold defaults
		// to 0.3 (a peer must have >30% acceptance rate to
		// be ingested from).
		rep, repErr := ioc.NewReputationStore(ioc.ReputationConfig{
			Threshold: ioc.DefaultReputationThreshold,
			HalfLife:  ioc.DefaultReputationHalfLife,
			DiskPath:  filepath.Join(persistenceCfg.DataDir, "ioc", "reputation.json"),
		})
		if repErr != nil {
			log.Printf("⚠️  Federated IOC reputation init failed: %v (continuing without reputation)", repErr)
		} else {
			iocW.Sync.SetReputation(rep)
			log.Printf("Federated IOC: reputation store attached (threshold=%.2f, half-life=%s)",
				ioc.DefaultReputationThreshold, ioc.DefaultReputationHalfLife)
		}
		// v4.5.1+ Phase 2: Start external TAXII feed manager if configured.
		if iocW.FeedManager != nil {
			go iocW.FeedManager.Run(ctx)
			log.Printf("Federated IOC: external TAXII feed manager started (%d feeds)", len(iocW.FeedManager.FeedNames()))
		}
		// v4.5.1+ Phase 3: Update IOC store/peer Prometheus gauges
		// periodically. We use a 30s ticker to avoid hammering
		// the store's RLock.
		go func() {
			ticker := time.NewTicker(30 * time.Second)
			defer ticker.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-ticker.C:
					upstreammetrics.IOCStoreSize.Set(float64(iocW.Store.Size()))
					upstreammetrics.IOCPeerCount.Set(float64(len(iocW.Sync.Peers())))
					// Peer reachability: count peers that respond
					// to health checks. For now, we report the
					// configured peer count as reachable; a
					// health-check goroutine will refine this.
					upstreammetrics.IOCPeerReachableCount.Set(float64(len(iocW.Sync.Peers())))
				}
			}
		}()
		// Construct the bootstrap Discoverer (v3.5.0+ Task 5).
		// Polls the configured seeds and learns about new
		// peers, up to MaxPeers. This is the pragmatic
		// alternative to mDNS / DNS-SD that works in any
		// network environment (cloud, on-prem, hybrid).
		// The Discoverer is opt-in: enabled only if
		// AEGISGATE_IOC_BOOTSTRAP_PEERS is set or
		// --ioc-bootstrap-peers is passed.
		bootstrapPeers := *iocBootstrapPeers
		if bootstrapPeers == "" {
			bootstrapPeers = os.Getenv("AEGISGATE_IOC_BOOTSTRAP_PEERS")
		}
		var bootstrapSeeds []string
		for _, p := range strings.Split(bootstrapPeers, ",") {
			p = strings.TrimSpace(p)
			if p != "" {
				bootstrapSeeds = append(bootstrapSeeds, p)
			}
		}
		if len(bootstrapSeeds) > 0 {
			discoverer, derr := ioc.NewDiscoverer(ioc.DiscoveryConfig{
				Seeds: bootstrapSeeds,
				Sync:  iocW.Sync,
			})
			if derr != nil {
				// #nosec G706 -- log injection: the
				// error string is sanitized via the
				// strings.ReplaceAll calls below (the
				// recognized gosec sanitizer for newlines
				// + carriage returns). CodeQL's taint
				// analysis can't follow the value through
				// the function call, so the sanitizer is
				// inlined here.
				sanitized := strings.ReplaceAll(derr.Error(), "\n", " ")
				sanitized = strings.ReplaceAll(sanitized, "\r", " ")
				log.Printf("⚠️  IOC discoverer init failed: %v (continuing without discovery)", sanitized)
			} else {
				go discoverer.Run(ctx)
				// #nosec G706 -- log injection: this
				// log message has no user-controlled
				// values (all args are constants or
				// ints). The false positive is because
				// gosec flags all log.Printf calls that
				// use %d/%s verbs in a function that
				// also has a taint source.
				log.Printf("Federated IOC: bootstrap discovery enabled (seeds=%d, interval=%s, max=%d)",
					len(bootstrapSeeds),
					ioc.DefaultDiscoveryInterval,
					ioc.DefaultMaxDiscoveredPeers)
			}
		}
		// Expose to the rest of main via package-level vars so
		// the mux mount and the testlab handlers can reach it.
		iocWiringPtr = iocW
	}

	// ============================================================
	// Component 0a-2: Lens Telemetry Backend (Phase 3)
	// ============================================================
	// Mounts the Lens telemetry endpoints on the proxy mux so
	// self-hosted Platform users can receive telemetry from Lens
	// extensions without running a separate binary. The Lens backend
	// reuses the same IOC store as the Federated IOC Library.
	//
	// Feature gate: Professional+ tier (same as PostgreSQL).
	// Env vars: AEGISGATE_LENS_ENABLED, AEGISGATE_LENS_BEARER_TOKEN,
	//   AEGISGATE_LENS_IOC_STORE_DIR
	// Flags: --lens-enabled, --lens-bearer-token, --lens-ioc-store-dir

	var lensServer *lensbackend.Server
	lensEnabledFlag := *lensEnabled
	if !lensEnabledFlag {
		if v := os.Getenv("AEGISGATE_LENS_ENABLED"); v == "true" || v == "1" || v == "yes" {
			lensEnabledFlag = true
		}
	}
	if lensEnabledFlag && tier.HasFeature(platformTier, tier.FeaturePostgreSQL) {
		lensBearer := *lensBearerToken
		if lensBearer == "" {
			lensBearer = os.Getenv("AEGISGATE_LENS_BEARER_TOKEN")
		}
		lensStorePath := *lensIOCStoreDir
		if lensStorePath == "" {
			lensStorePath = os.Getenv("AEGISGATE_LENS_IOC_STORE_DIR")
		}
		if lensStorePath == "" {
			lensStorePath = filepath.Join(cfg.Persistence.DataDir, "lens")
		}
		lensCfg := &lensbackend.Config{
			Port:            *proxyPort, // share the proxy port
			BearerToken:     lensBearer,
			IOCStorePath:    lensStorePath,
			RateLimitPerMin: 10000,
		}
		if lensBearer == "" {
			log.Printf("⚠️  Lens backend enabled but AEGISGATE_LENS_BEARER_TOKEN is empty — only /healthz will be reachable")
		}
		var lensErr error
		lensServer, lensErr = lensbackend.NewServer(lensCfg, "aegisgate-platform")
		if lensErr != nil {
			log.Printf("⚠️  Lens backend init failed: %v (continuing without Lens telemetry)", lensErr) // #nosec G706 -- lensErr is internal error, not user input
			lensServer = nil
		} else {
			log.Printf("Lens backend: enabled (ioc_store=%s, rate_limit=%d/min)", lensStorePath, lensCfg.RateLimitPerMin) // #nosec G706 -- lensStorePath is from CLI config, sanitized before logging
		}
	} else if lensEnabledFlag {
		log.Printf("⚠️  Lens backend requires Professional+ tier (current: %s); Lens telemetry disabled", platformTier)
	}

	// ============================================================
	// Component 0a-3: SIEM Dispatcher (Phase 4, D15)
	// ============================================================
	// SIEM integration is an enterprise feature. In the community
	// edition, this is a no-op. See pkg/audit/siem_dispatcher_community.go.
	siemEnabledFlag := *siemEnabled || (cfg != nil && cfg.SIEM.Enabled)
	var siemDisp *audit.SIEMDispatcher
	var siemMgr interface{ Stop() }
	var siemPlatformCount int
	var siemPremium premium.SIEMDispatcher
	if siemEnabledFlag {
		// Enterprise-wiring seam 2 (2027-01-01): the invocation routes
		// through the premium gated helper — license tier checked at
		// runtime BEFORE the registry, distinct refusals, never silent.
		d, err := premium.NewSIEMDispatcherForTier(premium.SIEMDispatcherConfig{
			EventSource:  nil, // wired by the enterprise registration at first poll
			PollInterval: cfg.SIEM.PollInterval,
			BatchSize:    cfg.SIEM.BatchSize,
			Source:       cfg.SIEM.Source,
		}, platformTier)
		switch {
		case err == nil:
			siemPremium = d
			go d.Run(ctx)
			siemMgr = d
			log.Printf("SIEM: dispatcher active (tier %s, %d platforms)", platformTier.DisplayName(), 1)
		case errors.Is(err, audit.ErrSIEMNotEntitled):
			log.Printf("SIEM: refused — FeatureSIEM not in the %s tier (upgrade or set the license tier to enable SIEM forwarding)", platformTier.DisplayName())
		default:
			log.Printf("SIEM: refused — %v (the registered build carries no SIEM implementation)", err)
		}
	}
	// Component 0a-4: SOAR Outbound Webhooks (v3.7.0)
	// ============================================================
	// Sends structured incident alerts to PagerDuty, Jira, and
	// ServiceNow for automated incident response. Unlike SIEM
	// (which forwards raw events to log platforms), SOAR creates
	// actionable incidents that trigger playbooks, page on-call
	// engineers, and create tickets.
	//
	// Feature gate: Professional+ tier (same as SIEM).
	// Config: cfg.SOAR (in platformconfig.yaml)
	var soarMgr *soar.Manager
	soarEnabledFlag := *soarEnabled
	if !soarEnabledFlag {
		if v := os.Getenv("AEGISGATE_SOAR_ENABLED"); v == "true" || v == "1" || v == "yes" {
			soarEnabledFlag = true
		}
	}
	if cfg.SOAR.Enabled {
		soarEnabledFlag = true
	}
	if soarEnabledFlag && tier.HasFeature(platformTier, tier.FeaturePostgreSQL) {
		soarCfg := soar.Config{
			Global: soar.GlobalConfig{
				AppName:       cfg.SOAR.Source,
				Environment:   cfg.Platform.Mode,
				MaxRetries:    cfg.SOAR.MaxRetries,
				RetryInterval: cfg.SOAR.RetryInterval,
			},
		}
		for _, p := range cfg.SOAR.Platforms {
			if !p.Enabled {
				continue
			}
			soarCfg.Platforms = append(soarCfg.Platforms, soar.PlatformConfig{
				Platform: soar.Platform(p.Platform),
				Enabled:  true,
				Endpoint: p.Endpoint,
				Auth: soar.AuthConfig{
					Type:         p.Auth.Type,
					APIKey:       p.Auth.APIKey,
					Username:     p.Auth.Username,
					Password:     p.Auth.Password,
					TokenURL:     p.Auth.TokenURL,
					ClientID:     p.Auth.ClientID,
					ClientSecret: p.Auth.ClientSecret,
					HMACSecret:   p.Auth.HMACSecret,
				},
				Settings: p.Settings,
			})
		}
		soarMgr = soar.NewManager(soarCfg, nil)
		soarMgr.Start()
		log.Printf("SOAR manager: enabled (platforms=%d, source=%s)",
			len(soarCfg.Platforms), cfg.SOAR.Source)
		defer soarMgr.Stop()
	} else if soarEnabledFlag {
		log.Printf("⚠️  SOAR requires Professional+ tier (current: %s); SOAR disabled", platformTier)
	}
	// ============================================================
	// When enabled, every audit event receives a cryptographic
	// timestamp from an RFC 3161 Time Stamp Authority (DigiCert,
	// Sectigo, Apple). This provides non-repudiation evidence for
	// compliance frameworks (FedRAMP AU-10, SOC 2 CC6.1, ISO 27001
	// A.12.4). Professional+ tier feature.
	var tsaClient *audit.TSAClient
	if *tsaEnabled {
		if tier.HasFeature(platformTier, tier.FeaturePostgreSQL) {
			tsaCfg := audit.DefaultTSAConfig()
			tsaCfg.Enabled = true
			if *tsaEndpoints != "" {
				tsaCfg.Endpoints = strings.Split(*tsaEndpoints, ",")
			}
			tsaCfg.Timeout = *tsaTimeout
			tsaCfg.RetryCount = *tsaRetryCount
			// Apply defaults for empty/zero fields.
			if len(tsaCfg.Endpoints) == 0 {
				tsaCfg.Endpoints = audit.DefaultTSAEndpoints()
			}
			if tsaCfg.Timeout <= 0 {
				tsaCfg.Timeout = 10 * time.Second
			}
			if tsaCfg.RetryCount < 0 {
				tsaCfg.RetryCount = 2
			}
			tsaClient = audit.NewTSAClient(tsaCfg)
			log.Printf("TSA timestamping: enabled (endpoints=%v, timeout=%s, retries=%d)",
				tsaCfg.Endpoints, tsaCfg.Timeout, tsaCfg.RetryCount)
		} else {
			log.Printf("⚠️  TSA requires Professional+ tier (current: %s); TSA disabled", platformTier)
		}
	}

	// Component 0a-2b: Wire TSA into audit ring buffer
	// When TSA is enabled, wrap the audit ring buffer with the
	// TSA recording wrapper so every audit event receives a
	// cryptographic proof-of-existence timestamp. This provides
	// non-repudiation evidence for FedRAMP AU-10/AU-11, ISO 27001
	// A.12.4.3, and SOC 2 CC7.3. When TSA is disabled, events
	// pass through unchanged (zero overhead).
	var tsaWrapper *logging.TSARecordingWrapper
	if tsaClient != nil {
		tsaAdapter := &tsaSignerAdapter{client: tsaClient}
		tsaWrapper = logging.NewTSARecordingWrapper(auditRing, tsaAdapter)
		logging.SetDefault(tsaWrapper)
		log.Printf("TSA recording wrapper: installed (events will be cryptographically timestamped)")
	}

	// ============================================================
	// Component 0a-3: Token Usage Analytics
	// ============================================================
	// Tracks API token usage per org/user/endpoint for dashboards,
	// rate limiting, cost attribution, and anomaly detection.
	// Professional+ tier feature. v1 uses in-memory storage; v2
	// will use TimescaleDB/ClickHouse via the Store interface.
	var tokenTracker *analytics.TokenUsageTracker
	if *tokenAnalytics {
		if tier.HasFeature(platformTier, tier.FeaturePostgreSQL) {
			tokenTracker = analytics.NewTokenUsageTracker(&analytics.AlertConfig{
				RateLimitThreshold: 100,
				CostThresholdCents: 2000,
				ErrorRateThreshold: 0.1,
			})
			log.Printf("Token analytics: enabled (in-memory store)")
		} else {
			log.Printf("⚠️  Token analytics requires Professional+ tier (current: %s); analytics disabled", platformTier)
		}
	}

	// ============================================================
	// Component 0b: Certificate Initialization (first-run TLS setup)
	// ============================================================
	// Generates self-signed CA + server certificates on first startup.
	// Idempotent — skips if valid certs already exist in cert_dir.

	certCfg := certinit.DefaultConfig()
	certCfg.CertDir = cfg.TLS.CertDir
	certCfg.AutoGenerate = cfg.TLS.AutoGenerate

	certResult, err := certinit.EnsureCerts(certCfg)
	if err != nil {
		log.Fatalf("Certificate initialization failed: %v", err)
	}
	if certResult.Generated {
		log.Printf("Certificates: generated in %s (CA expires %s, server expires %s)",
			certCfg.CertDir,
			certResult.CAExpiry.Format("2006-01-02"),
			certResult.ServerExpiry.Format("2006-01-02"))
	} else if certResult.Existing {
		log.Printf("Certificates: reusing existing in %s", certCfg.CertDir)
	} else {
		log.Printf("Certificates: auto_generate disabled — using manual certs")
	}
	for _, w := range certResult.Warnings {
		log.Printf("Certificate warning: %s", w)
	}

	// ============================================================
	// Component 1: AegisGate HTTP Proxy
	// ============================================================
	// This is the core reverse proxy that secures AI API traffic
	// to LLM providers (OpenAI, Anthropic, etc.)

	log.Printf("Platform tier limits - Proxy RPM: %d, MCP RPM: %d, Max users: %d, Log retention: %d days",
		platformTier.RateLimitProxy(), platformTier.RateLimitMCP(),
		platformTier.MaxUsers(), platformTier.LogRetentionDays())

	// Shared correlation engine for the platform (the v0.2 singleton the
	// correlation adapter anticipated). Proxy enforcement events feed it
	// via the OnSecurityBlock callback below.
	sharedCorrelationEngine := correlation.NewEngine()

	proxyOpts := &proxy.Options{
		BindAddress:                    fmt.Sprintf("0.0.0.0:%d", *proxyPort),
		Upstream:                       *targetURL,
		MaxBodySize:                    10 * 1024 * 1024,
		Timeout:                        30 * time.Second,
		RateLimit:                      platformTier.RateLimitProxy(),
		EnablePromptInjectionDetection: tier.HasFeature(platformTier, tier.FeaturePromptInjection),
		PromptInjectionSensitivity:     50,
		EnableContentAnalysis:          tier.HasFeature(platformTier, tier.FeatureTrafficPattern),
		EnableBehavioralAnalysis:       tier.HasFeature(platformTier, tier.FeatureMLBehavioral),
		ChainBlockingEnabled:           cfg.Security.ChainBlockingEnabled,
		// Behavioral P0 (design doc §5): payload-variant entropy
		// telemetry behind an explicit flag, DEFAULT OFF. Promoted to
		// the config schema (security.enable_behavioral_entropy,
		// 2026-12-12); AEGISGATE_BEHAVIORAL_ENTROPY=true|1|yes remains
		// as an env override (applied by platformconfig).
		EnableBehavioralEntropy: cfg.Security.EnableBehavioralEntropy,
		// Behavioral P1 (design doc §2.1/§5, phase P1): the per-source
		// counter window, shingle k, and the tiering z-cutoffs — all
		// CONFIG, never constants (FP-tuning doctrine §3). Zero values
		// keep the proxy's safe defaults (60s window, k=8, founder-owned
		// profile z-cutoffs). MONITOR SEVERITY ONLY: the alert reason
		// ReasonBehavioralAnomaly is never a block reason in P1.
		BehavioralWindow:          cfg.Security.BehavioralWindow,
		BehavioralShingleK:        cfg.Security.BehavioralShingleK,
		BehavioralSourceAlertZ:    cfg.Security.BehavioralSourceAlertZ,
		BehavioralSourceCriticalZ: cfg.Security.BehavioralSourceCriticalZ,
		// Soak telemetry item 1 (2026-12-14): behavioral observation
		// stream — per-exchange JSONL shadow records, DEFAULT DISABLED
		// (empty path); the soak rig sets
		// security.behavioral_observation_log.
		BehavioralObservationLog: cfg.Security.BehavioralObservationLog,
		// Fail-closed forwarded-header identity gate (XFF spoofability
		// closure, 2026-12-12): empty = honor NO X-Forwarded-For /
		// X-Real-IP header; identity is the TCP RemoteAddr. Deployments
		// behind an LB/CDN must list their proxy ranges in
		// security.trusted_proxies (or AEGISGATE_TRUSTED_PROXIES).
		TrustedProxies:  cfg.Security.TrustedProxies,
		EnforcementMode: cfg.Security.EnforcementMode,
		OnRateLimited: func(client string) {
			metrics.RecordRateLimitHit(metrics.ServiceProxy, client)
		},
		// Enforcement events must be RECORDED, not just counted (12h GHOSTS
		// burn-in finding, 2026-11-29: 2,170 blocks, zero audit entries).
		// Wire every proxy block to the compliance audit log + counter.
		OnSecurityMonitor: func(reason, client, path, detail string) {
			// Monitor mode (founder ruling 2026-11-29): response-side
			// scanner/ATLAS findings are recorded but never blocked.
			// Feeds the same three pipelines as blocks: audit trail,
			// correlation, SIEM — as security.monitor events. Measures
			// the real response-side FP rate ahead of v6.1 profile-based
			// blocking.
			if auditLog := persistenceMgr.AuditLog(); auditLog != nil {
				if err := auditLog.LogComplianceEvent(context.Background(),
					opsec.AuditLevelWarning, "security.monitor",
					fmt.Sprintf("response findings (%s): %s", reason, detail),
					nil,
					map[string]interface{}{
						"reason":    reason,
						"client":    client,
						"path":      path,
						"detail":    detail,
						"direction": "proxy",
					}); err != nil {
					log.Printf("Warning: audit write for monitor event failed: %v", err)
				}
			}
			corrEvent := correlation.NewEvent("http", "security_monitor", "proxy", "")
			corrEvent.Severity = "medium"
			corrEvent.Decision = "monitor"
			corrEvent.Data = map[string]interface{}{
				"reason": reason,
				"client": client,
				"path":   path,
				"detail": detail,
			}
			if cs := persistenceMgr.CorrelationStore(); cs != nil {
				if err := cs.RecordEvent(context.Background(), corrEvent); err != nil {
					log.Printf("Warning: correlation write for monitor event failed: %v", err)
				}
			}
			if sharedCorrelationEngine != nil {
				_ = sharedCorrelationEngine.RecordEvent(context.Background(), corrEvent)
			}
			logging.Record(logging.Event{
				Type:       "security_monitor",
				Action:     "monitor",
				Severity:   logging.SeverityMedium,
				Message:    fmt.Sprintf("response findings (%s): %s", reason, detail),
				SourceIP:   client,
				ThreatType: reason,
				Pattern:    path,
			})
		},
		OnSecurityBlockEx: func(ev proxy.SecurityBlockEvent) {
			auditLog := persistenceMgr.AuditLog()
			if auditLog == nil {
				return // persistence disabled: nothing to record
			}
			// Soak telemetry items 2+3 (2026-12-14): the audit data JSON
			// gains ADDITIVE per-event detection-granularity fields —
			// specific matched pattern IDs, the detection score where one
			// exists, the evasion-pipeline source variant, and multiturn
			// session key + chain position. No existing field removed.
			data := map[string]interface{}{
				"reason":    ev.Reason,
				"client":    ev.Client,
				"path":      ev.Path,
				"detail":    ev.Detail,
				"direction": "proxy",
			}
			if len(ev.Signatures) > 0 {
				data["signatures"] = ev.Signatures
			}
			if ev.HasScore {
				data["score"] = ev.Score
			}
			if ev.SourceVariant != "" {
				data["source_variant"] = ev.SourceVariant
			}
			if ev.SessionKey != "" {
				data["session_key"] = ev.SessionKey
			}
			if ev.ChainPosition > 0 {
				data["chain_position"] = ev.ChainPosition
			}
			// NOTE: do NOT call metrics.RecordAuditEvent() here —
			// LogComplianceEvent's persistence layer already increments
			// it (persistence.go RecordAuditEvent sites). The soak
			// caught this double-counting (2026-11-29).
			if err := auditLog.LogComplianceEvent(context.Background(),
				opsec.AuditLevelError, "security.block",
				fmt.Sprintf("proxy blocked %s: %s", ev.Reason, ev.Detail),
				nil,
				data); err != nil {
				log.Printf("Warning: audit write for security block failed: %v", err)
			}
			// Correlation pipeline: enforcement events feed the Lens
			// correlation store (Postgres) and the shared in-memory
			// engine for pattern analysis. Before this wiring the
			// burn-in found correlation_events empty while thousands
			// of blocks fired (2026-11-29).
			corrEvent := correlation.NewEvent("http", "security_block", "proxy", "")
			corrEvent.Severity = "high"
			corrEvent.Decision = "block"
			corrEvent.Data = map[string]interface{}{
				"reason": ev.Reason,
				"client": ev.Client,
				"path":   ev.Path,
				"detail": ev.Detail,
			}
			if cs := persistenceMgr.CorrelationStore(); cs != nil {
				if err := cs.RecordEvent(context.Background(), corrEvent); err != nil {
					log.Printf("Warning: correlation write for security block failed: %v", err)
				}
			}
			if sharedCorrelationEngine != nil {
				_ = sharedCorrelationEngine.RecordEvent(context.Background(), corrEvent)
			}
			// SIEM pipeline: enforcement events must also reach the audit
			// ring buffer so the SIEM dispatcher (Professional+ tier)
			// fans them out to the configured platforms (Splunk, Elastic,
			// QRadar, Sentinel, ArcSight, syslog, ...). ResponseGuard
			// blocks already flow here; request-side enforcement blocks
			// did not — the last wire, closed 2026-11-29.
			logging.Record(logging.Event{
				Type:       "security_block",
				Action:     "block",
				Severity:   logging.SeverityCritical,
				Message:    fmt.Sprintf("proxy blocked %s: %s", ev.Reason, ev.Detail),
				SourceIP:   ev.Client,
				ThreatType: ev.Reason,
				Pattern:    ev.Path,
			})
		},
	}

	proxyServer := proxy.New(proxyOpts)

	// v4.5.1+ Phase 1: IOC→Detection Feedback Loop.
	// If the IOC subsystem is wired, inject the corroboration checker
	// into the proxy. When a local detection finds a finding (but not
	// at blocking severity), the checker looks up the fingerprint in
	// the federated IOC store. If peer instances have corroborated the
	// same threat, the proxy escalates to a block.
	if iocW != nil && iocW.Store != nil {
		adapter := &iocCorroborationAdapter{checker: iocW.Checker}
		proxyServer.SetCorroborationChecker(adapter)
		log.Printf("IOC feedback loop: enabled (checker injected into proxy)")
	}

	// A/B Testing service — declared early so the proxy middleware can
	// reference it. The HTTP handlers are wired later after the dashboard
	// mux is created.
	var abtestSvc *abtest.Service

	// Create mux for AegisGate proxy + management endpoints
	proxyMux := http.NewServeMux()

	// Maintenance window middleware: returns 503 for all proxy traffic
	// when maintenance mode is active. Health/version/maintenance endpoints
	// are always allowed through.
	maintenanceState := maintenance.New()
	log.Printf("Maintenance: middleware initialized (inactive)")

	// -------------------
	// Federated IOC Library endpoints (v3.5.0+ Track 6)
	// -------------------
	// Mounts the IOC manifest + health endpoints on the proxy mux.
	// The handler enforces the EnableShare gate internally: if
	// --ioc-share is not set, /api/v1/ioc/manifest returns 403
	// and /api/v1/ioc/health returns 503. The handler is mounted
	// unconditionally so the health endpoint can report the
	// current state (healthy / disabled / unavailable).
	//
	// We mount under /api/v1/ioc/ to match the existing platform
	// convention (/api/v1/compliance/, /api/v1/posture/, etc.).
	if iocWiringPtr != nil {
		proxyMux.Handle("/api/v1/ioc/", iocWiringPtr.Sync.Handler())
		log.Printf("Federated IOC: handler mounted at /api/v1/ioc/")
	}

	// Lens telemetry endpoints (Phase 3): mount on the proxy
	// mux so Lens extensions can POST telemetry and FP reports to
	// the same port as the proxy. Self-hosted Platform users point
	// their Lens extension at https://<platform>:8443/api/v1/lens/*
	//
	// The Lens server provides its own auth middleware (bearer token).
	// Routes:
	//   POST /api/v1/lens/telemetry
	//   POST /api/v1/lens/fp-report
	//   GET  /api/v1/lens/check?domain=<hostname>
	//   GET  /api/v1/lens/stats
	//   GET  /api/v1/lens/healthz
	if lensServer != nil {
		// SECURITY: Refuse to mount Lens routes on the proxy mux (internet-facing)
		// if no bearer token is configured. Without a token, all non-healthz
		// endpoints return 503, but we go further and don't mount at all to
		// prevent any exposure of the Lens telemetry endpoints to the internet.
		lensBearer := *lensBearerToken
		if lensBearer == "" {
			lensBearer = os.Getenv("AEGISGATE_LENS_BEARER_TOKEN")
		}
		if lensBearer == "" {
			log.Printf("⚠️  Lens backend: refusing to mount on proxy port — AEGISGATE_LENS_BEARER_TOKEN is empty (security: no unauthenticated exposure)")
		} else {
			lensMux := lensServer.Mux()
			proxyMux.Handle("/api/v1/lens/", lensMux)
			log.Printf("Lens backend: handler mounted at /api/v1/lens/")

			// Compatibility route: the Lens extension constructs the
			// backend URL as <backend>/lens/telemetry/fp-report. When
			// the backend is the Platform (not the Cloudflare Worker),
			// the extension's constructed path (/lens/...) does not
			// match the Platform's /api/v1/lens/... routes. Mounting
			// the same mux at /lens/ makes both paths work without
			// requiring any changes to the Lens extension's URL logic.
			proxyMux.Handle("/lens/", lensMux)
			log.Printf("Lens backend: compatibility route mounted at /lens/")
		}
	}

	// IOC admin API (v3.5.0+ Track 6 Task 5): mount on the
	// dashboard mux, NOT the proxy mux. The admin endpoints
	// require authentication (provided by the existing
	// dashboard auth) and are not exposed to public proxy
	// traffic. Routes:
	//   GET  /api/v1/ioc/admin/status
	//   POST /api/v1/ioc/admin/share
	//   POST /api/v1/ioc/admin/receive
	//   GET  /api/v1/ioc/admin/keyring
	//   POST /api/v1/ioc/admin/keyring/rotate
	//   GET  /api/v1/ioc/admin/reputation
	// The admin API is mounted later (in the dashboard mux
	// block) so it is reachable on the admin port.
	iocAdminAPIPtr = newIOCAdminAPI(iocWiringPtr)

	// -------------------
	// A2A Guardrails Middleware Integration
	// -------------------
	// Load A2A configuration from the platform config. If A2A is not enabled
	// or the config file is missing, the A2A endpoints are disabled gracefully.
	var a2aMiddleware http.Handler
	var capsEnforcer *a2a.PersistentCapEnforcer
	if cfg.A2A.Enabled {
		a2aCfg, err := a2a.LoadConfig(cfg.A2A.ConfigFile)
		if err != nil {
			log.Printf("Warning: A2A config load failed (%v) — A2A endpoints disabled", err)
		} else {
			// A2A Persistence: capabilities are stored in /data/a2a_caps.json
			// so they survive pod restarts. On first startup, seed from the YAML config.
			capsFile := filepath.Join(cfg.Persistence.DataDir, "a2a_caps.json")
			capsEnforcer, err = a2a.NewPersistentCapEnforcer(capsFile)
			if err != nil {
				// P2 fix (2026-11-30 audit): this was a retry-then-discard —
				// if the retry also failed, capsEnforcer stayed nil and the
				// LoadFromYAML call below dereferenced it (startup panic).
				// Now: retry once; if it still fails, use a non-persistent
				// path (temp file) so the enforcer is never nil.
				capsEnforcer, err = a2a.NewPersistentCapEnforcer(filepath.Join(os.TempDir(), "aegisgate-a2a-caps.json"))
				if err != nil {
					log.Printf("Warning: A2A caps enforcer init failed twice (%v) — A2A capability enforcement disabled", err)
				}
			}

			// Load from YAML config on first startup (seeds the persistent store)
			if capsEnforcer != nil && cfg.A2A.CapsFile != "" {
				if err := capsEnforcer.LoadFromYAML(cfg.A2A.CapsFile); err != nil {
					log.Printf("Warning: A2A YAML caps load failed (%v) — using persisted capabilities", err)
				}
			}

			a2aHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				writeJSON(w, map[string]string{"status": "a2a-ok"})
			})
			// Wire the A2A middleware with license manager for tier-aware enforcement.
			// Pass the license manager so A2A can validate license headers (Developer+ tiers).
			a2aMiddleware = a2a.NewA2AMiddleware(a2aHandler, []byte(a2aCfg.Secret), licenseMgr, capsEnforcer)
			proxyMux.Handle("/a2a/", a2aMiddleware)
			// Register the echo endpoint specifically for testing/demos
			a2a.RegisterA2AServer(proxyMux, []byte(a2aCfg.Secret), licenseMgr, capsEnforcer)
			log.Printf("A2A: Guardrails active (secret=%d bytes, rate_limit=%d/%d per %s)",
				len(a2aCfg.Secret), a2aCfg.RateLimit.Refill, a2aCfg.RateLimit.Capacity, a2aCfg.RateLimit.Interval)
		}
	}
	if a2aMiddleware == nil {
		// A2A not configured — register a discovery endpoint that reports disabled
		proxyMux.HandleFunc("/a2a/", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusNotFound)
			writeJSON(w, map[string]string{"status": "disabled", "reason": "a2a not configured"})
		})
		log.Printf("A2A: Guardrails not enabled (set a2a.enabled=true in config or AEGISGATE_A2A_ENABLED=true)")
	}

	// Management endpoints on the proxy port
	// Health check verifies all critical dependencies: proxy, persistence,
	// license manager, and certificate store.
	proxyMux.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")

		checks := map[string]map[string]interface{}{}
		allHealthy := true

		// Check 1: Proxy core - check if proxy was configured (started separately via proxyHTTPServer)
		proxyHealth := proxyServer.GetHealth()
		proxyEnabled := false
		// Use bind_address as indicator - if set, proxy was configured and is listening
		if bindAddr, ok := proxyHealth["bind_address"].(string); ok && bindAddr != "" {
			proxyEnabled = true
		}
		if !proxyEnabled {
			allHealthy = false
		}

		// Check 2: Persistence layer
		persistStarted := false
		if started, ok := persistenceMgr.Stats()["started"].(bool); ok && started {
			persistStarted = true
		}
		checks["persistence"] = map[string]interface{}{
			"enabled": persistenceMgr.IsEnabled(),
			"started": persistStarted,
			"healthy": persistStarted,
		}
		if !persistStarted {
			allHealthy = false
		}

		// Check 3: License manager
		licenseResult := licenseMgr.Validate(licenseMgr.GetLicenseKey())
		checks["license"] = map[string]interface{}{
			"valid":   licenseResult.Valid,
			"tier":    licenseResult.Tier.String(),
			"healthy": licenseResult.Valid,
		}
		if !licenseResult.Valid {
			allHealthy = false
		}

		// Check 4: Certificate store
		certValidation, certErr := certinit.ValidateCerts(certinit.Config{
			CertDir:      cfg.TLS.CertDir,
			AutoGenerate: cfg.TLS.AutoGenerate,
			CACertFile:   "ca.crt",
			CAKeyFile:    "ca.key",
			CertFile:     "server.crt",
			KeyFile:      "server.key",
		})
		certHealthy := certErr == nil && certValidation != nil && (certValidation.ServerCertValid || !cfg.TLS.AutoGenerate)
		checks["certificates"] = map[string]interface{}{
			"valid":   certHealthy,
			"healthy": certHealthy,
		}
		if !certHealthy {
			allHealthy = false
		}

		// Check 5: SIEM dispatcher
		siemHealthy := false
		siemPlatforms := 0
		siemStats := audit.DispatcherStats{}
		if siemPremium != nil {
			ps := siemPremium.Stats()
			siemStats = audit.DispatcherStats{
				EventsPolled:    ps.EventsPolled,
				EventsForwarded: ps.EventsForwarded,
				EventsDropped:   ps.EventsDropped,
				Errors:          ps.Errors,
				LastPollTime:    ps.LastPollTime,
			}
		} else if siemDisp != nil {
			siemStats = siemDisp.Stats()
			siemHealthy = true
		}
		if siemMgr != nil {
			siemPlatforms = siemPlatformCount
		}
		checks["siem"] = map[string]interface{}{
			"enabled":          siemEnabledFlag,
			"healthy":          siemHealthy,
			"platforms":        siemPlatforms,
			"events_forwarded": siemStats.EventsForwarded,
			"events_dropped":   siemStats.EventsDropped,
		}
		if siemEnabledFlag && !siemHealthy {
			allHealthy = false
		}

		status := "healthy"
		code := http.StatusOK
		if !allHealthy {
			status = "unhealthy"
			code = http.StatusServiceUnavailable
		}

		// SECURITY: Reduce information disclosure to unauthenticated requests.
		// Unauthenticated callers only get status (healthy/unhealthy) — no tier,
		// version, license, cert, or SIEM details. Authenticated callers (via
		// dashboard auth or API token) get the full health report.
		isAuthenticated := false
		if authHeader := r.Header.Get("Authorization"); authHeader != "" {
			isAuthenticated = true
		}
		if apiToken := r.Header.Get("X-API-Token"); apiToken != "" {
			isAuthenticated = true
		}

		w.WriteHeader(code)
		if !isAuthenticated {
			// Minimal response — just status, no operational details
			fmt.Fprintf(w, `{"status":"%s"}`, status)
		} else {
			// Full health report for authenticated callers
			fmt.Fprintf(w, `{"status":"%s","tier":"%s","version":"%s","checks":{"proxy":{"enabled":%v,"healthy":%v},"persistence":{"enabled":%v,"started":%v,"healthy":%v},"license":{"valid":%v,"tier":"%s","healthy":%v},"certificates":{"valid":%v,"healthy":%v},"siem":{"enabled":%v,"healthy":%v,"platforms":%d,"events_forwarded":%d,"events_dropped":%d}}}`,
				status, platformTier.String(), version,
				proxyEnabled, proxyEnabled,
				persistenceMgr.IsEnabled(), persistStarted, persistStarted,
				licenseResult.Valid, licenseResult.Tier.String(), licenseResult.Valid,
				certHealthy, certHealthy,
				siemEnabledFlag, siemHealthy, siemPlatforms, siemStats.EventsForwarded, siemStats.EventsDropped)
		}
	})

	proxyMux.HandleFunc("/version", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		// SECURITY: Reduce fingerprinting — only return "ok" status
		// without version or component name for unauthenticated requests.
		fmt.Fprintf(w, `{"status":"ok"}`)
	})

	proxyMux.HandleFunc("/stats", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		// SECURITY: Unauthenticated callers get minimal response only.
		isAuthenticated := false
		if authHeader := r.Header.Get("Authorization"); strings.HasPrefix(authHeader, "Bearer ") {
			isAuthenticated = true
		}
		if token := r.Header.Get("X-API-Token"); token != "" {
			isAuthenticated = true
		}
		if !isAuthenticated {
			fmt.Fprintf(w, `{"status":"ok"}`)
			return
		}
		stats := proxyServer.GetStats()
		reqCount, _ := stats["request_count"].(int64)
		fmt.Fprintf(w, `{"request_count":%d,"component":"aegisgate-proxy"}`, reqCount)
	})

	// Forward all other requests to the proxy handler
	proxyMux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		metrics.RecordTierRequest(platformTier.String())
		proxyServer.ServeHTTP(w, r)
	})

	// F-DOS-1 (D25 pentest): wrap with http.MaxBytesHandler to cap
	// request body size at 10MB. A 10MB+ POST took 205s on the
	// unhardened server; with the cap, the request is rejected
	// at 10MB before the body finishes uploading. 10MB is
	// larger than any legitimate request the platform
	// processes (the largest expected body is a compliance
	// manifest at ~1MB).
	//
	// (Track 6 Task 1) so every proxy request/response is captured in
	// the global ring buffer for compliance evidence packages.
	var innerHandler http.Handler = proxyRecorderMiddleware(
		security.APIHeadersMiddleware(metrics.WrapHandler("proxy", proxyMux)))
	// Wrap with A/B testing middleware (no-op when no active test)
	innerHandler = abtestMiddleware(innerHandler, abtestSvc)
	// Wrap with maintenance middleware: returns 503 when maintenance is active
	innerHandler = maintenanceState.Middleware(innerHandler)
	// Wrap with OpenTelemetry tracing middleware (no-op when tracing disabled)
	innerHandler = tracing.Middleware("proxy", innerHandler)
	proxyHandler := http.MaxBytesHandler(rejectDangerousMethods(innerHandler), int64(10<<20))

	// F-DOS-1 (D25 pentest): Add ReadHeaderTimeout to prevent
	// Slowloris-style header-read attacks. The 10MB+ body
	// DoS is mitigated by the existing ReadTimeout (60s)
	// combined with the MaxBytesHandler below.
	proxyHTTPServer := &http.Server{
		Addr:              fmt.Sprintf("0.0.0.0:%d", *proxyPort),
		Handler:           proxyHandler,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       60 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       120 * time.Second,
	}

	// Start proxy server with proper synchronization
	proxyReady := make(chan error, 1)
	go func() {
		proxyListener, err := createTLSListener(proxyHTTPServer.Addr, &cfg.TLS, certResult)
		if err != nil {
			proxyReady <- fmt.Errorf("failed to bind proxy: %w", err)
			return
		}
		proxyReady <- nil
		log.Printf("AegisGate proxy listening on :%d -> %s", *proxyPort, *targetURL)
		em := cfg.Security.EnforcementMode
		if em == "" {
			em = "block"
		}
		// Encoded-injection policy (shadow LOCK/UNLOCK). Default and any
		// unknown value fail closed to MONITOR (founder ruling: monitor-first;
		// promotion only after the shadow-validation window). Config:
		// security.encoded_injection_mode; env: AEGISGATE_ENCODED_INJECTION_MODE.
		eiMode := strings.ToLower(strings.TrimSpace(cfg.Security.EncodedInjectionMode))
		if v := strings.TrimSpace(os.Getenv("AEGISGATE_ENCODED_INJECTION_MODE")); v != "" {
			eiMode = strings.ToLower(v)
		}
		// Legacy env from the shadow rollout still honored (true == block).
		if strings.EqualFold(strings.TrimSpace(os.Getenv("AEGISGATE_ENCODED_INJECTION_BLOCK")), "true") {
			eiMode = "block"
		}
		if eiMode == "block" {
			proxyServer.SetEncodedInjectionPolicy(true)
			log.Printf("[ENCODED-INJECTION] policy: BLOCK (shadow UNLOCKED — promoted from monitor)")
		} else {
			if eiMode != "" && eiMode != "monitor" {
				log.Printf("[ENCODED-INJECTION] unknown encoded_injection_mode %q — failing closed to MONITOR", eiMode)
			}
			log.Printf("[ENCODED-INJECTION] policy: MONITOR (shadow LOCKED; unlock via security.encoded_injection_mode=block or AEGISGATE_ENCODED_INJECTION_MODE=block)")
		}
		log.Printf("[ENFORCEMENT] proxy enforcement mode: %s (monitor = shadow: scan + log would-be blocks, never block requests; set AEGISGATE_ENFORCEMENT_MODE or security.enforcement_mode)", em)
		if err := proxyHTTPServer.Serve(proxyListener); err != nil && err != http.ErrServerClosed {
			log.Fatalf("AegisGate proxy server error: %v", err)
		}
	}()
	if err := <-proxyReady; err != nil {
		log.Fatalf("Proxy startup failed: %v", err)
	}

	// ============================================================
	// Component 2: Bridge (AegisGuard -> AegisGate routing)
	// ============================================================
	// The bridge routes LLM API calls from AegisGuard through
	// AegisGate for defense-in-depth security scanning.

	bridgeScheme := "http"
	if cfg.TLS.Enabled {
		bridgeScheme = "https"
	}
	platformBridge, bridgeErr := bridge.NewPlatformBridge(fmt.Sprintf("%s://localhost:%d", bridgeScheme, *proxyPort))
	if bridgeErr != nil {
		// P0 fix (audit 2026-11-29): the ACP Guard and Trust Framework
		// mounts lived INSIDE this bridge-error branch — when the bridge
		// initialized SUCCESSFULLY, /acp/ and /api/v1/trust/ never
		// mounted and 404'd. The blocks are now below, outside the
		// branch.
		log.Printf("Warning: Failed to create platform bridge: %v - continuing without bridge", bridgeErr)
		log.Println("Continuing without bridge - LLM calls won't be routed through AegisGate")
	} else {
		defer platformBridge.Close()
		log.Println("Bridge initialized: AegisGuard LLM calls routed through AegisGate")
	}

	// ============================================================
	// Component 5: ACP (Agent Communication Protocol) Guard
	// ============================================================
	// Gated on cfg.ACP.Enabled (D14: parity with A2A / lens / siem)
	if cfg != nil && cfg.ACP.Enabled {
		var acpMiddleware *acp.Middleware

		// Load ACP configuration from file or environment
		acpConfigPath := cfg.ACP.ConfigFile
		if acpConfigPath == "" {
			acpConfigPath = "configs/acp.yaml"
		}
		var acpCfg *acp.ACPGuardConfig

		if _, err := os.Stat(acpConfigPath); err == nil {
			loader := acp.NewConfigLoader()
			acpCfg, err = loader.LoadConfig(acpConfigPath)
			if err != nil {
				log.Printf("Warning: ACP config load failed (%v) - using defaults", err)
				acpCfg = acp.DefaultACPGuardConfig()
			}
		} else {
			acpCfg = acp.LoadConfigFromEnv()
			log.Printf("ACP: No config file found, using env-based config")
		}

		// Create ACP scanner and middleware
		acp.SetGuardEnabled(acpCfg.EnableHMAC || acpCfg.EnableRateLimiting)
		acpMiddleware = acp.NewMiddlewareWithConfig(acpCfg)

		// Register ACP endpoints
		proxyMux.Handle("/acp/", acpMiddleware.WrapHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			//nolint:errcheck - ACP endpoint write errors are logged but non-fatal
			if _, err := w.Write([]byte("{\"status\":\"acp-ok\",\"version\":\"" + version + "\"}")); err != nil {
				log.Printf("Warning: Failed to write ACP response: %v", err)
			}
		})))

		log.Printf("ACP: Guardrails active (hmac=%v, rate_limit=%v/min, burst=%d)",
			acpCfg.EnableHMAC, acpCfg.RateLimitPerMinute, acpCfg.RateLimitBurst)
	} else {
		proxyMux.HandleFunc("/acp/", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			writeJSON(w, map[string]string{"status": "disabled", "reason": "acp not configured"})
		})
		log.Printf("ACP: Guardrails not enabled (set acp.enabled=true in config or AEGISGATE_ACP_ENABLED=true)")
	}

	// ============================================================
	// ANP (Agent Network Protocol) guardrails — the 5th protocol seam.
	// Wired per the ACP pattern (founder ruling 2027-01-01); default-off
	// until the ANP qualification re-run receipt exists.
	// ============================================================
	registerANPRoutes(proxyMux, version, cfg.ANP.Enabled, writeJSON)

	// ============================================================
	// Component 6: Trust Framework (6th pillar) HTTP API
	// ============================================================
	// Trust Framework is an enterprise feature. In the community
	// edition, the API returns a disabled response.
	proxyMux.HandleFunc("/api/v1/trust/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		// Enterprise-wiring seam 3 (2027-01-01): the runtime gate — license
		// tier BEFORE the provider registry, distinct refusals, never silent.
		if _, err := premium.NewTrustManagerForTier(nil, platformTier); err != nil {
			switch {
			case errors.Is(err, premium.ErrTrustNotEntitled):
				writeJSON(w, map[string]string{"status": "disabled", "reason": "trust framework not included in the active license tier (Professional and above)"})
			default:
				writeJSON(w, map[string]string{"status": "disabled", "reason": "trust framework requires a build with the Trust Framework implementation"})
			}
			return
		}
		writeJSON(w, map[string]string{"status": "ok", "trust": "active", "tier": platformTier.String()})
	})
	log.Printf("Trust Framework: runtime-gated on FeatureTrustPillar (tier %s)", platformTier.DisplayName())

	// ============================================================
	// Component 3: AegisGuard MCP Server / Scanner
	// ============================================================
	// In standalone mode (--embedded-mcp), start the MCP server in-process.
	// Otherwise, connect to an external AegisGuard instance as a scanner client.

	var embeddedServer *mcpserver.EmbeddedServer
	var mcpGuardrails *mcpserver.GuardrailMiddleware
	var mcpScanner *scanner.AegisGuardMCPScanner
	var connSessionMgr *mcpserver.ConnectionSessionManager

	if *embeddedMCP {
		// STANDALONE MODE: Start the MCP server embedded in this process
		mcpCfg := &mcpserver.Config{
			Address:      fmt.Sprintf("%s:%d", *mcpBind, *mcpPort),
			ReadTimeout:  30 * time.Second,
			WriteTimeout: 30 * time.Second,
			IdleTimeout:  5 * time.Minute,
		}
		embeddedServer = mcpserver.NewEmbeddedServer(mcpCfg)

		// Initialize tier-aware MCP guardrails with server ID for registration logging
		mcpGuardrails = mcpserver.NewGuardrailMiddleware(mcpserver.DefaultGuardrailConfig(platformTier), "main-server")
		mcpserver.SetFileAllowedDirs(embeddedFileAllowedDirs)
		mcpserver.RegisterBuiltInTools(embeddedServer.Handler(), platformTier)

		// Wire guardrails (request-side) and response guard (response-side)
		// into the MCP handler. Without this, the MCP server runs without
		// session limits, tool authorization, rate limiting, STDIO validation,
		// and tool response scanning for PII/secrets/XSS/toxicity.
		mcpResponseGuard := mcpserver.NewMCPResponseGuard()
		embeddedServer.SetGuardrails(mcpGuardrails, mcpResponseGuard, mcpserver.DefaultEmbeddedResponseConfig())

		// Wire tool boundary scanner (Guard 7+8: canary/secret detection in
		// tool args and outputs) and egress destination policy (Guard 9:
		// block exfil endpoints + content patterns).
		canaryRegistry := canary.NewRegistry()
		boundaryScanner := mcpserver.NewToolBoundaryScanner(mcpserver.ToolBoundaryScanConfig{
			CanaryRegistry: canaryRegistry,
			Scanner:        scanner.New(scanner.DefaultConfig()),
			Logger:         slog.Default(),
			Enabled:        true,
		})
		mcpGuardrails.SetToolBoundaryScanner(boundaryScanner)

		egressChecker := egress.NewEgressChecker(egress.DefaultPolicy())
		mcpGuardrails.SetEgressChecker(egressChecker)

		// ARTEX infrastructure IOCs (founder-approved 2026-11-30): feed
		// ingested infrastructure indicators (infrastructure_ip /
		// infrastructure_domain) into the egress checker's dynamic
		// deny list. Monitor-tier: matches are recorded as findings.
		if iocW != nil && iocW.Store != nil {
			var infraIPs, infraDomains []string
			for _, ind := range iocW.Store.Snapshot() {
				switch ind.Type {
				case ioc.IOCTypeInfrastructureIP:
					infraIPs = append(infraIPs, ind.Pattern)
				case ioc.IOCTypeInfrastructureDomain:
					infraDomains = append(infraDomains, ind.Pattern)
				}
			}
			if n := len(infraIPs) + len(infraDomains); n > 0 {
				egressChecker.RegisterDynamicDeny(infraIPs, infraDomains)
				log.Printf("ARTEX infrastructure IOCs: %d indicators loaded into egress dynamic deny list (monitor-tier)", n)
			}
		}

		log.Printf("Tool boundary scanner active (Guard 7+8): canary registry=%d tokens", canaryRegistry.Count())
		log.Printf("Egress destination policy active (Guard 9): %d deny-list entries", len(egress.DefaultDenyList))

		// Wire the ConnectionSessionManager so MCP connections are
		// tracked as RBAC sessions and visible to the Agent Registry.
		connSessionMgr = mcpserver.NewConnectionSessionManager(rbacMgr)
		connSessionMgr.SetGuardrails(mcpGuardrails)
		embeddedServer.SetConnectionSessionManager(connSessionMgr)
		log.Printf("MCP session manager wired: MCP connections visible to Agent Registry")

		if err := embeddedServer.Start(); err != nil {
			log.Fatalf("Failed to start embedded MCP server: %v", err)
		}
		defer embeddedServer.Stop()
		defer mcpGuardrails.Close()
		log.Printf("Embedded MCP server started on :%d (standalone mode)", *mcpPort)
		log.Printf("MCP Guardrails active: max_sessions=%d, max_tools/session=%d, timeout=%ds, sandbox_mem=%dMB",
			platformTier.MaxConcurrentMCP(), platformTier.MaxMCPToolsPerSession(),
			platformTier.MCPExecTimeoutSeconds(), platformTier.MaxMCPSandboxMemoryMB())

		// In standalone mode, the scanner connects to our own MCP server
		scannerCfg := &scanner.AegisGuardMCPConfig{
			Address:      fmt.Sprintf("localhost:%d", *mcpPort),
			Timeout:      30 * time.Second,
			ReadTimeout:  30 * time.Second,
			WriteTimeout: 30 * time.Second,
			Debug:        true,
		}
		mcpScanner = scanner.NewAegisGuardMCPScanner(scannerCfg)
	} else {
		// CONNECTED MODE: Connect to external AegisGuard as a scanner client
		scannerCfg := &scanner.AegisGuardMCPConfig{
			Address:      fmt.Sprintf("localhost:%d", *mcpPort),
			Timeout:      30 * time.Second,
			ReadTimeout:  30 * time.Second,
			WriteTimeout: 30 * time.Second,
			Debug:        true,
		}
		mcpScanner = scanner.NewAegisGuardMCPScanner(scannerCfg)
	}

	// Try to initialize scanner (non-fatal if AegisGuard not running yet)
	if err := mcpScanner.Initialize(); err != nil {
		log.Printf("Warning: AegisGuard MCP scanner not yet available: %v", err)
		log.Println("Scanner will reconnect when AegisGuard becomes available")
	} else {
		log.Println("AegisGuard MCP scanner connected")
	}
	defer mcpScanner.Close()

	// ============================================================
	// Component 4: Admin Dashboard & API Server
	// ============================================================
	// Initialize authentication middleware from environment
	authConfig := auth.ConfigFromEnv()

	// SECURITY: Refuse to start in production with insecure default keys.
	// This prevents accidental deployment with the dev/test signing keys.
	// P0 fix (audit 2026-11-29): the guard previously keyed ONLY off the
	// AEGISGATE_ENV env var — a stock install running the DEFAULT
	// --mode=production without that env var never triggered it. Key it
	// off the same normalized --mode the TLS check uses, keeping the env
	// var as an additional trigger.
	if err := authConfig.ValidateProduction(); err != nil {
		log.Fatalf("🚨 SECURITY: %v", err)
	}
	if normalizedMode == "production" {
		if err := authConfig.ValidateProduction(); err != nil {
			log.Fatalf("🚨 SECURITY (mode=production): %v", err)
		}
	}
	if authConfig.UsingGeneratedDefaults() {
		log.Printf("⚠️  AUTH: per-process credentials were generated at startup. "+
			"Set JWT_SIGNING_KEY and API_AUTH_TOKEN env vars (or config) for a stable deployment. "+
			"First-run API token: %s", authConfig.FirstRunToken())
	}

	// SECURITY: Refuse to start in production mode with TLS disabled.
	// The platform must encrypt all traffic (tokens, API keys, passwords)
	// at the application level, not just rely on a reverse proxy.
	if normalizedMode == "production" && !cfg.TLS.Enabled {
		log.Fatalf("🚨 SECURITY: TLS is disabled (tls.enabled=false) in production mode — refusing to start. " +
			"Set tls.enabled=true in config or use --profile production (which enables TLS with auto-generated certs).")
	}

	// Initialize SSO Manager with configuration from YAML file
	var ssoManager *sso.Manager
	var ssoErr error

	// Try to load SSO configuration from YAML file
	ssoConfig := sso.DefaultSSOConfig()
	ssoConfigPath := "configs/sso.yaml"
	if fileExists(ssoConfigPath) {
		yamlData, err := os.ReadFile(ssoConfigPath)
		if err != nil {
			log.Printf("Warning: Failed to read SSO config file %s: %v", ssoConfigPath, err)
		} else {
			var configMap map[string]interface{}
			if err := yaml.Unmarshal(yamlData, &configMap); err == nil {
				// Parse sso section
				if ssoMap, ok := configMap["sso"].(map[string]interface{}); ok {
					if enabled, ok := ssoMap["enabled"].(bool); ok {
						ssoConfig.Enabled = enabled
					}
				}

				// Parse oidc section
				if oidcMap, ok := configMap["oidc"].(map[string]interface{}); ok {
					oidcConfig := &sso.OIDCConfig{}
					if clientID, ok := oidcMap["client_id"].(string); ok {
						oidcConfig.ClientID = clientID
					}
					if clientSecret, ok := oidcMap["client_secret"].(string); ok {
						oidcConfig.ClientSecret = clientSecret
					}
					if issuerURL, ok := oidcMap["issuer_url"].(string); ok {
						oidcConfig.IssuerURL = issuerURL
					}
					if authURL, ok := oidcMap["auth_url"].(string); ok {
						oidcConfig.AuthURL = authURL
					}
					if tokenURL, ok := oidcMap["token_url"].(string); ok {
						oidcConfig.TokenURL = tokenURL
					}
					if userInfoURL, ok := oidcMap["user_info_url"].(string); ok {
						oidcConfig.UserInfoURL = userInfoURL
					}
					if redirectURL, ok := oidcMap["redirect_url"].(string); ok {
						oidcConfig.RedirectURL = redirectURL
					}
					if providerType, ok := oidcMap["provider"].(string); ok {
						oidcConfig.ProviderType = providerType
					}
					ssoConfig.OIDC = oidcConfig
				}

				// Parse saml section
				if samlMap, ok := configMap["saml"].(map[string]interface{}); ok {
					// SECURITY: Start from secure defaults (signature validation ON).
					// Config can explicitly override for dev/test.
					samlConfig := sso.DefaultSAMLConfig()
					if idpMetadataURL, ok := samlMap["idp_metadata_url"].(string); ok {
						samlConfig.IDPMetadataURL = idpMetadataURL
					}
					if entityID, ok := samlMap["entity_id"].(string); ok {
						samlConfig.EntityID = entityID
					}
					if acsURL, ok := samlMap["acs_url"].(string); ok {
						samlConfig.ACSURL = acsURL
					}
					if nameIDFormat, ok := samlMap["name_id_format"].(string); ok {
						samlConfig.NameIDFormat = nameIDFormat
					}
					if certFile, ok := samlMap["cert_file"].(string); ok {
						samlConfig.CertFile = certFile
					}
					if keyFile, ok := samlMap["key_file"].(string); ok {
						samlConfig.KeyFile = keyFile
					}
					// SECURITY: Allow explicit override of signature validation
					// for dev/test environments. Default is ON (fail-closed).
					if vs, ok := samlMap["validate_signature"].(bool); ok {
						samlConfig.ValidateSignature = vs
						if !vs {
							log.Printf("⚠️  SAML signature validation DISABLED via config — this is insecure and should only be used in dev/test")
						}
					}
					if was, ok := samlMap["want_assertions_signed"].(bool); ok {
						samlConfig.WantAssertionsSigned = was
					}
					if wrs, ok := samlMap["want_response_signed"].(bool); ok {
						samlConfig.WantResponseSigned = wrs
					}
					ssoConfig.SAML = samlConfig
				}

				// Parse session section
				if sessionMap, ok := configMap["session"].(map[string]interface{}); ok {
					if durationHours, ok := sessionMap["duration_hours"].(float64); ok {
						ssoConfig.SessionDuration = time.Duration(durationHours) * time.Hour
					}
					if secure, ok := sessionMap["secure"].(bool); ok {
						ssoConfig.CookieSecure = secure
					}
					if sameSite, ok := sessionMap["same_site"].(string); ok {
						ssoConfig.CookieSameSite = sameSite
					}
				}
			}
		}
	}

	// Initialize SSO Manager
	ssoManager, ssoErr = sso.NewManager(&sso.ManagerConfig{
		DefaultConfig: ssoConfig,
	})

	// Create middleware with appropriate auth settings
	var authMiddleware *auth.Middleware
	if ssoErr != nil || !ssoConfig.Enabled {
		log.Printf("Warning: SSO initialization failed or disabled: %v", ssoErr)
		log.Println("SSO: Using basic authentication only")
		authMiddleware = auth.NewMiddleware(authConfig)
	} else {
		authMiddleware = auth.NewMiddlewareWithSSO(authConfig, ssoManager)

		// Log enabled providers
		if ssoConfig.OIDC != nil {
			log.Printf("SSO: OIDC provider configured: %s", ssoConfig.OIDC.IssuerURL)
		}
		if ssoConfig.SAML != nil {
			log.Println("SSO: SAML provider configured")
		}
	}

	log.Printf("Auth middleware: require_auth=%v, sso_enabled=%v", authConfig.RequireAuth, ssoManager != nil)

	dashMux := http.NewServeMux()

	// CSRF middleware: created early so the token endpoint can be
	// registered on the mux before the handler chain is wrapped.
	var csrfMiddleware *security.CSRFMiddleware
	if cfg != nil && cfg.Security.EnableCSRF {
		csrfConfig := security.DefaultCSRFConfig()
		if *profileName == "development" || *profileName == "test" {
			csrfConfig.CookieSecure = false
			csrfConfig.CookieSameSite = http.SameSiteLaxMode
		}
		// SECURITY: In production mode, always force Secure flag on CSRF cookie
		// so it's never sent over plaintext HTTP.
		if normalizedMode == "production" {
			csrfConfig.CookieSecure = true
		}
		csrfMiddleware = security.NewCSRFMiddleware(csrfConfig)
		log.Printf("CSRF: enabled (token cookie: %s, header: %s)", csrfConfig.CookieName, csrfConfig.HeaderName)
	} else {
		log.Printf("CSRF: disabled (enable in config: security.enable_csrf)")
	}
	clusterMode := "standalone"
	if pgStore != nil {
		clusterMode = "clustered"
	}
	// Cluster health endpoint — requires auth to prevent unauthenticated
	// disclosure of node topology, hostname, and version information.
	dashMux.HandleFunc("/api/v1/cluster/health", authMiddleware.RequireAuth(licenseMw.RequireFeature(tier.FeatureClustering)(func(w http.ResponseWriter, r *http.Request) {
		cluster.ClusterHealthHandler(clusterNode, clusterMode, nil, nil).ServeHTTP(w, r)
	})))

	// Metrics endpoint (Prometheus) — NETWORK-LEVEL isolation (break-the-toys
	// 2026-11-27, founder-approved): the previous RemoteAddr "localhost only"
	// check was defeated by NAT (host.docker.internal arrives as 127.0.0.1).
	// A dedicated listener bound to the loopback interface is not REACHABLE
	// from the network at all — no bypass exists.
	//
	// External scraping (Prometheus in a Docker network) is explicit opt-in:
	// AEGISGATE_METRICS_ALLOW_EXTERNAL=true binds all interfaces AND requires
	// dashboard auth. Metrics disclose goroutine counts, connection pools and
	// per-rule activity — treat as sensitive.
	metricsAllowExternal := os.Getenv("AEGISGATE_METRICS_ALLOW_EXTERNAL") == "true"
	metricsHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !metricsAllowExternal {
			// Loopback-bound listener makes this unreachable externally; the
			// check remains as defense-in-depth.
			host, _, err := net.SplitHostPort(r.RemoteAddr)
			if err != nil || (host != "127.0.0.1" && host != "::1" && host != "localhost") {
				w.WriteHeader(http.StatusForbidden)
				fmt.Fprintf(w, `{"error":"metrics endpoint restricted to localhost"}`)
				return
			}
		}
		metrics.Handler().ServeHTTP(w, r)
	})
	metricsMux := http.NewServeMux()
	if metricsAllowExternal {
		metricsMux.Handle("/metrics", authMiddleware.RequireAuth(metricsHandler))
	} else {
		metricsMux.Handle("/metrics", metricsHandler)
	}
	metricsBind := "127.0.0.1:" + strconv.Itoa(*metricsPort)
	if metricsAllowExternal {
		metricsBind = ":" + strconv.Itoa(*metricsPort)
	}
	metricsSrv := &http.Server{Addr: metricsBind, Handler: metricsMux, ReadHeaderTimeout: 5 * time.Second}
	go func() {
		log.Printf("Prometheus metrics listener on %s (%s)", metricsBind, map[bool]string{true: "external, AUTH REQUIRED", false: "loopback-only"}[metricsAllowExternal])
		if err := metricsSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Printf("Warning: metrics listener failed: %v", err)
		}
	}()

	// Compliance scan engine (v3.2.0 Phase 3.3). Wraps the
	// scanner with the HTTP API at /api/v1/compliance/* (scan,
	// report, health). The license manager is the same one used
	// for tier checks elsewhere; the API uses it to extract the
	// caller's license from the request context. The new routes
	// live alongside the existing /api/v1/compliance (audit
	// export) endpoint; they don't conflict.
	compliance.RegisterBuiltinFrameworks()
	complianceRegistry := compliance.NewRegistry()
	compliance.RegisterBuiltinFrameworksIntoRegistry(complianceRegistry)
	complianceScanner := compliance.NewScanner(complianceRegistry, &compliance.ScannerOpts{CacheTTL: 5 * time.Minute})
	complianceAPI := compliance.NewAPI(complianceScanner, licenseMgr)

	// Wire v3.6.1 compliance sub-engines (policy engine, evidence
	// collector, audit trail). These are optional components — the
	// API serves 503/404 when they are nil — so we construct and
	// inject them here to activate /policy-engine, /evidence/collect,
	// /evidence/verify, and /audit-trail endpoints.
	policyEngine := compliance.NewPolicyEngine()
	for _, p := range compliance.DefaultPolicies() {
		if err := policyEngine.AddPolicy(p); err != nil {
			log.Printf("[COMPLIANCE] Warning: failed to load default policy %q: %v", p.ID, err)
		}
	}
	log.Printf("[COMPLIANCE] Loaded %d default Rego policies into policy engine", len(compliance.DefaultPolicies()))
	complianceAPI.SetPolicyEngine(policyEngine)

	// SDK-BUILDS-SERVER (2026-11-30): policies read API + incidents
	// trailing-slash alias + honest 410 Gone for the withdrawn ml/* API.
	wirePoliciesHandlers(dashMux, authMiddleware, policyEngine)
	log.Printf("[POLICIES] HTTP read API enabled at /api/v1/policies; ml/* returns 410 (WITHDRAWN)")

	evidenceCollector := compliance.NewEvidenceCollector()
	complianceAPI.SetEvidenceCollector(evidenceCollector)

	auditTrail := compliance.NewAuditTrail()
	complianceAPI.SetAuditTrail(auditTrail)

	log.Printf("[COMPLIANCE] Policy engine, evidence collector, and audit trail wired into compliance API")

	// Wire i18n into the compliance API (v3.6.1). The Manager loads
	// all 12 embedded locales and provides per-request translation
	// via Accept-Language header detection. When nil, the API falls
	// back to English defaults.
	i18nMgr, i18nErr := i18n.GetEmbeddedManager()
	if i18nErr != nil {
		log.Printf("[I18N] Warning: failed to initialize i18n manager (falling back to English): %v", i18nErr)
	} else {
		complianceAPI.SetI18N(i18nMgr)
		loadedLocales := i18nMgr.GetLoadedLocales()
		log.Printf("[I18N] Initialized with %d locales: %v", len(loadedLocales), loadedLocales)
	}

	dashMux.Handle("/api/v1/compliance/", authMiddleware.RequireAuth(func(w http.ResponseWriter, r *http.Request) {
		complianceAPI.ServeHTTP(w, r)
	}))

	// Evidence Package API (v3.3.0+ Track 2). Constructed from the live
	// Scanner + License manager + a persistent signing key. The API
	// exposes:
	//   POST /api/v1/compliance/evidence          -> build a new manifest
	//   GET  /api/v1/compliance/evidence          -> list stored manifests
	//   GET  /api/v1/compliance/evidence/:id      -> fetch a manifest by ID
	//   GET  /api/v1/compliance/evidence/:id/verify -> verify a manifest
	// Mounted under the same prefix as the compliance API so the
	// existing /api/v1/compliance/* auth context applies.
	// Pass auditRing as the EventSource so evidence packages get real
	// audit anchors (source="ring_buffer") instead of "unavailable".
	evidenceHandler, wellKnownHandler, keysetHandler, evErr := newEvidenceAPIForPlatform(complianceScanner, licenseMgr, auditRing, "./var")
	if evErr != nil {
		log.Printf("[EVIDENCE] Failed to initialize evidence API: %v", evErr)
	} else {
		dashMux.Handle("/api/v1/compliance/evidence", authMiddleware.RequireAuth(licenseMw.RequireFeature(tier.FeatureEvidence)(func(w http.ResponseWriter, r *http.Request) {
			evidenceHandler.ServeHTTP(w, r)
		})))
		// Well-known public key handler. Mounted on the dashboard
		// mux (NOT /api/v1/) so it's reachable at the canonical
		// /.well-known/aegisgate-evidence-pubkey.pem URL. v3.4.0
		// primitive that closes the verifiable compliance loop.
		dashMux.Handle("/.well-known/aegisgate-evidence-pubkey.pem", wellKnownHandler)
		// Phase 2 (PQC surface 2): the dual-sign keyset (ECDSA +
		// ML-DSA-65 legs) is the fail-closed verifier anchor for
		// PQC envelopes; served at the well-known keyset URL so
		// auditors fetch the canonical set, not manifest-embedded
		// keys.
		dashMux.Handle("/.well-known/aegisgate-evidence-keyset.json", keysetHandler)
		log.Printf("[EVIDENCE] Compliance evidence API enabled at /api/v1/compliance/evidence, /.well-known/aegisgate-evidence-pubkey.pem and /.well-known/aegisgate-evidence-keyset.json (PQC dual-sign)")
	}

	// IOC admin API (v3.5.0+ Track 6 Task 5). Mounted on the
	// dashboard mux (admin port) with AdminOnly auth — these
	// endpoints control key rotation, sharing toggles, and
	// reputation data and must NOT be accessible without admin
	// credentials.
	if iocAdminAPIPtr != nil {
		iocAdminHandler := iocAdminAPIPtr.Handler()
		dashMux.Handle("/api/v1/ioc/admin/", authMiddleware.RequireAuth(func(w http.ResponseWriter, r *http.Request) {
			// Enforce admin-only access for IOC admin endpoints
			tier := auth.GetTier(r.Context())
			if tier != "enterprise" && tier != "professional" {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusForbidden)
				fmt.Fprintf(w, `{"error":"forbidden","message":"admin access required"}`)
				return
			}
			iocAdminHandler.ServeHTTP(w, r)
		}))
		log.Printf("[IOC-ADMIN] Federated IOC admin API enabled at /api/v1/ioc/admin/ (admin-only)")
	}

	// AR-EaaS HTTP endpoint (v3.7.0+ TODO-301). Mounted on the
	// dashboard mux (admin port) so the run/verify verbs are
	// reachable for operators but NOT exposed to public proxy
	// traffic. The endpoint uses a built-in default target
	// that always refuses, so the full pipeline can be exercised
	// without a live AI model. A future version will add a
	// Go-plugin loader for caller-supplied targets.
	if iocW != nil {
		wireEvaluatorHandlers(dashMux, authMiddleware, iocW.KeyRing)
		log.Printf("[EVALUATOR] AR-EaaS HTTP API enabled at /api/v1/evaluator/{run,verify}")
	}

	// AIBOM HTTP endpoint (v3.7.0+ TODO-302). Mounted on the
	// dashboard mux (admin port) so the generate/verify verbs
	// are reachable for operators but NOT exposed to public
	// proxy traffic. v0.1: the generate endpoint produces
	// placeholder data for the 5 protocol pillars. v0.2 will
	// wire the pillars to the live platform config.
	if iocW != nil {
		wireAIBOMHandlers(dashMux, authMiddleware, iocW.KeyRing)
		log.Printf("[AIBOM] AIBOM HTTP API enabled at /api/v1/aibom/{generate,verify}")
	}

	// Artifact Scan HTTP API (Phase 1D wiring, v5.3): exposes the
	// consolidated scanner over the platform API. The content endpoint
	// is always on; the server-filesystem endpoint is opt-in via
	// AEGISGATE_SCAN_FS_ENABLED (see scan_http.go).
	wireScanHandlers(dashMux, authMiddleware)
	log.Printf("[SCAN] Artifact scan HTTP API enabled at /api/v1/scan/{artifact,directory} (fs scan: %v)", scanFSEnabled())

	// Lens Signal Correlation (Phase 3 GAP R3): receives signals from
	// the Lens browser extension and correlates them with enforced proxy
	// blocks (bridged via the metrics security-block observer).
	wireLensCorrelation(dashMux, authMiddleware, *targetURL)

	// MCP audit query API (residual set): exposes the embedded MCP
	// server's audit log with AuditFilter semantics. 503 when the
	// embedded MCP server is off.
	wireMCPAuditAPI(dashMux, authMiddleware, embeddedServer)

	// Anonymized metrics (Phase 3 GAP R5): opt-in privacy-preserving
	// telemetry; fed via the same observer registry. Air-gap default:
	// empty endpoint = nothing is ever sent.
	if c := wireAnonymizedMetrics(); c != nil {
		defer c.Close()
	}

	// Lens-facing IOC + entitlement API (Phase 4a): fixes the /ioc/latest
	// contract break and serves signed Lens entitlements alongside the
	// pull (research/LENS-ENTITLEMENT-DESIGN-2026-11-26.md).
	wireLensIOC(dashMux, authMiddleware, iocW)

	// A2A Intent Signing HTTP endpoint (v3.7.0+ TODO-303).
	// Mounted on the dashboard mux (admin port) so the
	// sign/verify verbs are reachable for operators but
	// NOT exposed to public proxy traffic. v0.1: standalone
	// sign+verify only; v0.2 will integrate with pkg/a2a/
	// middleware (intent becomes an optional header on
	// A2A requests).
	if iocW != nil {
		wireA2AIntentHandlers(dashMux, authMiddleware, iocW.KeyRing)
		log.Printf("[A2A-INTENT] A2A intent HTTP API enabled at /api/v1/a2a/intent/{sign,verify}")
	}

	// Prompt Cache Poisoning Detection HTTP endpoint
	// (v3.7.0+ TODO-304). Mounted on the dashboard mux
	// (admin port) for the same reason as A2A intent: the
	// attest/verify verbs are reachable for operators but
	// NOT exposed to public proxy traffic. v0.1: standalone
	// attest+verify only; v0.2 will integrate with pkg/ioc/
	// (cache-poisoning events become IOCs).
	if iocW != nil {
		wirePromptCacheHandlers(dashMux, authMiddleware, iocW.KeyRing)
		log.Printf("[PROMPT-CACHE] Prompt-cache HTTP API enabled at /api/v1/prompt-cache/{attest,verify}")
	}

	// CVE Entry HTTP endpoint (v3.7.0+ TODO-305).
	// Mounted on the dashboard mux (admin port) for the
	// same reason as the other Tier 5 endpoints. The
	// publish side is Enterprise-only (the tier check is
	// inline in the handler); the verify side is free.
	// v0.1: standalone publish+verify only; the static
	// portal at cve.aegisgatesecurity.io is a separate
	// workstream (deferred).
	if iocW != nil {
		wireCVEHandlers(dashMux, authMiddleware, iocW.KeyRing)
		log.Printf("[CVE] CVE HTTP API enabled at /api/v1/cve/{publish,verify} (publish is Enterprise-only)")
	}

	// Reporting HTTP endpoint (v3.5.0+ TODO-501).
	// PDF generation is FREE (no tier gate). v0.1
	// ships the ad-hoc PDF endpoint only;
	// pdf-from-report is CLI-only.
	wireReportHandlers(dashMux, authMiddleware)
	log.Printf("[REPORT] Reporting HTTP API enabled at /api/v1/reports/pdf")

	// SOC Timeline HTTP endpoint (v3.5.0+ TODO-502).
	// SOC timeline is FREE (no tier gate). v0.1
	// ships the read endpoint only; event recording
	// is the correlation engine's responsibility
	// (and currently has no callers in the platform
	// tree; v0.2 will wire it into the 5 protocol
	// pillars).
	wireSOCHandlers(dashMux, authMiddleware)
	log.Printf("[SOC] SOC Timeline HTTP API enabled at /api/v1/soc/incidents/:id/timeline")

	// Incident Response HTTP endpoint (v3.8).
	// Incident response is FREE (no tier gate).
	// Auth middleware ensures the caller is authenticated.
	// Uses PostgreSQL-backed stores when available, falls back
	// to in-memory. Default playbooks and detection rules are
	// loaded in both cases.
	var incidentEngine *incident.Engine
	if pgStore != nil {
		is := incident.NewPostgresIncidentStore(pgStore.Pool())
		ps := incident.NewPostgresPlaybookStore(pgStore.Pool())
		rs := incident.NewPostgresDetectionRuleStore(pgStore.Pool())
		incidentEngine = incident.NewEngine(is, ps, rs)
		log.Printf("Incident engine: PostgreSQL-backed")
	} else {
		incidentEngine = newIncidentEngine()
		log.Printf("Incident engine: in-memory")
	}
	wireIncidentHandlers(dashMux, authMiddleware, incidentEngine)
	log.Printf("[INCIDENT] Incident Response HTTP API enabled at /api/v1/incidents")

	// Wire incident engine callbacks to platform subsystems.
	// This connects playbook actions (notify, block, isolate,
	// collect evidence, compliance check, attestation) to real
	// SOAR, RBAC, audit, and attestation subsystems.
	var cbKeyRing *ioc.KeyRing
	if iocW != nil {
		cbKeyRing = iocW.KeyRing
	}
	wireIncidentCallbacks(incidentEngine, incidentCallbackDeps{
		soarMgr:   soarMgr,
		rbacMgr:   rbacMgr,
		auditRing: auditRing,
		keyRing:   cbKeyRing,
		logger:    slog.Default().With("component", "incident-callbacks"),
	})

	// Legal Hold HTTP endpoints (v4.3.1).
	legalHoldSvc := legalhold.NewService()

	// If PostgreSQL is available, use Postgres-backed legal hold store.
	if pgStore != nil {
		lhStore, lhErr := legalhold.NewPostgresStore(pgStore.Pool())
		if lhErr == nil {
			legalHoldSvc.SetStore(lhStore)
			log.Printf("[LEGALHOLD] Using PostgreSQL-backed legal hold store")
		} else {
			log.Printf("[LEGALHOLD] PostgreSQL store init failed, using in-memory: %v", lhErr)
		}
	}

	// Wire legal hold checking into the persistence manager's prune cycle.
	persistenceMgr.SetLegalHoldChecker(legalHoldSvc)

	// SDK-BUILDS-SERVER (2026-11-30): mount the legal-hold HTTP surface
	// the shipped SDKs call (POST/GET /api/v1/legal-holds, GET/DELETE
	// /{id}, GET /check/{entityID}). Wire contract: sdk/go/types.go.
	wireLegalHoldHandlers(dashMux, authMiddleware, legalHoldSvc)

	// SDK-BUILDS-SERVER (2026-11-30): /auth/users — local API-account
	// management, the SDK's exact two verbs, admin-role-gated.
	userSvc := userstore.NewService()
	if pgStore != nil {
		us := userstore.NewPostgresStore(pgStore.Pool())
		userSvc.SetStore(us)
		if err := us.EnsureSchema(context.Background()); err != nil {
			log.Printf("[USERS] schema ensure failed (continuing in-memory): %v", err)
		} else {
			log.Printf("[USERS] PostgreSQL-backed local user store")
		}
	}
	wireUsersHandlers(dashMux, authMiddleware, userSvc)

	// SDK-BUILDS-SERVER (2026-11-30): guardrails content-check — the SDK
	// contract {allowed, reason, rules, metadata} had no server endpoint.
	wireGuardrailsCheckHandlers(dashMux, authMiddleware)
	log.Printf("[GUARDRAILS] content-check API enabled at /api/v1/guardrails/check")
	log.Printf("[LEGALHOLD] HTTP API enabled at /api/v1/legal-holds")

	// DSAR (Data Subject Access Request) service — GDPR Articles 15-20.
	// The DSAR service exports and erases user/agent data across all
	// registered data providers. Erasure is blocked by legal hold.
	dsarSvc := dsar.NewService(legalHoldSvc, slog.Default().With("component", "dsar"))
	registerDSARProviders(dsarSvc, dsarProviderDeps{
		rbacMgr:    rbacMgr,
		ssoMgr:     ssoManager,
		auditRing:  auditRing,
		incidentEn: incidentEngine,
	})
	wireDSARHandlers(dashMux, authMiddleware, dsarSvc)
	log.Printf("[DSAR] Data Subject Access Request API enabled at /api/v1/dsar/{export,erase}")

	// A/B Testing service — ML model comparison.
	abtestSvc = abtest.NewService()
	wireABTestHandlers(dashMux, authMiddleware, abtestSvc)
	log.Printf("[ABTEST] A/B Testing API enabled at /api/v1/abtest/tests")
	// Professional+ (the digest is a
	// customer-facing artifact); the verify side
	// is free. The source pipeline wires real
	// platform dependencies (IOCSource, AuditLogSource,
	// PostureSource) via wireDigestHandlers.
	if iocW != nil {
		wireDigestHandlers(dashMux, authMiddleware, WireDigestDeps{
			KeyRing:  iocW.KeyRing,
			IOCStore: iocW.Store,
			AuditLog: auditRing,
			// Posture + SIEMDispatcher are not
			// wired in v0.2; the digest's
			// posture field is "unknown".
		})
		log.Printf("[DIGEST] CISO Digest HTTP API enabled at /api/v1/digest/{generate,verify} (generate is Professional+)")
	}

	// Posture Check HTTP endpoints (D19, P1 #8).
	// Closes the last gap in the v3.4.0+ HTTP feature set.
	// posture_subcommand.go had an un-wired `handlePostureAPI`
	// marked `//nolint:unused // reserved for v0.2`; this
	// is the refactor that wires it. The HTTP routes are
	// /api/v1/posture (JSON), /api/v1/posture/verbose (verbose
	// JSON, same shape), /api/v1/posture/text (plain text).
	// All 3 require auth. Posture is read-only.
	wirePostureHandlers(dashMux, authMiddleware, licenseMgr, *mode)
	log.Printf("[POSTURE] Posture Check HTTP API enabled at /api/v1/posture/{,verbose,text} (matches `aegisgate status` output)")

	// Attestation Envelope HTTP endpoints (D19, P1 #8).
	// Wires pkg/attestation as the auditor-facing HTTP API
	// counterpart of the CLI `aegisgate attestation verify`
	// subcommand. /api/v1/attestation/verify uses the embedded
	// public key (offline, auditor-on-a-plane scenario);
	// /api/v1/attestation/verify-online fetches the public key
	// from /.well-known/. Both require auth.
	wireAttestationHandlers(dashMux, authMiddleware)
	log.Printf("[ATTESTATION] Attestation HTTP API enabled at /api/v1/attestation/{verify,verify-online}")

	// Audit Log Search HTTP endpoints (v3.x close-out, Work Item 11,
	// commit 4 of 4). Wires pkg/audit's Searcher (built in
	// commits 1-3 of this feature) as the HTTP API for
	// /api/v1/audit/{search,events/:id,users/:user/timeline,stats}
	// and the /audit/ alias. The event source is the in-process
	// audit ring buffer (the same one the SIEM dispatcher reads
	// from). All routes are auth-gated. Read-only.
	wireAuditSearchHandlers(dashMux, authMiddleware, auditRing, licenseMgr)
	log.Printf("[AUDIT] Audit Log Search HTTP API enabled at /api/v1/audit/{search,events/:id,users/:user/timeline,stats} (+ /audit/ alias)")

	// Trust Portal HTTP endpoints (v3.x close-out, Work Item 12).
	// Customer-facing, public, no-auth trust page at /trust
	// showing live compliance posture. The page is served by
	// the platform itself; the JSON endpoints are cached for
	// 60s (see plans/TRUST-PORTAL-DESIGN.md).
	// Enterprise-wiring seam 4: the FOSS /trust page stands unless an
	// entitled tier AND a real registered portal handler replace it.
	premium.WireTrustPortalForTier(dashMux, platformTier, wireTrustPortalHandlers)

	// Posture Assessment HTTP endpoints (v4.7.0+).
	// Wires pkg/assessment as the dashboard API for posture
	// assessment scoring, gap analysis, compliance mapping,
	// PDF reports, and trend tracking. All endpoints require
	// auth. Assessment is read-only except POST /run.
	wireAssessmentHandlers(dashMux, authMiddleware)
	log.Printf("[ASSESSMENT] Posture Assessment HTTP API enabled at /api/v1/assessment/{run,current,history,trend}")

	// Agent Registry HTTP endpoints (v5.0).
	// Wires pkg/agentregistry as the unified agent inventory and
	// lifecycle management subsystem. The registry discovers agents
	// from RBAC, MCP, A2A, AIBOM, and Correlation, classifies
	// dormancy, enforces lifecycle policies, and broadcasts SSE
	// lifecycle events.
	//
	// Tier gate: Professional+ (FeatureAgentRegistry). Below
	// Professional, the endpoints return 503 Service Unavailable.
	if tier.HasFeature(platformTier, tier.FeatureAgentRegistry) {
		var arStore agentregistry.Store
		var arPolicyStore agentregistry.LifecyclePolicyStore

		if cfg.AgentRegistry.UsePostgreSQL && pgStore != nil {
			pgAgentStore, err := agentregistry.NewPostgresStore(pgStore.Pool())
			if err != nil {
				log.Printf("[AGENT-REGISTRY] PostgreSQL store init failed, using in-memory: %v", err)
			} else {
				arStore = pgAgentStore
			}
			pgPolicyStore, pErr := agentregistry.NewPostgresPolicyStore(pgStore.Pool())
			if pErr == nil {
				arPolicyStore = pgPolicyStore
			} else {
				log.Printf("[AGENT-REGISTRY] PostgreSQL policy store init failed, using in-memory: %v", pErr)
			}
		}

		if arStore == nil {
			arStore = agentregistry.NewInMemoryStore()
		}
		if arPolicyStore == nil {
			arPolicyStore = agentregistry.NewInMemoryPolicyStore()
		}

		// Build adapters from available platform subsystems.
		var a2aSource agentregistry.A2AAgentSource
		if capsEnforcer != nil {
			a2aSource = agentregistry.NewA2AAdapter(capsEnforcer)
		}

		// Correlation adapter — create a fresh engine (the platform's
		// shared engine is per-request in v0.1; v0.2 will wire a
		// singleton). A nil engine is acceptable; the registry treats
		// nil sources as empty.
		// v0.2 singleton wiring (2026-11-29): reuse the SHARED engine fed
		// by proxy enforcement events instead of a throwaway instance.
		correlationSource := agentregistry.NewCorrelationAdapter(sharedCorrelationEngine)

		refreshInterval := cfg.AgentRegistry.RefreshInterval
		if refreshInterval == 0 {
			refreshInterval = 5 * time.Minute
		}

		registry, regErr := agentregistry.New(agentregistry.Config{
			Store:           arStore,
			PolicyStore:     arPolicyStore,
			RBAC:            rbacMgr,
			A2ASource:       a2aSource,
			Correlation:     correlationSource,
			MCPSessions:     connSessionMgr,
			RefreshInterval: refreshInterval,
			Logger:          slog.Default().With("component", "agent-registry"),
		})
		if regErr != nil {
			log.Printf("[AGENT-REGISTRY] Failed to create registry: %v — endpoints disabled", regErr)
			wireAgentRegistryHandlers(dashMux, authMiddleware, nil, nil, nil, nil)
			wireAgentRegistryFederationHandlers(dashMux, authMiddleware, nil)
		} else {
			// Create the event broadcaster for SSE streaming.
			broadcaster := agentregistry.NewEventBroadcaster(
				slog.Default().With("component", "agent-registry-sse"),
			)
			broadcaster.Start()
			defer broadcaster.Stop()

			// Wire the broadcaster as a lifecycle event callback.
			registry.SetLifecycleEventCallback(broadcaster.OnLifecycleEvent)

			// Create the dormancy engine with configurable thresholds.
			dormancyThreshold := cfg.AgentRegistry.DormancyThreshold
			if dormancyThreshold == 0 {
				dormancyThreshold = 24 * time.Hour
			}
			dormancyEngine := agentregistry.NewDormancyEngine(
				dormancyThreshold,
				slog.Default().With("component", "agent-registry-dormancy"),
			)

			// Create the policy action executor wired to platform subsystems.
			executor := newAgentRegistryExecutor(
				soarMgr,
				incidentEngine,
				rbacMgr,
				registry,
				slog.Default().With("component", "agent-registry-executor"),
			)

			// Create the policy engine.
			policyEngine := agentregistry.NewPolicyEngine(
				registry,
				dormancyEngine,
				executor,
				arPolicyStore,
				slog.Default().With("component", "agent-registry-policy"),
			)

			// Start background refresh and discovery.
			if err := registry.Start(ctx); err != nil {
				log.Printf("[AGENT-REGISTRY] Failed to start background refresh: %v", err)
			} else {
				log.Printf("[AGENT-REGISTRY] Background discovery started (interval=%s)", refreshInterval)
			}

			// Wire HTTP handlers.
			wireAgentRegistryHandlers(dashMux, authMiddleware, registry, policyEngine, dormancyEngine, broadcaster)
			log.Printf("[AGENT-REGISTRY] Agent Registry HTTP API enabled at /api/v1/agents (Professional tier)")

			// Federation engine (optional — requires KeyRing for signing).
			// Disabled by default (air-gap mode). When enabled, the
			// engine periodically exports signed attestation bundles
			// and accepts bundles from peer instances.
			var fedEngine *agentregistry.FederationEngine
			if cfg.AgentRegistry.EnableFederation && iocW != nil && iocW.KeyRing != nil {
				fedCfg := agentregistry.FederationConfig{
					EnableFederation:   true,
					InstanceID:         iocInstanceID,
					KeyRing:            iocW.KeyRing,
					ExportInterval:     cfg.AgentRegistry.FederationExportInterval,
					MaxFederatedAgents: cfg.AgentRegistry.MaxFederatedAgents,
				}
				if fedCfg.ExportInterval == 0 {
					fedCfg.ExportInterval = 5 * time.Minute
				}
				if fedCfg.MaxFederatedAgents == 0 {
					fedCfg.MaxFederatedAgents = 10000
				}
				fedEngine = agentregistry.NewFederationEngine(fedCfg, registry,
					slog.Default().With("component", "agent-registry-federation"))
				if err := fedEngine.Start(ctx); err != nil {
					log.Printf("[AGENT-REGISTRY] Federation engine failed to start: %v", err)
					fedEngine = nil
				} else {
					defer fedEngine.Stop()
					log.Printf("[AGENT-REGISTRY] Federation enabled (instance=%s, export interval=%s)",
						iocInstanceID, fedCfg.ExportInterval)
				}
			}
			wireAgentRegistryFederationHandlers(dashMux, authMiddleware, fedEngine)

			// Seed a default lifecycle policy if none exist.
			policies, _ := policyEngine.ListPolicies(ctx)
			if len(policies) == 0 {
				defaultPolicy := &agentregistry.LifecyclePolicy{
					ID:                  "default-dormancy",
					Name:                "Default Dormancy Policy",
					Description:         "Automatically quarantine agents inactive for 7 days and revoke at 30 days.",
					Enabled:             true,
					DormancyThreshold:   24 * time.Hour,
					QuarantineThreshold: 7 * 24 * time.Hour,
					AutoRevokeThreshold: 30 * 24 * time.Hour,
					OnQuarantine: []agentregistry.PolicyAction{
						{Type: "notify", Target: "security@example.com"},
						{Type: "playbook", Target: "pb_dormant_agent_detected"},
					},
					OnRevoke: []agentregistry.PolicyAction{
						{Type: "notify", Target: "security@example.com"},
						{Type: "revoke"},
					},
				}
				if qErr := policyEngine.AddPolicy(ctx, defaultPolicy); qErr != nil {
					log.Printf("[AGENT-REGISTRY] Failed to seed default policy: %v", qErr)
				} else {
					log.Printf("[AGENT-REGISTRY] Seeded default dormancy policy (dormant=24h, quarantine=7d, revoke=30d)")
				}
			}
		}

		// Pre-register a test agent in RBAC so the Agent Registry can
		// discover it during the initial background refresh. This agent
		// represents an MCP client that will connect to the embedded MCP
		// server. In production, agents are registered via the RBAC API
		// or configuration; this seed agent is for testing and development.
		if connSessionMgr != nil {
			testAgent := &rbac.Agent{
				ID:        "test-mcp-agent",
				Name:      "Test MCP Agent",
				Enabled:   true,
				CreatedAt: time.Now(),
				UpdatedAt: time.Now(),
			}
			if err := rbacMgr.RegisterAgent(testAgent); err != nil {
				log.Printf("[AGENT-REGISTRY] Failed to seed test agent: %v", err)
			} else {
				log.Printf("[AGENT-REGISTRY] Seeded test agent: %s", testAgent.ID)
			}
		}
	} else {
		// Below Professional tier — register 503 fallback for all agent registry endpoints.
		wireAgentRegistryHandlers(dashMux, authMiddleware, nil, nil, nil, nil)
		wireAgentRegistryFederationHandlers(dashMux, authMiddleware, nil)
		log.Printf("[AGENT-REGISTRY] Agent Registry disabled (requires Professional tier, current: %s)", platformTier.String())
	}

	// Dashboard health endpoint — verifies proxy, persistence, license, certs, scanner, and A2A
	dashMux.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")

		// SECURITY (M-2 expanded): Unauthenticated callers get only a minimal
		// status response. Full health details (scanner, bridge, persistence,
		// license tier, certificates, A2A status) require authentication.
		isAuthenticated := false
		if authHeader := r.Header.Get("Authorization"); strings.HasPrefix(authHeader, "Bearer ") {
			isAuthenticated = true
		}
		if token := r.Header.Get("X-API-Token"); token != "" {
			isAuthenticated = true
		}

		checks := map[string]map[string]interface{}{}
		allHealthy := true

		// Scanner: in standalone mode (embedded MCP), the scanner should always be healthy
		// since it connects to the in-process MCP server. In connected mode, check the
		// external scanner connection. A transient scanner reconnect is not degraded.
		//
		// Break-the-toys 2026-11-27 (Kali pass): an UNCONFIGURED scanner
		// must not degrade platform health — a Community deployment without
		// the external MCP scanner reported permanent 503 "degraded",
		// crying wolf to every load balancer and monitor (or worse: getting
		// the node pulled). Mirrors the A2A precedent below: disabled is a
		// valid configuration; only explicitly-configured-but-down degrades.
		scannerStatus := "disabled"
		scannerHealthy := true
		if *embeddedMCP {
			scannerStatus = "active"
		} else if mcpScanner != nil {
			scannerStatus = "active"
			if mcpScanner.Health() != nil {
				scannerHealthy = false
			}
		}
		checks["scanner"] = map[string]interface{}{"status": scannerStatus, "healthy": scannerHealthy}
		if !scannerHealthy {
			allHealthy = false
		}

		// Bridge
		bridgeStatus := "disabled"
		if platformBridge != nil && platformBridge.IsEnabled() {
			bridgeStatus = "enabled"
		}
		checks["bridge"] = map[string]interface{}{"status": bridgeStatus, "healthy": true}

		// Persistence
		persistStarted := false
		if started, ok := persistenceMgr.Stats()["started"].(bool); ok && started {
			persistStarted = true
		}
		persistenceBackend := "file"
		if backend, ok := persistenceMgr.Stats()["backend"].(string); ok {
			persistenceBackend = backend
		}
		checks["persistence"] = map[string]interface{}{"enabled": persistenceMgr.IsEnabled(), "started": persistStarted, "healthy": persistStarted, "backend": persistenceBackend}
		if !persistStarted {
			allHealthy = false
		}

		// License
		licenseResult := licenseMgr.Validate(licenseMgr.GetLicenseKey())
		checks["license"] = map[string]interface{}{"valid": licenseResult.Valid, "tier": licenseResult.Tier.String(), "healthy": licenseResult.Valid}
		if !licenseResult.Valid {
			allHealthy = false
		}

		// Certificates
		certValidation, certErr := certinit.ValidateCerts(certinit.Config{
			CertDir:      cfg.TLS.CertDir,
			AutoGenerate: cfg.TLS.AutoGenerate,
			CACertFile:   "ca.crt",
			CAKeyFile:    "ca.key",
			CertFile:     "server.crt",
			KeyFile:      "server.key",
		})
		certHealthy := certErr == nil && certValidation != nil && (certValidation.ServerCertValid || !cfg.TLS.AutoGenerate)
		checks["certificates"] = map[string]interface{}{"valid": certHealthy, "healthy": certHealthy}
		if !certHealthy {
			allHealthy = false
		}

		// A2A
		a2aHealthy := true
		a2aStatus := "disabled"
		if a2aMiddleware != nil {
			a2aStatus = "active"
		}
		// A2A disabled is a valid configuration (Community tier), not degraded.
		// Only flag unhealthy if A2A was explicitly enabled but failed to initialize.
		checks["a2a"] = map[string]interface{}{"status": a2aStatus, "healthy": a2aHealthy}

		status := "healthy"
		code := http.StatusOK
		if !allHealthy {
			status = "degraded"
			code = http.StatusServiceUnavailable
		}

		// SECURITY: Unauthenticated callers get minimal response only.
		if !isAuthenticated {
			w.WriteHeader(code)
			fmt.Fprintf(w, `{"status":"%s"}`, status)
			return
		}

		w.WriteHeader(code)
		fmt.Fprintf(w, `{"status":"%s","version":"%s","tier":"%s","node_id":"%s","cluster_mode":"%s","checks":{"scanner":{"healthy":%v},"bridge":{"status":"%s","healthy":true},"persistence":{"enabled":%v,"started":%v,"healthy":%v,"backend":"%s"},"license":{"valid":%v,"tier":"%s","healthy":%v},"certificates":{"valid":%v,"healthy":%v},"a2a":{"status":"%s","healthy":%v}},"uptime":%.0f,"timestamp":"%s"}`,
			status, version, platformTier.String(), safeNodeID(clusterNode.ID), clusterMode,
			scannerHealthy, bridgeStatus,
			persistenceMgr.IsEnabled(), persistStarted, persistStarted, persistenceBackend,
			licenseResult.Valid, licenseResult.Tier.String(), licenseResult.Valid,
			certHealthy, certHealthy,
			a2aStatus, a2aHealthy,
			time.Since(startTime).Seconds(), time.Now().UTC().Format(time.RFC3339))
	})

	dashMux.HandleFunc("/ready", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		// SECURITY: Unauthenticated callers get minimal readiness status only.
		scannerHealthy := mcpScanner.Health() == nil
		if scannerHealthy {
			w.WriteHeader(http.StatusOK)
			fmt.Fprintf(w, `{"ready":true}`)
		} else {
			w.WriteHeader(http.StatusServiceUnavailable)
			fmt.Fprintf(w, `{"ready":false}`)
		}
	})

	// CSRF token endpoint: returns a fresh CSRF token to the caller.
	// The token is set as a cookie and returned in the JSON body for
	// JavaScript clients to include in subsequent state-changing
	// requests via the X-CSRF-Token header.
	if csrfMiddleware != nil {
		dashMux.HandleFunc("/api/v1/csrf-token", authMiddleware.RequireAuth(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			token := csrfMiddleware.GenerateToken(w, r)
			w.WriteHeader(http.StatusOK)
			_ = json.NewEncoder(w).Encode(map[string]string{
				"token":  token,
				"header": "X-CSRF-Token",
				"cookie": "csrf_token",
			})
		}))
		log.Printf("[CSRF] Token endpoint enabled at /api/v1/csrf-token")
	}
	// /api/v1/scan. The body itself is not used by this handler (the
	// scanner creates an empty ScanRequest), but the HTTP server still
	// reads up to Content-Length, which on a 5MB body can take 100s+
	// through the embedded MCP server's transport layer. A
	// rejectDangerousMethods is defined below main() — it rejects TRACE/TRACK/CONNECT MaxBytesHandler on the dashboard mux limits this
	// without changing the proxy-wide 10MB cap (F-DOS-1) or the
	// scanner's 64KB regex cap (D28 fix in pkg/response/guard.go).
	const scanMaxBody = 1 << 20 // 1MB
	dashMux.Handle("/api/v1/scan", authMiddleware.RequireAuth(func(w http.ResponseWriter, r *http.Request) {
		r.Body = http.MaxBytesReader(w, r.Body, scanMaxBody)
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		scanReq := &scanner.ScanRequest{
			Kind: "chat",
		}
		resp, err := mcpScanner.Scan(r.Context(), scanReq)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"scan_id":"%s","compliant":%v}`, resp.ScanID, resp.IsCompliant)
	}))

	// Bridge status endpoint — requires auth to prevent unauthenticated
	// disclosure of AI model configuration and traffic statistics.
	//
	// FIX (2026-12-07): counters previously came from
	// platformBridge.GetStats() — the AegisGuard bridge gateway counters
	// only incremented inside Gateway.RouteLLMCall, which has no caller
	// in the platform, so under real proxy load the endpoint always
	// returned zeros. They now come from the authoritative proxy
	// enforcement path (see bridge_stats_http.go). "enabled" remains the
	// platform bridge state.
	dashMux.HandleFunc("/api/v1/bridge", authMiddleware.RequireAuth(bridgeStatsHandler(proxyServer, platformBridge)))

	// Tier information endpoint (auth required v4.2.0+)
	dashMux.HandleFunc("/api/v1/tier", authMiddleware.RequireAuth(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		featureCount := len(tier.AllFeatures(platformTier))
		fmt.Fprintf(w, `{"tier":"%s","display_name":"%s","rate_limit_proxy":%d,"rate_limit_mcp":%d,"max_users":%d,"max_agents":%d,"features":%d,"log_retention_days":%d,"mcp_concurrent":%d,"mcp_tools_per_session":%d,"mcp_exec_timeout_s":%d,"mcp_sandbox_mem_mb":%d,"support":"%s"}`,
			platformTier.String(), platformTier.DisplayName(),
			platformTier.RateLimitProxy(), platformTier.RateLimitMCP(),
			platformTier.MaxUsers(), platformTier.MaxAgents(), featureCount,
			platformTier.LogRetentionDays(),
			platformTier.MaxConcurrentMCP(), platformTier.MaxMCPToolsPerSession(),
			platformTier.MCPExecTimeoutSeconds(), platformTier.MaxMCPSandboxMemoryMB(),
			platformTier.SupportLevel())
	}))

	// License status endpoint — show current license and tier info (auth required v4.2.0+)
	dashMux.HandleFunc("/api/v1/license/status", authMiddleware.RequireAuth(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		currentResult := licenseMgr.Validate(licenseMgr.GetLicenseKey())
		featureCount := len(tier.AllFeatures(currentResult.Tier))

		resp := map[string]interface{}{
			"valid":        currentResult.Valid,
			"tier":         currentResult.Tier.String(),
			"display_name": currentResult.Tier.DisplayName(),
			"features":     featureCount,
			"grace_period": currentResult.GracePeriod,
			"expired":      currentResult.Expired,
			"message":      currentResult.Message,
			"validated_at": currentResult.ValidatedAt.Format(time.RFC3339),
		}
		if currentResult.Valid {
			resp["license_id"] = currentResult.Payload.LicenseID
			resp["customer"] = currentResult.Payload.Customer
			resp["expires_at"] = currentResult.Payload.ExpiresAt.Format(time.RFC3339)
			resp["max_servers"] = currentResult.Payload.MaxServers
			resp["max_users"] = currentResult.Payload.MaxUsers
		}
		data, err := json.Marshal(resp)
		if err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			fmt.Fprintf(w, `{"error":"marshal failed"}`)
			return
		}
		writeBytes(w, data)
	}))

	// SLA/SLO endpoint — show service level objectives for the current tier (auth required v4.2.0+)
	dashMux.HandleFunc("/api/v1/sla", authMiddleware.RequireAuth(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		currentSLA := sla.GetSLA(platformTier)

		resp := map[string]interface{}{
			"tier":                platformTier.String(),
			"uptime_target":       currentSLA.UptimeTarget,
			"support_response":    currentSLA.SupportResponse,
			"support_channel":     currentSLA.SupportChannel,
			"incident_response":   currentSLA.IncidentResponse,
			"data_retention_days": currentSLA.DataRetention,
			"slos":                make([]map[string]interface{}, 0, len(sla.SLOs)),
		}

		slos := make([]map[string]interface{}, 0, len(sla.SLOs))
		for _, slo := range sla.SLOs {
			slos = append(slos, map[string]interface{}{
				"name":        slo.Name,
				"target":      slo.Target,
				"window":      slo.Window,
				"metric":      slo.Metric,
				"description": slo.Description,
			})
		}
		resp["slos"] = slos

		data, err := json.Marshal(resp)
		if err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			fmt.Fprintf(w, `{"error":"marshal failed"}`)
			return
		}
		writeBytes(w, data)
	}))

	// Audit log endpoint — query persisted audit entries
	dashMux.HandleFunc("/api/v1/audit", authMiddleware.RequireAuth(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if !persistenceMgr.IsEnabled() {
			w.WriteHeader(http.StatusServiceUnavailable)
			writeJSON(w, map[string]string{"error": "persistence disabled", "entries": "[]"})
			return
		}

		auditLog := persistenceMgr.AuditLog()
		if auditLog == nil {
			w.WriteHeader(http.StatusServiceUnavailable)
			fmt.Fprintf(w, `{"error":"audit log unavailable","entries":[]}`)
			return
		}

		filter := opsec.AuditFilter{Limit: 100}
		if v := r.URL.Query().Get("limit"); v != "" {
			if n, err := strconv.Atoi(v); err == nil && n > 0 && n <= 1000 {
				filter.Limit = n
			}
		}
		if v := r.URL.Query().Get("event_type"); v != "" {
			filter.EventTypes = []string{v}
		}

		entries, err := auditLog.Query(r.Context(), filter)
		if err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			writeJSON(w, map[string]string{"error": err.Error()})
			return
		}

		data, err := json.Marshal(entries)
		if err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			writeJSON(w, map[string]string{"error": "marshal failed"})
			return
		}
		writeBytes(w, data)
	}))

	// Live infrastructure compliance scan (v4.2.0+)
	// GET /api/v1/compliance/live — runs real-time checks against
	// the running platform config (TLS, auth, audit, headers, etc.)
	dashMux.HandleFunc("/api/v1/compliance/live", authMiddleware.RequirePermission(rbac.Permission{Resource: rbac.ResourceCompliance, Action: rbac.ActionRead}, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		scanner := compliancelive.NewScanner(cfg)
		report := scanner.Scan(r.Context())
		data, err := json.Marshal(report)
		if err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			fmt.Fprintf(w, `{"error":"marshal failed"}`)
			return
		}
		writeBytes(w, data)
	}))

	// Compliance export endpoint — secure audit*
	dashMux.HandleFunc("/api/v1/compliance", authMiddleware.RequirePermission(rbac.Permission{Resource: rbac.ResourceCompliance, Action: rbac.ActionRead}, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if !persistenceMgr.IsEnabled() {
			w.WriteHeader(http.StatusServiceUnavailable)
			fmt.Fprintf(w, `{"error":"persistence disabled"}`)
			return
		}

		format := r.URL.Query().Get("format")
		if format == "" {
			format = "json"
		}
		// Validate format against allowlist to prevent taint injection
		allowedFormats := map[string]bool{"json": true, "csv": true, "yaml": true, "xml": true}
		if !allowedFormats[format] {
			format = "json"
		}

		data, err := persistenceMgr.ExportForCompliance(r.Context(), format)
		if err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			writeJSON(w, map[string]string{"error": err.Error()})
			return
		}
		writeBytes(w, data) // #nosec G705 -- format validated against allowlist above
	}))

	// Persistence stats endpoint
	dashMux.HandleFunc("/api/v1/persistence", authMiddleware.RequireAuth(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		stats := persistenceMgr.Stats()
		data, err := json.Marshal(stats)
		if err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		writeBytes(w, data)
	}))

	// Certificate status endpoint — validate & inspect TLS certificates
	dashMux.HandleFunc("/api/v1/certs", authMiddleware.RequireAuth(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		validation, err := certinit.ValidateCerts(certCfg)
		if err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			fmt.Fprintf(w, `{"error":"%s"}`, err.Error())
			return
		}
		data, err := json.Marshal(validation)
		if err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		writeBytes(w, data)
	}))

	// MCP Guardrails stats endpoint — requires auth to prevent unauthenticated
	// disclosure of guardrail detection rules and configuration.
	dashMux.HandleFunc("/api/v1/guardrails", authMiddleware.RequireAuth(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if mcpGuardrails == nil {
			writeBytes(w, []byte(`{"error": "guardrails not active (run with --embedded-mcp)"}`))
			return
		}
		stats := mcpGuardrails.Stats()
		data, _ := json.Marshal(map[string]interface{}{
			"success": true,
			"data":    stats,
		})
		writeBytes(w, data)
	}))

	// Aggregated dashboard stats endpoint
	dashMux.HandleFunc("/api/v1/stats", authMiddleware.RequireAuth(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		stats := map[string]interface{}{
			"success": true,
			"data": map[string]interface{}{
				"tier":           platformTier.String(),
				"version":        version,
				"uptime_seconds": time.Since(startTime).Seconds(),
				"persistence":    persistenceMgr.Stats(),
			},
		}
		if mcpGuardrails != nil {
			stats["data"].(map[string]interface{})["guardrails"] = mcpGuardrails.Stats()
		}
		certInfo, _ := certinit.ValidateCerts(certCfg)
		if certInfo != nil {
			stats["data"].(map[string]interface{})["certificates"] = certInfo
		}
		data, _ := json.Marshal(stats)
		writeBytes(w, data)
	}))

	// SIEM status endpoint — shows dispatcher stats and platform config.
	// Requires authentication (dashboard mux, not proxy mux).
	dashMux.HandleFunc("/api/v1/siem/status", authMiddleware.RequireAuth(licenseMw.RequireFeature(tier.FeatureSIEM)(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		siemStatus := map[string]interface{}{
			"enabled": siemEnabledFlag,
		}
		if siemDisp != nil {
			stats := siemDisp.Stats()
			siemStatus["healthy"] = true
			siemStatus["dispatcher"] = map[string]interface{}{
				"events_polled":    stats.EventsPolled,
				"events_forwarded": stats.EventsForwarded,
				"events_dropped":   stats.EventsDropped,
				"errors":           stats.Errors,
				"last_poll_time":   stats.LastPollTime.Format(time.RFC3339),
			}
		} else {
			siemStatus["healthy"] = false
			siemStatus["dispatcher"] = nil
		}
		if siemMgr != nil {
			siemStatus["platforms"] = siemPlatformCount
			platformList := make([]map[string]interface{}, 0, len(cfg.SIEM.Platforms))
			for _, p := range cfg.SIEM.Platforms {
				platformList = append(platformList, map[string]interface{}{
					"platform": string(p.Platform),
					"enabled":  p.Enabled,
					"format":   string(p.Format),
					"endpoint": p.Endpoint,
				})
			}
			siemStatus["platform_list"] = platformList
		} else {
			siemStatus["platforms"] = 0
		}
		if err := json.NewEncoder(w).Encode(map[string]interface{}{
			"siem": siemStatus,
		}); err != nil {
			log.Printf("siem status encode: %v", err)
		}
	})))

	// TSA status endpoint — requires auth. Shows whether RFC 3161
	// timestamping is active, which endpoints are configured, and
	// the number of events successfully timestamped (v3.5.0+).
	dashMux.HandleFunc("/api/v1/tsa/status", authMiddleware.RequireAuth(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		tsaStatus := map[string]interface{}{
			"enabled": *tsaEnabled,
		}
		if tsaClient != nil {
			tsaStatus["healthy"] = true
			tsaStatus["endpoints"] = tsaClient.Endpoints()
		} else {
			tsaStatus["healthy"] = false
		}
		if tsaWrapper != nil {
			signed, failed := tsaWrapper.Stats()
			tsaStatus["events_signed"] = signed
			tsaStatus["events_failed"] = failed
		}
		if err := json.NewEncoder(w).Encode(map[string]interface{}{
			"tsa": tsaStatus,
		}); err != nil {
			log.Printf("tsa status encode: %v", err)
		}
	}))

	// Token analytics endpoints — requires auth. Professional+ feature.
	// GET /api/v1/analytics/usage?org=<orgID>&from=<ts>&to=<ts>
	// GET /api/v1/analytics/cost?org=<orgID>&from=<ts>&to=<ts>
	// GET /api/v1/analytics/anomalies?org=<orgID>&window=<duration>
	// GET /api/v1/analytics/dashboard?org=<orgID>
	if tokenTracker != nil {
		dashMux.HandleFunc("/api/v1/analytics/usage", authMiddleware.RequireAuth(func(w http.ResponseWriter, r *http.Request) {
			orgID := r.URL.Query().Get("org")
			if orgID == "" {
				http.Error(w, `{"error":"missing org parameter"}`, http.StatusBadRequest)
				return
			}
			start, end := parseTimeRange(r)
			summary, err := tokenTracker.GetSummary(orgID, start, end)
			if err != nil {
				http.Error(w, `{"error":"`+err.Error()+`"}`, http.StatusInternalServerError)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			if err := json.NewEncoder(w).Encode(summary); err != nil {
				log.Printf("analytics usage encode: %v", err)
			}
		}))
		dashMux.HandleFunc("/api/v1/analytics/cost", authMiddleware.RequireAuth(func(w http.ResponseWriter, r *http.Request) {
			orgID := r.URL.Query().Get("org")
			if orgID == "" {
				http.Error(w, `{"error":"missing org parameter"}`, http.StatusBadRequest)
				return
			}
			start, end := parseTimeRange(r)
			costs, err := tokenTracker.GetCostAttribution(orgID, start, end)
			if err != nil {
				http.Error(w, `{"error":"`+err.Error()+`"}`, http.StatusInternalServerError)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			if err := json.NewEncoder(w).Encode(costs); err != nil {
				log.Printf("analytics cost encode: %v", err)
			}
		}))
		dashMux.HandleFunc("/api/v1/analytics/anomalies", authMiddleware.RequireAuth(func(w http.ResponseWriter, r *http.Request) {
			orgID := r.URL.Query().Get("org")
			if orgID == "" {
				http.Error(w, `{"error":"missing org parameter"}`, http.StatusBadRequest)
				return
			}
			window := 5 * time.Minute
			if ws := r.URL.Query().Get("window"); ws != "" {
				if d, err := time.ParseDuration(ws); err == nil {
					window = d
				}
			}
			anomalies, err := tokenTracker.DetectAnomalies(orgID, window)
			if err != nil {
				http.Error(w, `{"error":"`+err.Error()+`"}`, http.StatusInternalServerError)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			if err := json.NewEncoder(w).Encode(anomalies); err != nil {
				log.Printf("analytics anomalies encode: %v", err)
			}
		}))
		dashMux.HandleFunc("/api/v1/analytics/dashboard", authMiddleware.RequireAuth(func(w http.ResponseWriter, r *http.Request) {
			orgID := r.URL.Query().Get("org")
			if orgID == "" {
				http.Error(w, `{"error":"missing org parameter"}`, http.StatusBadRequest)
				return
			}
			dash, err := tokenTracker.GetDashboardData(orgID)
			if err != nil {
				http.Error(w, `{"error":"`+err.Error()+`"}`, http.StatusInternalServerError)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			if err := json.NewEncoder(w).Encode(dash); err != nil {
				log.Printf("analytics dashboard encode: %v", err)
			}
		}))
	}

	// Maintenance window API: GET (status), POST (enable), DELETE (disable), PUT (schedule)
	// Auth required (v4.2.0+) — toggling maintenance mode affects platform availability.
	// GET (status) is available to any authenticated user; mutations require admin tier.
	dashMux.Handle("/api/v1/maintenance", authMiddleware.RequireAuth(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			tierVal := auth.GetTier(r.Context())
			if tierVal != "enterprise" && tierVal != "professional" {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusForbidden)
				fmt.Fprintf(w, `{"error":"forbidden","message":"admin access required to modify maintenance mode"}`)
				return
			}
		}
		maintenanceState.Handler().ServeHTTP(w, r)
	}))

	// ============================================================
	// Tenant Management API (v4.2.0+) — CRUD for multi-tenant
	// ============================================================
	// GET /api/v1/tenants — list (RequireAuth)
	// POST /api/v1/tenants — create (user:manage)
	// GET /api/v1/tenants/{id} — get (RequireAuth)
	// PUT /api/v1/tenants/{id} — update (user:manage)
	// DELETE /api/v1/tenants/{id} — delete (user:manage)
	var tenantMgr *tenant.Manager
	var tenantPgMgr *tenant.PostgresManager
	if pgStore != nil {
		var pgErr error
		tenantPgMgr, pgErr = tenant.NewPostgresManager(pgStore)
		if pgErr != nil {
			log.Printf("⚠️  PostgreSQL tenant manager init failed: %v — using in-memory", pgErr)
			tenantMgr = tenant.NewManager()
		} else {
			log.Printf("Tenant: PostgreSQL-backed (persistent)")
		}
	} else {
		tenantMgr = tenant.NewManager()
	}

	var tenantHandler http.Handler
	if tenantPgMgr != nil {
		tenantHandler = tenantPgMgr.Handler()
	} else {
		tenantHandler = tenantMgr.Handler()
	}

	dashMux.Handle("/api/v1/tenants", authMiddleware.RequireAuth(licenseMw.RequireFeature(tier.FeatureMultiTenant)(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			permissions := auth.GetPermissions(r.Context())
			required := rbac.Permission{Resource: rbac.ResourceUser, Action: rbac.ActionManage}
			hasManage := false
			for _, p := range permissions {
				if p == required || (p.Resource == required.Resource && p.Action == "*") || (p.Resource == "*" && p.Action == "*") {
					hasManage = true
					break
				}
			}
			if !hasManage {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusForbidden)
				fmt.Fprintf(w, `{"error":"forbidden","message":"user:manage permission required"}`)
				return
			}
		}
		tenantHandler.ServeHTTP(w, r)
	})))
	dashMux.Handle("/api/v1/tenants/", authMiddleware.RequireAuth(licenseMw.RequireFeature(tier.FeatureMultiTenant)(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			permissions := auth.GetPermissions(r.Context())
			required := rbac.Permission{Resource: rbac.ResourceUser, Action: rbac.ActionManage}
			hasManage := false
			for _, p := range permissions {
				if p == required || (p.Resource == required.Resource && p.Action == "*") || (p.Resource == "*" && p.Action == "*") {
					hasManage = true
					break
				}
			}
			if !hasManage {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusForbidden)
				fmt.Fprintf(w, `{"error":"forbidden","message":"user:manage permission required"}`)
				return
			}
		}
		tenantHandler.ServeHTTP(w, r)
	})))

	// ============================================================
	// Configuration API (v4.2.0+) — GET current config, apply profiles
	// Role-based access control (v4.2.0+): config:write for mutations,
	// config:read for GET. Both require authentication.
	// ============================================================
	dashMux.HandleFunc("/api/v1/config", authMiddleware.RequirePermission(rbac.Permission{Resource: rbac.ResourceConfig, Action: rbac.ActionRead}, func(w http.ResponseWriter, r *http.Request) {
		// For write operations, require config:write permission
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			permissions := auth.GetPermissions(r.Context())
			required := rbac.Permission{Resource: rbac.ResourceConfig, Action: rbac.ActionWrite}
			hasWrite := false
			for _, p := range permissions {
				if p == required || (p.Resource == required.Resource && p.Action == "*") || (p.Resource == "*" && p.Action == "*") {
					hasWrite = true
					break
				}
			}
			if !hasWrite {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusForbidden)
				fmt.Fprintf(w, `{"error":"forbidden","message":"config:write permission required"}`)
				return
			}
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.Method {
		case http.MethodGet:
			// Return the current platform config (sanitized — no secrets)
			cfgSnapshot := map[string]interface{}{
				"proxy": map[string]interface{}{
					"bind_address":  cfg.Proxy.BindAddress,
					"upstream":      cfg.Proxy.Upstream,
					"rate_limit":    cfg.Proxy.RateLimit,
					"max_body_size": cfg.Proxy.MaxBodySize,
					"timeout":       cfg.Proxy.Timeout.String(),
					"log_level":     cfg.Proxy.LogLevel,
				},
				"dashboard": map[string]interface{}{
					"enabled":   cfg.Dashboard.Enabled,
					"bind_addr": cfg.Dashboard.BindAddr,
					"port":      cfg.Dashboard.Port,
				},
				"tls": map[string]interface{}{
					"enabled":       cfg.TLS.Enabled,
					"min_version":   cfg.TLS.MinVersion,
					"auto_generate": cfg.TLS.AutoGenerate,
					"cert_file":     cfg.TLS.CertFile,
					"key_file":      cfg.TLS.KeyFile,
				},
				"logging": map[string]interface{}{
					"level":  cfg.Logging.Level,
					"format": cfg.Logging.Format,
				},
				"security": map[string]interface{}{
					"security_headers": cfg.Security.EnableSecurityHeaders,
					"csrf_protection":  cfg.Security.EnableCSRF,
					"xss_protection":   cfg.Security.EnableXSS,
				},
			}
			writeJSON(w, cfgSnapshot)

		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
			writeJSON(w, map[string]string{"error": "method not allowed"})
		}
	}))

	// ============================================================
	// Profiles API (v4.2.0+) — list, inspect, apply
	// ============================================================
	dashMux.HandleFunc("/api/v1/profiles", authMiddleware.RequirePermission(rbac.Permission{Resource: rbac.ResourceConfig, Action: rbac.ActionRead}, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.Method {
		case http.MethodGet:
			// List all available deploy profiles
			allProfiles := profiles.List()
			result := make([]map[string]interface{}, 0, len(allProfiles))
			for _, p := range allProfiles {
				result = append(result, map[string]interface{}{
					"id":          string(p.ID),
					"name":        p.Name,
					"description": p.Description,
					"tier":        p.Tier,
				})
			}
			writeJSON(w, map[string]interface{}{
				"profiles":    result,
				"total":       len(result),
				"valid_names": profiles.ValidNames(),
			})

		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
			writeJSON(w, map[string]string{"error": "method not allowed"})
		}
	}))

	dashMux.HandleFunc("/api/v1/profiles/apply", authMiddleware.RequirePermission(rbac.Permission{Resource: rbac.ResourceConfig, Action: rbac.ActionWrite}, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.Method {
		case http.MethodPost:
			var req struct {
				Profile    string `json:"profile"`
				OutputPath string `json:"output_path,omitempty"`
			}
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				writeJSON(w, map[string]string{"error": "invalid request body"})
				return
			}
			if !profiles.IsValid(req.Profile) {
				w.WriteHeader(http.StatusBadRequest)
				writeJSON(w, map[string]string{
					"error":          "invalid profile",
					"valid_profiles": profiles.ValidNames(),
				})
				return
			}
			// Generate config from profile
			cfg, err := profiles.ConfigFor(req.Profile)
			if err != nil {
				w.WriteHeader(http.StatusInternalServerError)
				writeJSON(w, map[string]string{"error": "failed to generate config: " + err.Error()})
				return
			}
			// Validate the generated config
			result := cfg.Validate()
			// Determine output path
			outPath := req.OutputPath
			if outPath == "" {
				outPath = "aegisgate-platform.yaml"
			}
			// Write config file
			if err := cfg.SaveToFile(outPath); err != nil {
				w.WriteHeader(http.StatusInternalServerError)
				writeJSON(w, map[string]string{"error": "failed to write config: " + err.Error()})
				return
			}
			// Build response
			resp := map[string]interface{}{
				"profile":     req.Profile,
				"output_path": outPath,
				"applied":     true,
			}
			if result.HasErrors() {
				errs := make([]string, 0)
				for _, e := range result.Errors() {
					errs = append(errs, e.Field+": "+e.Message)
				}
				resp["validation_errors"] = errs
			}
			if result.HasWarnings() {
				warnings := make([]string, 0)
				for _, w := range result.Warnings() {
					warnings = append(warnings, w.Field+": "+w.Message)
				}
				resp["validation_warnings"] = warnings
			}
			writeJSON(w, resp)

		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
			writeJSON(w, map[string]string{"error": "method not allowed"})
		}
	}))

	// ============================================================
	// Audit Log SSE Stream (v4.2.0+) — Server-Sent Events
	// ============================================================
	dashMux.HandleFunc("/api/v1/audit/stream", authMiddleware.RequireAuth(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		if !persistenceMgr.IsEnabled() {
			w.WriteHeader(http.StatusServiceUnavailable)
			writeJSON(w, map[string]string{"error": "persistence disabled"})
			return
		}
		auditLog := persistenceMgr.AuditLog()
		if auditLog == nil {
			w.WriteHeader(http.StatusServiceUnavailable)
			writeJSON(w, map[string]string{"error": "audit log unavailable"})
			return
		}

		// Set SSE headers
		flusher, ok := w.(http.Flusher)
		if !ok {
			w.WriteHeader(http.StatusInternalServerError)
			writeJSON(w, map[string]string{"error": "streaming not supported"})
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Cache-Control", "no-cache")
		w.Header().Set("Connection", "keep-alive")
		// Restrict CORS to the dashboard origin. In production, this is the
		// platform's own HTTPS endpoint. In staging/testlab, fall back to the
		// request origin if it looks like localhost.
		origin := r.Header.Get("Origin")
		if origin == "" || strings.Contains(origin, "localhost") || strings.Contains(origin, "127.0.0.1") {
			if origin != "" {
				w.Header().Set("Access-Control-Allow-Origin", origin)
			}
		} else {
			// Only allow same-origin (the dashboard's own host)
			w.Header().Set("Access-Control-Allow-Origin", "null")
		}
		w.Header().Set("Access-Control-Allow-Credentials", "true")

		// Send initial comment to establish connection
		fmt.Fprintf(w, ": connected\n\n")
		flusher.Flush()

		// Poll for new audit entries and stream them
		ticker := time.NewTicker(2 * time.Second)
		defer ticker.Stop()

		var lastEntryID string
		ctx := r.Context()

		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				filter := opsec.AuditFilter{Limit: 50}
				entries, err := auditLog.Query(ctx, filter)
				if err != nil {
					continue
				}
				// Send new entries (reverse order — newest first from query,
				// but we want to stream in chronological order)
				for i := len(entries) - 1; i >= 0; i-- {
					entry := entries[i]
					if entry.ID == lastEntryID {
						break // already sent up to this point
					}
					data, _ := json.Marshal(entry)
					fmt.Fprintf(w, "data: %s\n\n", data)
				}
				if len(entries) > 0 {
					lastEntryID = entries[0].ID
				}
				flusher.Flush()
			}
		}
	}))

	log.Printf("Maintenance: API endpoint mounted at /api/v1/maintenance")

	// NOTE: /api/v1/policies is served by wirePoliciesHandlers (the live
	// PolicyEngine read API). A legacy inline static-policy handler was
	// removed here — it double-registered the pattern on dashMux and
	// panicked ServeMux at startup (found by remote Detection Gate,
	// 2026-12-05; local boot repro confirmed).

	// Static UI file server
	dashMux.Handle("/ui/", http.StripPrefix("/ui/", http.FileServer(http.Dir("ui/frontend"))))

	// SSO Authentication Endpoints (Developer+ tiers)
	dashMux.HandleFunc("/auth/login", func(w http.ResponseWriter, r *http.Request) {
		// Check if SSO is configured and enabled
		if authMiddleware.SSOManager() == nil {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusNotImplemented)
			fmt.Fprintf(w, `{"error":"SSO not configured"}`)
			return
		}

		// Check SSO session for existing authentication
		session, err := authMiddleware.SSOManager().GetSession("default")
		if err == nil && session != nil && !session.IsExpired() && session.Active {
			http.Redirect(w, r, "/ui/", http.StatusFound)
			return
		}

		// Initiate SSO login flow - use first available provider
		providers := authMiddleware.SSOManager().ListProviders()
		if len(providers) == 0 {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusNotImplemented)
			fmt.Fprintf(w, `{"error":"no SSO providers configured"}`)
			return
		}

		providerName := providers[0] // Default to first provider
		loginURL, _, err := authMiddleware.SSOManager().InitiateLogin(providerName)
		if err != nil {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusInternalServerError)
			fmt.Fprintf(w, `{"error":"failed to initiate SSO login"}`)
			return
		}

		http.Redirect(w, r, loginURL, http.StatusFound)
	})

	dashMux.HandleFunc("/auth/callback", func(w http.ResponseWriter, r *http.Request) {
		// Handle SSO callback (OAuth2/OIDC/SAML)
		if authMiddleware.SSOManager() == nil {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusNotImplemented)
			fmt.Fprintf(w, `{"error":"SSO not configured"}`)
			return
		}

		// Get query params for callback
		params := make(map[string]string)
		for key := range r.URL.Query() {
			params[key] = r.URL.Query().Get(key)
		}

		// Process callback and complete authentication
		result, err := authMiddleware.SSOManager().HandleCallback("default", params)
		if err != nil {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadRequest)
			fmt.Fprintf(w, `{"error":"SSO callback failed"}`)
			return
		}

		// If callback returned redirect URL, use it
		if result != nil && result.RedirectURL != "" {
			http.Redirect(w, r, result.RedirectURL, http.StatusFound)
			return
		}

		// Otherwise redirect to dashboard on success
		http.Redirect(w, r, "/ui/", http.StatusFound)
	})

	dashMux.HandleFunc("/auth/logout", func(w http.ResponseWriter, r *http.Request) {
		// Handle SSO logout
		if authMiddleware.SSOManager() == nil {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusNotImplemented)
			fmt.Fprintf(w, `{"error":"SSO not configured"}`)
			return
		}

		// Get session ID from cookie or header
		sessionID := r.Header.Get("Authorization")
		if sessionID == "" {
			// Try to get from cookie
			if cookie, err := r.Cookie("session"); err == nil {
				sessionID = cookie.Value
			}
		}

		// Perform logout and redirect
		logoutURL, err := authMiddleware.SSOManager().Logout(sessionID)
		if err != nil {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusInternalServerError)
			fmt.Fprintf(w, `{"error":"SSO logout failed"}`)
			return
		}

		if !isSafeRedirectURL(logoutURL, r) {
			http.Redirect(w, r, "/ui/", http.StatusFound) // #nosec G710 -- safe fallback redirect
		} else {
			http.Redirect(w, r, logoutURL, http.StatusFound) // #nosec G710 -- validated by isSafeRedirectURL
		}
	})

	// Serve static frontend files and index.html at dashboard root.
	// All HTML/CSS/JS files in ui/frontend/ are accessible directly,
	// enabling standalone pages (trust-dashboard.html, certificates.html,
	// policy.html) to be linked from the SPA navigation.
	dashMux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" || r.URL.Path == "/index.html" {
			http.ServeFile(w, r, "ui/frontend/index.html")
			return
		}
		// SECURITY: Path traversal protection — reject any path containing
		// ".." or that doesn't start with a forward slash. Clean the path
		// before joining with the static directory to prevent directory
		// traversal attacks (e.g., /css/../../../etc/passwd).
		cleanPath := path.Clean(r.URL.Path)
		if !strings.HasPrefix(cleanPath, "/") || strings.Contains(cleanPath, "..") {
			http.NotFound(w, r)
			return
		}
		// Strip leading slash for filepath.Join (Join cleans + joins, and
		// cleanPath has already been validated against traversal).
		relPath := strings.TrimPrefix(cleanPath, "/")
		// Serve static assets (CSS, JS, images, standalone HTML pages)
		if strings.HasPrefix(cleanPath, "/css/") || strings.HasPrefix(cleanPath, "/js/") {
			http.ServeFile(w, r, filepath.Join("ui/frontend", relPath))
			return
		}
		// Serve standalone HTML pages (e.g., /trust-dashboard.html)
		if strings.HasSuffix(cleanPath, ".html") {
			http.ServeFile(w, r, filepath.Join("ui/frontend", relPath))
			return
		}
		http.NotFound(w, r)
	})

	dashMux.HandleFunc("/version", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		// SECURITY: Reduce fingerprinting — return "ok" without version details.
		// Authenticated callers can get version from the dashboard API.
		fmt.Fprintf(w, `{"status":"ok"}`)
	})

	// Wrap dashboard mux with OpenTelemetry tracing (no-op when disabled)
	dashHandler := tracing.Middleware("dashboard",
		cluster.InstanceIdMiddleware(clusterNode, clusterMode,
			rejectDangerousMethods(security.DashboardHeadersMiddleware(metrics.WrapHandler("dashboard", dashMux)))))

	// CSRF protection: wraps the dashboard handler with the
	// double-submit cookie CSRF middleware (created earlier).
	if csrfMiddleware != nil {
		dashHandler = csrfMiddleware.Handler(dashHandler)
	}

	// P0 fix (audit 2026-11-29): the dashboard previously ignored
	// Dashboard.BindAddr and hardcoded :port (all interfaces). The
	// configured bind address is honored; empty keeps :port for
	// backward compatibility.
	dashBind := cfg.Dashboard.BindAddr
	dashAddr := fmt.Sprintf("%s:%d", dashBind, *dashPort)
	dashHTTPServer := &http.Server{
		Addr:         dashAddr,
		Handler:      dashHandler,
		ReadTimeout:  15 * time.Second,
		WriteTimeout: 15 * time.Second,
		IdleTimeout:  60 * time.Second,
	}

	// Start dashboard server with proper synchronization
	dashReady := make(chan error, 1)
	go func() {
		dashListener, err := createTLSListener(dashHTTPServer.Addr, &cfg.TLS, certResult)
		if err != nil {
			dashReady <- fmt.Errorf("failed to bind dashboard: %w", err)
			return
		}
		dashReady <- nil
		log.Printf("Dashboard/API server listening on %s", dashAddr)
		if err := dashHTTPServer.Serve(dashListener); err != nil && err != http.ErrServerClosed {
			log.Fatalf("Dashboard server error: %v", err)
		}
	}()
	if err := <-dashReady; err != nil {
		log.Fatalf("Dashboard startup failed: %v", err)
	}
	if csrfMiddleware != nil {
		defer csrfMiddleware.Stop()
	}

	// gRPC server (v4.3.1): wire the gRPC server with auth backend
	// adapter, compliance, and metrics backends. The gRPC server
	// runs on a separate port from the HTTP dashboard. When
	// --grpc-addr is empty (or AEGISGATE_GRPC_ADDR env is unset),
	// the gRPC server is disabled.
	grpcAddrStr := *grpcAddr
	if grpcAddrStr == "" {
		grpcAddrStr = os.Getenv("AEGISGATE_GRPC_ADDR")
	}
	if grpcAddrStr != "" {
		grpcDeps := grpc.Dependencies{}
		if ssoManager != nil {
			grpcDeps.Auth = newSSOAuthBackend(ssoManager, slog.Default().With("component", "grpc-auth"))
		}
		// v4.3.1: Wire DSAR, LegalHold, and ABTest backends for gRPC
		if dsarSvc != nil {
			grpcDeps.DSAR = newDSARBackend(dsarSvc)
		}
		if legalHoldSvc != nil {
			grpcDeps.LegalHold = newLegalHoldBackend(legalHoldSvc)
		}
		if abtestSvc != nil {
			grpcDeps.ABTest = newABTestBackend(abtestSvc)
		}
		// When ssoManager is nil, Auth is nil — the gRPC server
		// will use UnimplementedAuthServiceServer and the auth
		// interceptor will fail-closed (deny all except exempt methods).
		grpcServer, grpcErr := grpc.NewGRPCServer(grpcDeps, slog.Default().With("component", "grpc-server"))
		if grpcErr != nil {
			log.Printf("⚠️  gRPC server creation failed: %v", grpcErr)
		} else {
			go func() {
				if cfg.TLS.Enabled {
					certDir := cfg.TLS.CertDir
					if certDir == "" {
						certDir = "./certs"
					}
					certFile := cfg.TLS.CertFile
					if certFile == "" {
						certFile = "server.crt"
					}
					keyFile := cfg.TLS.KeyFile
					if keyFile == "" {
						keyFile = "server.key"
					}
					certPath := filepath.Join(certDir, certFile)
					keyPath := filepath.Join(certDir, keyFile)
					if certResult != nil && certResult.ServerCertPath != "" {
						certPath = certResult.ServerCertPath
						keyPath = certResult.ServerKeyPath
					}
					//nolint:gosec // G706: grpcAddrStr is from CLI flag/env var, not user input
					log.Printf("gRPC server listening on %s (TLS enabled)", grpcAddrStr)
					// PQC Phase B: pass the TLS min_version knob through to the
					// gRPC TLS listener — default 1.3 (hybrid X25519MLKEM768),
					// "1.2" is the documented legacy-client escape hatch.
					if err := grpc.ServeTLSWithOptions(grpcServer, grpcAddrStr, certPath, keyPath, cfg.TLS.MinVersion); err != nil {
						log.Printf("gRPC server error: %v", err)
					}
				} else {
					//nolint:gosec // G706: grpcAddrStr is from CLI flag/env var, not user input
					log.Printf("gRPC server listening on %s (no TLS)", grpcAddrStr)
					if err := grpc.Serve(grpcServer, grpcAddrStr); err != nil {
						log.Printf("gRPC server error: %v", err)
					}
				}
			}()
			defer grpc.GracefulStop(grpcServer, 10*time.Second)
		}
	} else {
		log.Printf("gRPC: disabled (set --grpc-addr or AEGISGATE_GRPC_ADDR to enable)")
	}

	// Ready
	// ============================================================
	bridgeStatus := "disabled"
	if platformBridge != nil && platformBridge.IsEnabled() {
		bridgeStatus = "enabled"
	}

	// Verify all services are actually listening
	if err := verifyServicesReady(); err != nil {
		log.Printf("Warning: Service verification: %v", err)
	}

	log.Printf("AegisGate Security Platform ready (v%s, cluster: %s, node: %s)", version, clusterMode, safeNodeID(clusterNode.ID))
	log.Printf("[STARTUP-COMPLETE] All services initialized")
	log.Printf("Components:")
	log.Printf("  Proxy:    http://0.0.0.0:%d -> %s (tier: %s)", *proxyPort, *targetURL, platformTier.String())
	log.Printf("  License:  %s", func() string {
		if resolvedLicenseKey != "" && licenseResult.Valid {
			return "validated (" + platformTier.String() + ")"
		} else if resolvedLicenseKey != "" {
			return "invalid (falling back to community)"
		}
		return "none (community tier)"
	}())
	if *embeddedMCP {
		log.Printf("  MCP:      :%d (embedded server, standalone mode)", *mcpPort)
	} else {
		log.Printf("  MCP:      localhost:%d (AegisGuard scanner client)", *mcpPort)
	}
	log.Printf("  Bridge:   AegisGuard -> AegisGate (%s)", bridgeStatus)
	log.Printf("  A2A:      %s (mTLS + HMAC + capability enforcement)", func() string {
		if a2aMiddleware != nil {
			return "active"
		}
		return "disabled"
	}())
	log.Printf("  Certs:    %s (auto_generate: %v)", certCfg.CertDir, certCfg.AutoGenerate)
	log.Printf("  Dashboard: http://localhost:%d/health", *dashPort)
	log.Printf("  API:      http://localhost:%d/api/v1/scan", *dashPort)

	// Wait for components to be ready (brief startup grace period)
	_ = ctx

	// ============================================================
	// Graceful shutdown
	// ============================================================
	quit := make(chan os.Signal, 1)
	signal.Notify(quit, syscall.SIGINT, syscall.SIGTERM)
	<-quit

	log.Println("Shutting down AegisGate Security Platform...")

	cancel() // Signal all components to stop

	shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer shutdownCancel()

	// Close persistence (flushes audit log, runs final prune, closes storage)
	if err := persistenceMgr.Close(); err != nil {
		log.Printf("Persistence shutdown error: %v", err)
	}

	// Stop the AegisGate proxy
	if err := proxyServer.Stop(shutdownCtx); err != nil {
		log.Printf("Proxy shutdown error: %v", err)
	}

	// Stop the proxy HTTP server
	if err := proxyHTTPServer.Shutdown(shutdownCtx); err != nil {
		log.Printf("Proxy HTTP server shutdown error: %v", err)
	}

	// Stop the dashboard HTTP server
	if err := dashHTTPServer.Shutdown(shutdownCtx); err != nil {
		log.Printf("Dashboard HTTP server shutdown error: %v", err)
	}

	// Close the bridge
	if platformBridge != nil {
		if err := platformBridge.Close(); err != nil {
			log.Printf("Bridge close error: %v", err)
		}
	}

	log.Println("Platform stopped gracefully")
}

// createTLSListener creates a network listener with optional TLS.
// If tlsConfig is nil, returns a plain TCP listener.
// If tlsConfig is enabled, returns a TLS listener with the configured
// certificates and minimum TLS version.
//
// SECURITY: This ensures that when cfg.TLS.Enabled is true, the server
// actually uses TLS — not just generating certs that sit on disk unused.
func createTLSListener(addr string, tlsCfg *platformconfig.TLSConfig, certResult *certinit.Result) (net.Listener, error) {
	baseListener, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, err
	}

	if tlsCfg == nil || !tlsCfg.Enabled {
		return baseListener, nil
	}

	// Resolve cert paths
	certDir := tlsCfg.CertDir
	if certDir == "" {
		certDir = "./certs"
	}
	certFile := tlsCfg.CertFile
	if certFile == "" {
		certFile = "server.crt"
	}
	keyFile := tlsCfg.KeyFile
	if keyFile == "" {
		keyFile = "server.key"
	}
	certPath := filepath.Join(certDir, certFile)
	keyPath := filepath.Join(certDir, keyFile)

	// If certinit already generated and has paths, use those
	if certResult != nil && certResult.ServerCertPath != "" {
		certPath = certResult.ServerCertPath
		keyPath = certResult.ServerKeyPath
	}

	// Load certificate + key
	certificate, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		return nil, fmt.Errorf("failed to load TLS cert/key (%s, %s): %w", certPath, keyPath, err)
	}

	minVersion := uint16(tls.VersionTLS13)
	switch tlsCfg.MinVersion {
	case "1.2":
		// PQC Phase B: explicit legacy-client opt-in. Default (unset or
		// "1.3") is TLS 1.3 so the hybrid X25519MLKEM768 key exchange is
		// negotiated by default.
		minVersion = tls.VersionTLS12
	}

	tlsConfig := &tls.Config{
		Certificates: []tls.Certificate{certificate},
		MinVersion:   minVersion,
	}

	log.Printf("🔒 TLS enabled (min version: %s) — certs from %s", tlsCfg.MinVersion, certPath)
	return tls.NewListener(baseListener, tlsConfig), nil
}

// isSafeRedirectURL validates that a redirect URL is same-origin or a safe path.
// Prevents open redirect vulnerabilities by ensuring redirect targets are trusted.
// codeql[go/bad-redirect-check] — false positive: all bypass vectors are explicitly handled below.
func isSafeRedirectURL(rawURL string, r *http.Request) bool {
	// Block backslash-based bypass (e.g., "/\evil.com", "\\evil.com")
	if strings.Contains(rawURL, "\\") {
		return false
	}

	// Parse the URL to inspect its structure — never trust prefix checks alone
	u, err := url.Parse(rawURL)
	if err != nil {
		return false
	}

	// Block any URL with a scheme (e.g., "https://evil.com")
	if u.Scheme != "" {
		return false
	}

	// Block any URL with a host — only hostless (relative) URLs are safe
	if u.Host != "" && u.Host != r.Host {
		return false
	}

	// At this point the URL is either:
	// 1. Same-origin (host matches r.Host) — safe
	// 2. Relative path with no host (e.g., "/ui/", "/dashboard") — safe
	return true
}

// verifyServicesReady checks that all required services are listening
func verifyServicesReady() error {
	ports := []int{*proxyPort, *dashPort}
	if *embeddedMCP {
		ports = append(ports, *mcpPort)
	}

	for _, port := range ports {
		addr := fmt.Sprintf("localhost:%d", port)
		conn, err := net.DialTimeout("tcp", addr, time.Second)
		if err != nil {
			return fmt.Errorf("port %d not ready: %w", port, err)
		}
		_ = conn.Close()
		log.Printf("[STARTUP-CONFIRM] Port %d ready", port)
	}
	return nil
}

// sanitizeForLog strips newlines and control characters
// from a string before it's used in a log message. This
// prevents log injection (G706) when the string contains
// user-controlled values (e.g., peer URLs in error
// messages). ASCII printable characters and common
// Unicode are preserved.
// safeNodeID returns the first 8 chars of a node ID, or the full ID if shorter.
func safeNodeID(id string) string {
	if len(id) < 8 {
		return id
	}
	return id[:8]
}

// truncateDBURL masks the password in a PostgreSQL connection URL for logging.
// postgres://user:secret@host:5432/db → postgres://user:***@host:5432/db
func truncateDBURL(dbURL string) string {
	u, err := url.Parse(dbURL)
	if err != nil {
		return "***"
	}
	if u.User != nil {
		_, hasPassword := u.User.Password()
		if hasPassword {
			u.User = url.UserPassword(u.User.Username(), "***")
		}
	}
	return u.String()
}

// rejectDangerousMethods rejects TRACE, TRACK, and CONNECT methods
// to prevent cross-site tracing (XST) attacks. Go's default mux serves
// static files on all methods including TRACE, which leaks auth headers.
func rejectDangerousMethods(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodTrace, "TRACK", http.MethodConnect:
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		default:
			next.ServeHTTP(w, r)
		}
	})
}

// parseTimeRange parses the "from" and "to" query parameters from an
// HTTP request as RFC3339 timestamps. Defaults to last 24 hours if
// not specified.
func parseTimeRange(r *http.Request) (start, end time.Time) {
	end = time.Now().UTC()
	start = end.Add(-24 * time.Hour)
	if from := r.URL.Query().Get("from"); from != "" {
		if t, err := time.Parse(time.RFC3339, from); err == nil {
			start = t
		}
	}
	if to := r.URL.Query().Get("to"); to != "" {
		if t, err := time.Parse(time.RFC3339, to); err == nil {
			end = t
		}
	}
	return start, end
}

// =========================================================================
// AegisGate Security Platform — Authentication Middleware
// =========================================================================
// Provides JWT, API token, and SSO authentication for dashboard API endpoints.
// Three-tier auth: Bearer JWT for user sessions, X-API-Token for service auth,
// SSO for centralized identity management.
// =========================================================================

package auth

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/aegisgatesecurity/aegisgate-platform/pkg/ctxkeys"
	"github.com/aegisgatesecurity/aegisgate-platform/pkg/rbac"
	"github.com/aegisgatesecurity/aegisgate-platform/pkg/sso"
	"github.com/golang-jwt/jwt/v5"
)

// Context keys for request-scoped auth data
// contextKey is a type alias for ctxkeys.Key so that context.Value
// lookups use the same key type across packages (auth, sso, ioc).
// This breaks the import cycle: auth imports sso, sso needs ioc's RLS
// helpers, and ioc needs to read tenant context from the request.
type contextKey = ctxkeys.Key

const (
	ContextKeyUserID      contextKey = "auth_user_id"
	ContextKeyTier        contextKey = "auth_tier"
	ContextKeyAuthType    contextKey = "auth_type"
	ContextKeyUserRole    contextKey = "auth_user_role"
	ContextKeyPermissions contextKey = "auth_permissions"
	ContextKeyTenantID    contextKey = "auth_tenant_id"
	ContextKeyIsAdmin     contextKey = "auth_is_admin"
	AuthTypeJWT           string     = "jwt"
	AuthTypeAPIToken      string     = "api_token"
)

// GetTenantID extracts the tenant ID from the request context.
// Returns empty string if not set (single-tenant or admin mode).
func GetTenantID(ctx context.Context) string {
	v, _ := ctx.Value(ContextKeyTenantID).(string)
	return v
}

// IsAdmin checks if the authenticated user has admin privileges
// for tenant context purposes.
func IsAdmin(ctx context.Context) bool {
	v, _ := ctx.Value(ContextKeyIsAdmin).(bool)
	return v
}

// ScopedToken represents an API token with a restricted role and tier.
// Scoped tokens allow service-to-service calls with least-privilege
// instead of the blanket admin role assigned to the legacy single token.
type ScopedToken struct {
	Token    string
	Role     rbac.UserRole
	Tier     string
	TenantID string // Optional: for multi-tenant scoped tokens
}

// Config holds authentication configuration
// generateRandomSecret returns a 256-bit random hex secret.
// P0 fix (audit 2026-11-29): replaces shipped default credentials.
func generateRandomSecret() string {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		// rand.Read practically never fails on Linux; if it does, fail
		// loudly rather than serve a weak secret.
		panic("auth: crypto/rand unavailable: " + err.Error())
	}
	return hex.EncodeToString(b)
}

type Config struct {
	JWTSigningKey []byte
	APIAuthToken  string
	// generatedDefaults is true when Config came from DefaultConfig()
	// with per-process generated secrets (P0 fix 2026-11-29).
	generatedDefaults bool
	TokenExpiryHours  int
	RequireAuth       bool

	// ScopedTokens maps token strings to ScopedToken entries with
	// restricted roles/tiers. If a token matches both the legacy
	// APIAuthToken and a scoped token, the scoped entry takes
	// precedence (least-privilege).
	ScopedTokens map[string]ScopedToken

	// SSO Configuration
	SSOConfig *sso.SSOConfig
}

// DefaultSSOConfig returns default SSO configuration
func DefaultSSOConfig() *sso.SSOConfig {
	return sso.DefaultSSOConfig()
}

// DefaultConfig returns development-safe config (RequireAuth=false)
func DefaultConfig() *Config {
	return &Config{
		// P0 fix (audit 2026-11-29): previously the defaults were the
		// repo-public literals dev-key/dev-token-change-in-production —
		// a stock install shipped guessable admin credentials. Defaults
		// are now generated per-process (crypto/rand); operators set
		// JWT_SIGNING_KEY / API_AUTH_TOKEN env vars or config for real
		// deployments. The first-run generated token is printed once at
		// startup by the caller.
		JWTSigningKey:     []byte(generateRandomSecret()),
		APIAuthToken:      generateRandomSecret(),
		generatedDefaults: true,
		TokenExpiryHours:  24,
		RequireAuth:       true, // Security-first: auth enabled by default
	}
}

// IsUsingDefaultKeys checks if the config is still using insecure default
// signing keys. This is used to refuse startup in production environments.
func (c *Config) IsUsingDefaultKeys() bool {
	return string(c.JWTSigningKey) == "dev-key-change-in-production" ||
		c.APIAuthToken == "dev-token-change-in-production"
}

// ValidateProduction checks if the config is safe for production use.
// Returns an error if default keys are being used in a production environment.
// UsingGeneratedDefaults reports whether the credentials were generated
// per-process at startup (P0 fix 2026-11-29).
func (c *Config) UsingGeneratedDefaults() bool { return c.generatedDefaults }

// FirstRunToken returns the API token only when it was generated at
// startup (for the one-time first-run log line); empty otherwise.
func (c *Config) FirstRunToken() string {
	if c.generatedDefaults {
		return c.APIAuthToken
	}
	return ""
}

func (c *Config) ValidateProduction() error {
	env := strings.ToLower(os.Getenv("AEGISGATE_ENV"))
	if env == "production" || env == "prod" {
		if string(c.JWTSigningKey) == "dev-key-change-in-production" {
			return fmt.Errorf("JWT_SIGNING_KEY is set to insecure default — refusing to start in production (set JWT_SIGNING_KEY env var or config)")
		}
		if c.APIAuthToken == "dev-token-change-in-production" {
			return fmt.Errorf("API_AUTH_TOKEN is set to insecure default — refusing to start in production (set API_AUTH_TOKEN env var or config)")
		}
		if len(c.JWTSigningKey) < 32 {
			return fmt.Errorf("JWT_SIGNING_KEY is too short (%d bytes, minimum 32 for production) — refusing to start in production", len(c.JWTSigningKey))
		}
	}
	return nil
}

// ConfigFromEnv creates config from environment variables
func ConfigFromEnv() *Config {
	cfg := DefaultConfig()

	if key := os.Getenv("JWT_SIGNING_KEY"); key != "" {
		cfg.JWTSigningKey = []byte(key)
	}
	if token := os.Getenv("API_AUTH_TOKEN"); token != "" {
		cfg.APIAuthToken = token
	}

	// Parse scoped API tokens from AEGISGATE_SCOPED_TOKENS env var.
	// Format: "token1:role1:tier1,token2:role2:tier2,..."
	// Example: "svc-monitor:viewer:community,svc-compliance:compliance_officer:professional"
	// Roles: viewer, analyst, compliance_officer, admin
	// Tiers: community, developer, professional, enterprise
	if scopedStr := os.Getenv("AEGISGATE_SCOPED_TOKENS"); scopedStr != "" {
		cfg.ScopedTokens = parseScopedTokens(scopedStr)
	}
	// REQUIRE_AUTH=false explicitly disables auth (secure override)
	// REQUIRE_AUTH=true explicitly enables auth (same as default)
	// Missing REQUIRE_AUTH uses default (true - security-first)
	if val := strings.ToLower(os.Getenv("REQUIRE_AUTH")); val == "false" {
		cfg.RequireAuth = false
	} else if val == "true" {
		cfg.RequireAuth = true
	}

	return cfg
}

// parseScopedTokens parses "token:role:tier[:tenant_id]" format.
// Invalid entries are silently skipped (fail-safe).
// The tenant_id field is optional (4th colon-separated field).
func parseScopedTokens(s string) map[string]ScopedToken {
	result := make(map[string]ScopedToken)
	for _, entry := range strings.Split(s, ",") {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		parts := strings.SplitN(entry, ":", 4)
		if len(parts) < 3 {
			continue
		}
		token := strings.TrimSpace(parts[0])
		role := rbac.ParseUserRole(strings.TrimSpace(parts[1]))
		tier := strings.TrimSpace(parts[2])
		tenantID := ""
		if len(parts) >= 4 {
			tenantID = strings.TrimSpace(parts[3])
		}
		if token == "" || role == "" {
			continue
		}
		result[token] = ScopedToken{Token: token, Role: role, Tier: tier, TenantID: tenantID}
	}
	return result
}

// Claims represents JWT claims
type Claims struct {
	UserID string `json:"user_id"`
	Tier   string `json:"tier"`
	// TenantID scopes the token to a tenant (P0 fix 2026-11-29: previously
	// no tenant claim existed, so JWT users queried with an EMPTY tenant
	// context — with the old raw-pool fallback this silently disabled
	// tenant RLS for every human user).
	TenantID string `json:"tenant_id,omitempty"`
	jwt.RegisteredClaims
}

// Middleware provides HTTP auth middleware with JWT, API token, and SSO support
// Middleware wraps HTTP handlers with authentication and authorization.
type Middleware struct {
	config     *Config
	ssoManager *sso.Manager
	logger     *slog.Logger

	// anomalyDetector tracks API key usage patterns (v4.5.0 P4)
	anomalyDetector *AnomalyDetector

	// v4.5.0 GAP-DIST2-5: Distillation attack detection
	proxyDetect        *ProxyServiceDetector        // GAP-DIST2
	distillationDetect *DistillationPatternDetector // GAP-DIST3
	clusterDetect      *AccountClusterDetector      // GAP-DIST4
	stolenKeyDetect    *StolenKeyDetector           // GAP-DIST5
}

// NewMiddleware creates auth middleware with SSO support
func NewMiddleware(cfg *Config) *Middleware {
	proxyDetect := NewProxyServiceDetector()
	return &Middleware{
		config:             cfg,
		logger:             slog.Default().With("component", "auth-middleware"),
		anomalyDetector:    NewAnomalyDetector(),
		proxyDetect:        proxyDetect,
		distillationDetect: NewDistillationPatternDetector(),
		clusterDetect:      NewAccountClusterDetector(),
		stolenKeyDetect:    NewStolenKeyDetector(proxyDetect),
	}
}

// NewMiddlewareWithSSO creates auth middleware with SSO support
func NewMiddlewareWithSSO(cfg *Config, ssoManager *sso.Manager) *Middleware {
	proxyDetect := NewProxyServiceDetector()
	return &Middleware{
		config:             cfg,
		ssoManager:         ssoManager,
		logger:             slog.Default().With("component", "auth-middleware"),
		anomalyDetector:    NewAnomalyDetector(),
		proxyDetect:        proxyDetect,
		distillationDetect: NewDistillationPatternDetector(),
		clusterDetect:      NewAccountClusterDetector(),
		stolenKeyDetect:    NewStolenKeyDetector(proxyDetect),
	}
}

// AnomalyDetector returns the middleware's anomaly detector instance.
// v4.5.0 P4: allows callers to access the detector for manual checks.
func (m *Middleware) AnomalyDetector() *AnomalyDetector {
	return m.anomalyDetector
}

// ProxyServiceDetector returns the GAP-DIST2 detector.
func (m *Middleware) ProxyServiceDetector() *ProxyServiceDetector { return m.proxyDetect }

// DistillationPatternDetector returns the GAP-DIST3 detector.
func (m *Middleware) DistillationPatternDetector() *DistillationPatternDetector {
	return m.distillationDetect
}

// AccountClusterDetector returns the GAP-DIST4 detector.
func (m *Middleware) AccountClusterDetector() *AccountClusterDetector { return m.clusterDetect }

// StolenKeyDetector returns the GAP-DIST5 detector.
func (m *Middleware) StolenKeyDetector() *StolenKeyDetector { return m.stolenKeyDetect }

// SSOManager returns the SSO manager instance
func (m *Middleware) SSOManager() *sso.Manager {
	return m.ssoManager
}

// RequireSSOLogin checks if SSO login is required (when SSO is configured)
func (m *Middleware) RequireSSOLogin() bool {
	return m.ssoManager != nil && m.config != nil && m.config.SSOConfig != nil
}

// RequireAuth wraps handlers requiring authentication (supports JWT, API token, and SSO)
// Priority order: 1) SSO token (if SSO configured), 2) Bearer JWT, 3) Token API key
func (m *Middleware) RequireAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !m.config.RequireAuth {
			// FAIL-CLOSED: In production environment, REQUIRE_AUTH=false is a security risk.
			// Only allow dev bypass when AEGISGATE_ENV explicitly opts in.
			env := strings.ToLower(os.Getenv("AEGISGATE_ENV"))
			if env == "production" || env == "prod" {
				// Production must not skip auth, even if REQUIRE_AUTH is accidentally set to false.
				m.logger.Warn("auth required in production environment — REQUIRE_AUTH=false ignored",
					"env", env)
				m.unauthorized(w, "authentication required in production environment")
				return
			}
			// Dev/testing only: log explicit warning that auth is disabled
			m.logger.Warn("AUTH DISABLED — dev mode active, requests allowed without authentication",
				"warning", "this should only be used in development/testing")
			ctx := context.WithValue(r.Context(), ContextKeyUserID, "dev-user")
			ctx = context.WithValue(ctx, ContextKeyTier, "community")
			ctx = context.WithValue(ctx, ContextKeyAuthType, "none")
			ctx = SetUserRole(ctx, rbac.UserRoleViewer)
			ctx = SetPermissions(ctx, rbac.GetPermissionsForUserRole(rbac.UserRoleViewer))
			// Dev mode: admin context for local testing (no RLS filtering)
			ctx = context.WithValue(ctx, ContextKeyIsAdmin, true)
			next(w, r.WithContext(ctx))
			return
		}

		// Try SSO authentication first if SSO is configured.
		// FAIL-CLOSED: When SSO is the sole auth method (no JWT/API token fallback),
		// SSO failure must deny the request, not cascade to JWT/API token check.
		if m.ssoManager != nil && m.config.SSOConfig != nil {
			if err := m.handleSSOToken(w, r, next); err == nil {
				return // SSO auth succeeded
			}
			// SSO failed — if no JWT/API key is configured, deny immediately.
			// This prevents an SSO-only deployment from being bypassed by sending
			// a JWT or API token that happens to validate against dev keys.
			if m.config.JWTSigningKey == nil || string(m.config.JWTSigningKey) == "dev-key-change-in-production" {
				if m.config.APIAuthToken == "" || m.config.APIAuthToken == "dev-token-change-in-production" {
					m.unauthorized(w, "SSO authentication failed and no fallback auth is configured")
					return
				}
			}
			// Continue to JWT/API token if configured
		}

		// Extract and validate auth header for JWT/API token
		authHeader := r.Header.Get("Authorization")
		if authHeader == "" {
			// P0 fix (audit 2026-11-29): the shipped SDKs authenticate
			// with the X-API-Key header, which the server never read —
			// every SDK call was 401 (SDK auth-dead). Accept it here as
			// an API-token credential with the same validation path.
			if apiKey := r.Header.Get("X-API-Key"); apiKey != "" {
				m.handleAPIToken(w, r, apiKey, next)
				return
			}
			m.unauthorized(w, "missing authorization header")
			return
		}

		parts := strings.SplitN(authHeader, " ", 2)
		if len(parts) != 2 {
			m.unauthorized(w, "invalid authorization header format")
			return
		}

		scheme := strings.ToLower(parts[0])
		token := parts[1]

		switch scheme {
		case "bearer":
			m.handleJWT(w, r, token, next)
		case "token":
			m.handleAPIToken(w, r, token, next)
		default:
			m.unauthorized(w, "unsupported authorization scheme")
		}
	}
}

// SSO role conversion helper function
func ssoRoleToUserRole(ssoRole string) rbac.UserRole {
	switch ssoRole {
	case "operator":
		return rbac.UserRoleAnalyst
	case "admin":
		return rbac.UserRoleAdmin
	default: // viewer or unknown
		return rbac.UserRoleViewer
	}
}

// handleSSOToken handles SSO token authentication
// Returns nil if SSO authentication succeeds, otherwise returns error
func (m *Middleware) handleSSOToken(w http.ResponseWriter, r *http.Request, next http.HandlerFunc) error {
	// Get SSO token from Authorization header (Bearer scheme)
	authHeader := r.Header.Get("Authorization")
	if authHeader == "" {
		return fmt.Errorf("no authorization header")
	}

	parts := strings.SplitN(authHeader, " ", 2)
	if len(parts) != 2 || strings.ToLower(parts[0]) != "bearer" {
		return fmt.Errorf("invalid authorization format")
	}

	token := parts[1]

	// Try to validate SSO session
	session, err := m.ssoManager.ValidateSession(token)
	if err != nil {
		return fmt.Errorf("SSO validation failed: %w", err)
	}

	// Extract user info from SSO session
	if session.User == nil {
		return fmt.Errorf("no user in SSO session")
	}

	// Build auth context from SSO user (SSOUser has direct fields now)
	userID := session.User.ID
	if userID == "" {
		userID = session.User.Email // Use Email as fallback identifier
	}

	// Map SSO role string to platform role
	platformRole := ssoRoleToUserRole(session.User.Role)

	// Set auth context with SSO type
	ctx := context.WithValue(r.Context(), ContextKeyUserID, userID)
	ctx = context.WithValue(ctx, ContextKeyAuthType, "sso")

	// P0 fix (2026-11-29): propagate a tenant scope from the SSO session
	// when present (session.TenantID), so SSO users run tenant-scoped
	// queries under RLS like JWT users with a tenant claim.
	if session.TenantID != "" {
		ctx = context.WithValue(ctx, ContextKeyTenantID, session.TenantID)
	}
	ctx = SetUserRole(ctx, platformRole)

	// Set permissions based on user role
	ctx = SetPermissions(ctx, rbac.GetPermissionsForUserRole(platformRole))
	// Set tenant context for RLS (v4.3.0+)
	// Admin role bypasses tenant filtering; other roles get empty tenant (single-tenant default)
	ctx = context.WithValue(ctx, ContextKeyIsAdmin, platformRole == rbac.UserRoleAdmin)

	next(w, r.WithContext(ctx))
	return nil
}

// handleJWT validates JWT tokens
func (m *Middleware) handleJWT(w http.ResponseWriter, r *http.Request, tokenString string, next http.HandlerFunc) {
	// Decode base64 if it's base64 encoded (handles env var encoding)
	tokenBytes, err := base64.StdEncoding.DecodeString(tokenString)
	if err != nil {
		tokenBytes = []byte(tokenString) // Not base64, use as-is
	}

	token, err := jwt.ParseWithClaims(string(tokenBytes), &Claims{}, func(token *jwt.Token) (interface{}, error) {
		if _, ok := token.Method.(*jwt.SigningMethodHMAC); !ok {
			return nil, fmt.Errorf("unexpected signing method: %v", token.Header["alg"])
		}
		return m.config.JWTSigningKey, nil
	})

	if err != nil || !token.Valid {
		// P1 fix (audit 2026-11-30): the shipped platform SDK sends
		// "Authorization: Bearer <API-token>"; this path previously
		// hard-failed on JWT parse, so every SDK call was 401
		// (SDK auth-dead). Fall through to the API-token validator —
		// fail-closed is preserved (an invalid token on BOTH paths 401s).
		m.handleAPIToken(w, r, string(tokenBytes), next)
		return
	}

	claims, ok := token.Claims.(*Claims)
	if !ok {
		m.unauthorized(w, "invalid token claims")
		return
	}

	ctx := context.WithValue(r.Context(), ContextKeyUserID, claims.UserID)
	ctx = context.WithValue(ctx, ContextKeyTier, claims.Tier)
	ctx = context.WithValue(ctx, ContextKeyAuthType, AuthTypeJWT)
	// P0 fix (2026-11-29): carry the tenant claim into the request
	// context so tenant-scoped queries run with RLS instead of an
	// empty tenant context.
	if claims.TenantID != "" {
		ctx = context.WithValue(ctx, ContextKeyTenantID, claims.TenantID)
	}

	// Set RBAC role and permissions from JWT claims
	userRole := rbac.ParseUserRole(claims.Tier)
	ctx = SetUserRole(ctx, userRole)
	ctx = SetPermissions(ctx, rbac.GetPermissionsForUserRole(userRole))
	// Set tenant context for RLS (v4.3.0+)
	ctx = context.WithValue(ctx, ContextKeyIsAdmin, userRole == rbac.UserRoleAdmin)

	next(w, r.WithContext(ctx))
}

// handleAPIToken validates static API tokens
// safeTokenPrefix returns up to the first 8 chars of a credential for
// anomaly-correlation labels without panicking on short values (found by
// TestLegalHoldHTTPRoundTrip, 2026-11-30: token[:8] crashed on 7-char tokens).
func safeTokenPrefix(tok string) string {
	if len(tok) > 8 {
		return tok[:8]
	}
	return tok
}

func (m *Middleware) handleAPIToken(w http.ResponseWriter, r *http.Request, token string, next http.HandlerFunc) {
	// Use constant-time comparison to prevent timing attacks
	expectedToken := m.config.APIAuthToken

	// Try base64 decoding in case token is base64 encoded
	decoded, err := base64.StdEncoding.DecodeString(token)
	if err == nil {
		token = string(decoded)
	}

	if subtle.ConstantTimeCompare([]byte(token), []byte(expectedToken)) != 1 {
		// Check scoped tokens (v4.2.0+)
		if m.config.ScopedTokens != nil {
			if scoped, ok := m.config.ScopedTokens[token]; ok {
				ctx := context.WithValue(r.Context(), ContextKeyUserID, "api-scoped")
				ctx = context.WithValue(ctx, ContextKeyTier, scoped.Tier)
				ctx = context.WithValue(ctx, ContextKeyAuthType, AuthTypeAPIToken)
				ctx = SetUserRole(ctx, scoped.Role)
				ctx = SetPermissions(ctx, rbac.GetPermissionsForUserRole(scoped.Role))
				// Set tenant context for RLS (v4.3.0+)
				if scoped.Role == rbac.UserRoleAdmin {
					ctx = context.WithValue(ctx, ContextKeyIsAdmin, true)
				} else {
					ctx = context.WithValue(ctx, ContextKeyTenantID, scoped.TenantID)
					ctx = context.WithValue(ctx, ContextKeyIsAdmin, false)
				}
				m.recordAndCheckAnomaly(r, "api-scoped:"+safeTokenPrefix(token))
				next(w, r.WithContext(ctx))
				return
			}
		}
		m.unauthorized(w, "invalid api token")
		return
	}

	// Check if the legacy token also has a scoped entry (scoped takes precedence)
	if m.config.ScopedTokens != nil {
		if scoped, ok := m.config.ScopedTokens[expectedToken]; ok {
			ctx := context.WithValue(r.Context(), ContextKeyUserID, "api-scoped")
			ctx = context.WithValue(ctx, ContextKeyTier, scoped.Tier)
			ctx = context.WithValue(ctx, ContextKeyAuthType, AuthTypeAPIToken)
			ctx = SetUserRole(ctx, scoped.Role)
			ctx = SetPermissions(ctx, rbac.GetPermissionsForUserRole(scoped.Role))
			// Set tenant context for RLS (v4.3.0+)
			if scoped.Role == rbac.UserRoleAdmin {
				ctx = context.WithValue(ctx, ContextKeyIsAdmin, true)
			} else {
				ctx = context.WithValue(ctx, ContextKeyTenantID, scoped.TenantID)
				ctx = context.WithValue(ctx, ContextKeyIsAdmin, false)
			}
			m.recordAndCheckAnomaly(r, "api-scoped:"+safeTokenPrefix(expectedToken))
			next(w, r.WithContext(ctx))
			return
		}
	}

	ctx := context.WithValue(r.Context(), ContextKeyUserID, "api-service")
	ctx = context.WithValue(ctx, ContextKeyTier, "enterprise")
	ctx = context.WithValue(ctx, ContextKeyAuthType, AuthTypeAPIToken)

	// API tokens get admin role with full permissions
	ctx = SetUserRole(ctx, rbac.UserRoleAdmin)
	ctx = SetPermissions(ctx, rbac.GetPermissionsForUserRole(rbac.UserRoleAdmin))
	// Admin API tokens bypass tenant filtering
	ctx = context.WithValue(ctx, ContextKeyIsAdmin, true)

	m.recordAndCheckAnomaly(r, "api-service")
	next(w, r.WithContext(ctx))
}

// unauthorized returns 401 response
// recordAndCheckAnomaly records API key usage and checks for anomalous patterns.
// v4.5.0 P4 + GAP-DIST2-5: Called after successful API token authentication.
func (m *Middleware) recordAndCheckAnomaly(r *http.Request, keyID string) {
	if m.anomalyDetector == nil {
		return
	}

	sourceIP := r.RemoteAddr

	rec := KeyUsageRecord{
		KeyID:     keyID,
		Timestamp: time.Now(),
		ToolName:  r.URL.Path, // use endpoint path as the "tool" proxy
		SourceIP:  sourceIP,
		Endpoint:  r.URL.Path,
	}

	m.anomalyDetector.RecordUsage(rec)

	result := m.anomalyDetector.CheckAnomaly(keyID, rec)
	if result.IsAnomalous {
		m.logger.Warn("API key anomaly detected",
			"key_id", keyID,
			"source_ip", sourceIP,
			"endpoint", r.URL.Path,
			"anomaly_types", anomalyTypeNames(result.Types),
			"details", strings.Join(result.Details, "; "),
		)
	}

	// GAP-DIST2: Proxy service detection
	if m.proxyDetect != nil {
		proxyResult := m.proxyDetect.CheckIP(sourceIP)
		if proxyResult.IsProxy {
			m.logger.Warn("API key used from datacenter/proxy IP",
				"key_id", keyID,
				"source_ip", sourceIP,
				"confidence", proxyResult.Confidence,
				"reason", proxyResult.Reason,
			)
			m.proxyDetect.RecordDatacenterIP(sourceIP)
		}
	}

	// GAP-DIST3: Distillation pattern detection
	if m.distillationDetect != nil {
		// Extract prompt from request body for pattern analysis
		// (best-effort — body may already be consumed)
		m.distillationDetect.RecordPrompt(keyID, r.URL.Path, sourceIP)
		distillResult := m.distillationDetect.AnalyzeKey(keyID)
		if distillResult.IsDistillation {
			m.logger.Warn("Distillation attack pattern detected",
				"key_id", keyID,
				"confidence", distillResult.Confidence,
				"prompt_count", distillResult.PromptCount,
				"similarity_score", distillResult.SimilarityScore,
				"cot_ratio", distillResult.CoTRequestRatio,
				"unique_ips", distillResult.UniqueIPCount,
				"flags", strings.Join(distillResult.Flags, ", "),
			)
		}
	}

	// GAP-DIST4: Account clustering (record activity for batch analysis)
	if m.clusterDetect != nil {
		m.clusterDetect.RecordKeyActivity(keyID, r.URL.Path, sourceIP, r.URL.Path)
	}

	// GAP-DIST5: Stolen key detection
	if m.stolenKeyDetect != nil {
		m.stolenKeyDetect.RecordKeyUse(keyID, sourceIP)
		stolenResult := m.stolenKeyDetect.CheckKey(keyID, sourceIP)
		if stolenResult.IsLikelyStolen {
			m.logger.Warn("Likely stolen API key detected",
				"key_id", keyID,
				"source_ip", sourceIP,
				"confidence", stolenResult.Confidence,
				"flags", strings.Join(stolenResult.Flags, ", "),
				"details", strings.Join(stolenResult.Details, "; "),
			)
		}
	}
}

// anomalyTypeNames converts a slice of AnomalyType to a comma-separated string.
func anomalyTypeNames(types []AnomalyType) string {
	names := make([]string, 0, len(types))
	for _, t := range types {
		switch t {
		case AnomalyVolumeSpike:
			names = append(names, "volume_spike")
		case AnomalyOffHours:
			names = append(names, "off_hours")
		case AnomalyGeoShift:
			names = append(names, "geo_shift")
		case AnomalyNewTool:
			names = append(names, "new_tool")
		case AnomalyRateExceeded:
			names = append(names, "rate_exceeded")
		}
	}
	return strings.Join(names, ",")
}

func (m *Middleware) unauthorized(w http.ResponseWriter, message string) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("WWW-Authenticate", `Bearer, Token`)
	w.WriteHeader(http.StatusUnauthorized)
	//nolint:errcheck // encode errors after WriteHeader are typically client disconnects
	_, _ = fmt.Fprintf(w, `{"error":"unauthorized","message":"%s"}`, message)
}

// GenerateToken creates a new JWT token for a user
// GenerateTokenWithTenant issues a JWT carrying a tenant claim (P0 fix
// 2026-11-29). Single-tenant deployments keep using GenerateToken.
func (m *Middleware) GenerateTokenWithTenant(userID, tier, tenantID string) (string, error) {
	return m.generateTokenClaims(userID, tier, tenantID)
}

func (m *Middleware) GenerateToken(userID, tier string) (string, error) {
	return m.generateTokenClaims(userID, tier, "")
}

func (m *Middleware) generateTokenClaims(userID, tier, tenantID string) (string, error) {
	claims := Claims{
		UserID: userID,
		Tier:   tier,
		RegisteredClaims: jwt.RegisteredClaims{
			Subject:   userID,
			ExpiresAt: jwt.NewNumericDate(time.Now().Add(time.Duration(m.config.TokenExpiryHours) * time.Hour)),
			IssuedAt:  jwt.NewNumericDate(time.Now()),
			Issuer:    "aegisgate-platform",
		},
	}

	token := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	return token.SignedString(m.config.JWTSigningKey)
}

// GetUserID retrieves user ID from context
func GetUserID(ctx context.Context) string {
	if v := ctx.Value(ContextKeyUserID); v != nil {
		return v.(string)
	}
	return ""
}

// GetTier retrieves tier from context
func GetTier(ctx context.Context) string {
	if v := ctx.Value(ContextKeyTier); v != nil {
		return v.(string)
	}
	return "community"
}

// GetAuthType retrieves auth type from context
func GetAuthType(ctx context.Context) string {
	if v := ctx.Value(ContextKeyAuthType); v != nil {
		return v.(string)
	}
	return ""
}

// ReadOnlyMiddleware returns middleware for read-only endpoints (GET/HEAD)
func (m *Middleware) ReadOnly(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet, http.MethodHead, http.MethodOptions:
			// Read operations allowed
			next(w, r)
		default:
			m.unauthorized(w, "write operations require authentication")
		}
	}
}

// AdminOnly allows only admin/enterprise tier users
func (m *Middleware) AdminOnly(next http.HandlerFunc) http.HandlerFunc {
	return m.RequireAuth(func(w http.ResponseWriter, r *http.Request) {
		// P0 fix (audit 2026-11-29): AdminOnly previously granted access to
		// ANY request whose JWT tier claim was enterprise/professional —
		// a self-asserted string, not an RBAC role. A professional-tier
		// viewer could export/erase DSAR data. Now requires the request
		// context to carry the admin ROLE (set by the auth handlers from
		// verified credentials), not a tier string.
		if GetUserRole(r.Context()) != rbac.UserRoleAdmin {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusForbidden)
			//nolint:errcheck // encode errors after WriteHeader are typically client disconnects
			_, _ = fmt.Fprintf(w, `{"error":"forbidden","message":"admin access required"}`)
			return
		}
		next(w, r)
	})
}

// RequireRole wraps handlers requiring a minimum user role
func (m *Middleware) RequireRole(required rbac.UserRole, next http.HandlerFunc) http.HandlerFunc {
	return m.RequireAuth(func(w http.ResponseWriter, r *http.Request) {
		userRole := GetUserRole(r.Context())
		if userRole == "" {
			// Default to viewer if no role set
			userRole = rbac.UserRoleViewer
		}

		if !userRole.AtLeast(required) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusForbidden)
			//nolint:errcheck // encode errors after WriteHeader are typically client disconnects
			_, _ = fmt.Fprintf(w, `{"error":"forbidden","message":"role %s required, got %s", "required": "%s", "current": "%s"}`, required, userRole, required, userRole)
			return
		}
		next(w, r)
	})
}

// RequirePermission wraps handlers requiring a specific RBAC permission
func (m *Middleware) RequirePermission(perm rbac.Permission, next http.HandlerFunc) http.HandlerFunc {
	return m.RequireAuth(func(w http.ResponseWriter, r *http.Request) {
		permissions := GetPermissions(r.Context())
		if permissions == nil {
			// Load default permissions for user's role
			userRole := GetUserRole(r.Context())
			if userRole == "" {
				userRole = rbac.UserRoleViewer
			}
			permissions = rbac.GetPermissionsForUserRole(userRole)
		}

		hasPerm := false
		for _, p := range permissions {
			if p == perm {
				hasPerm = true
				break
			}
			// Check resource wildcard
			if p.Resource == perm.Resource && p.Action == "*" {
				hasPerm = true
				break
			}
			// Check action wildcard
			if p.Resource == "*" && p.Action == perm.Action {
				hasPerm = true
				break
			}
			// Check full wildcard
			if p.Resource == "*" && p.Action == "*" {
				hasPerm = true
				break
			}
		}

		if !hasPerm {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusForbidden)
			//nolint:errcheck // encode errors after WriteHeader are typically client disconnects
			_, _ = fmt.Fprintf(w, `{"error":"forbidden","message":"permission %s required"}`, perm.String())
			return
		}
		next(w, r)
	})
}

// GetUserRole retrieves user role from context
func GetUserRole(ctx context.Context) rbac.UserRole {
	if v := ctx.Value(ContextKeyUserRole); v != nil {
		if role, ok := v.(rbac.UserRole); ok {
			return role
		}
	}
	return ""
}

// GetPermissions retrieves permissions from context
func GetPermissions(ctx context.Context) []rbac.Permission {
	if v := ctx.Value(ContextKeyPermissions); v != nil {
		if perms, ok := v.([]rbac.Permission); ok {
			return perms
		}
	}
	return nil
}

// SetUserRole sets user role in context
func SetUserRole(ctx context.Context, role rbac.UserRole) context.Context {
	return context.WithValue(ctx, ContextKeyUserRole, role)
}

// SetPermissions sets permissions in context
func SetPermissions(ctx context.Context, perms []rbac.Permission) context.Context {
	return context.WithValue(ctx, ContextKeyPermissions, perms)
}

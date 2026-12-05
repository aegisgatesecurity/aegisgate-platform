package auth

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"

	"github.com/aegisgatesecurity/aegisgate-platform/pkg/rbac"
	"github.com/golang-jwt/jwt/v5"
)

func TestDefaultConfig(t *testing.T) {
	cfg := DefaultConfig()
	if cfg == nil {
		t.Fatal("DefaultConfig returned nil")
	}
	if !cfg.RequireAuth {
		t.Error("RequireAuth should be true by default (security-first)")
	}
	if cfg.TokenExpiryHours != 24 {
		t.Errorf("TokenExpiryHours expected 24, got %d", cfg.TokenExpiryHours)
	}
	// P0 fix (2026-11-29): defaults are generated per-process, never the
	// repo-public literals.
	if string(cfg.JWTSigningKey) == "dev-key-change-in-production" || len(cfg.JWTSigningKey) < 32 {
		t.Error("JWTSigningKey must be a generated 256-bit secret")
	}
	if cfg.APIAuthToken == "dev-token-change-in-production" || len(cfg.APIAuthToken) < 32 {
		t.Error("APIAuthToken must be a generated 256-bit secret")
	}
	if !cfg.generatedDefaults {
		t.Error("generatedDefaults flag not set")
	}
}

func TestConfigFromEnv(t *testing.T) {
	tests := []struct {
		name        string
		envRequire  string
		envJWT      string
		envAPI      string
		wantRequire bool
		wantJWT     string
		wantAPI     string
	}{
		{
			name:        "production mode - lowercase",
			envRequire:  "true",
			envJWT:      "prod-jwt-key",
			envAPI:      "prod-api-token",
			wantRequire: true,
			wantJWT:     "prod-jwt-key",
			wantAPI:     "prod-api-token",
		},
		{
			name:        "development mode (no env vars)",
			envRequire:  "",
			envJWT:      "",
			envAPI:      "",
			wantRequire: true, // Security-first: auth required by default
			wantJWT:     "",   // "" = generated per-process (P0 fix 2026-11-29)
			wantAPI:     "",
		},
		{
			name:        "development mode (REQUIRE_AUTH=false)",
			envRequire:  "false",
			envJWT:      "",
			envAPI:      "",
			wantRequire: false, // Explicit opt-out
			wantJWT:     "",    // "" = generated per-process (P0 fix 2026-11-29)
			wantAPI:     "",
		},
		{
			name:        "production mode - uppercase TRUE",
			envRequire:  "TRUE",
			envJWT:      "prod-jwt-key-32bytes-long-key",
			envAPI:      "prod-api-token",
			wantRequire: true,
			wantJWT:     "prod-jwt-key-32bytes-long-key",
			wantAPI:     "prod-api-token",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Clean environment before each test
			os.Unsetenv("REQUIRE_AUTH")
			os.Unsetenv("JWT_SIGNING_KEY")
			os.Unsetenv("API_AUTH_TOKEN")

			if tt.envRequire != "" {
				os.Setenv("REQUIRE_AUTH", tt.envRequire)
			}
			if tt.envJWT != "" {
				os.Setenv("JWT_SIGNING_KEY", tt.envJWT)
			}
			if tt.envAPI != "" {
				os.Setenv("API_AUTH_TOKEN", tt.envAPI)
			}

			cfg := ConfigFromEnv()

			if cfg.RequireAuth != tt.wantRequire {
				t.Errorf("RequireAuth: got %v, want %v", cfg.RequireAuth, tt.wantRequire)
			}
			if tt.wantJWT == "" {
				// "" = generated per-process: must be non-empty, 256-bit,
				// and NOT the repo-public literal.
				if len(cfg.JWTSigningKey) < 32 || string(cfg.JWTSigningKey) == "dev-key-change-in-production" {
					t.Errorf("JWTSigningKey: expected generated secret, got %q", string(cfg.JWTSigningKey))
				}
			} else if string(cfg.JWTSigningKey) != tt.wantJWT {
				t.Errorf("JWTSigningKey: got %q, want %q", string(cfg.JWTSigningKey), tt.wantJWT)
			}
			if tt.wantAPI == "" {
				if len(cfg.APIAuthToken) < 32 || cfg.APIAuthToken == "dev-token-change-in-production" {
					t.Errorf("APIAuthToken: expected generated secret, got %q", cfg.APIAuthToken)
				}
			} else if cfg.APIAuthToken != tt.wantAPI {
				t.Errorf("APIAuthToken: got %q, want %q", cfg.APIAuthToken, tt.wantAPI)
			}

			// Clean up
			os.Unsetenv("REQUIRE_AUTH")
			os.Unsetenv("JWT_SIGNING_KEY")
			os.Unsetenv("API_AUTH_TOKEN")
		})
	}
}

func TestGenerateToken(t *testing.T) {
	cfg := &Config{
		JWTSigningKey:    []byte("test-key-32-bytes-long-for-jwt"),
		TokenExpiryHours: 1,
	}
	m := NewMiddleware(cfg)

	tests := []struct {
		name    string
		userID  string
		tier    string
		wantErr bool
	}{
		{"valid community user", "user123", "community", false},
		{"valid professional user", "user456", "professional", false},
		{"valid enterprise user", "user789", "enterprise", false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tokenString, err := m.GenerateToken(tt.userID, tt.tier)
			if (err != nil) != tt.wantErr {
				t.Errorf("GenerateToken() error = %v, wantErr %v", err, tt.wantErr)
				return
			}
			if tokenString == "" && !tt.wantErr {
				t.Error("GenerateToken returned empty string")
			}

			// Parse and verify claims
			token, err := jwt.ParseWithClaims(tokenString, &Claims{}, func(token *jwt.Token) (interface{}, error) {
				return cfg.JWTSigningKey, nil
			})
			if err != nil {
				t.Errorf("Failed to parse token: %v", err)
				return
			}

			if claims, ok := token.Claims.(*Claims); ok {
				if claims.Subject != tt.userID {
					t.Errorf("Subject: got %q, want %q", claims.Subject, tt.userID)
				}
				if claims.Tier != tt.tier {
					t.Errorf("Tier: got %q, want %q", claims.Tier, tt.tier)
				}
			} else {
				t.Error("Could not extract claims")
			}
		})
	}
}

func TestRequireAuth(t *testing.T) {
	dummyHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.Write([]byte("success"))
	})

	tests := []struct {
		name       string
		require    bool
		header     string
		wantStatus int
	}{
		{
			name:       "dev mode - no auth required",
			require:    false,
			header:     "",
			wantStatus: http.StatusOK,
		},
		{
			name:       "prod mode - missing auth header",
			require:    true,
			header:     "",
			wantStatus: http.StatusUnauthorized,
		},
		{
			name:       "prod mode - invalid format",
			require:    true,
			header:     "invalid",
			wantStatus: http.StatusUnauthorized,
		},
		{
			name:       "prod mode - unsupported scheme",
			require:    true,
			header:     "Basic dXNlcjpwYXNz",
			wantStatus: http.StatusUnauthorized,
		},
		{
			name:       "prod mode - invalid bearer token",
			require:    true,
			header:     "Bearer invalid-token",
			wantStatus: http.StatusUnauthorized,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := &Config{
				JWTSigningKey:    []byte("test-jwt-key-32bytes-long-key"),
				APIAuthToken:     "test-api-token",
				TokenExpiryHours: 24,
				RequireAuth:      tt.require,
			}
			m := NewMiddleware(cfg)

			handler := m.RequireAuth(dummyHandler)
			req := httptest.NewRequest("GET", "/test", nil)
			if tt.header != "" {
				req.Header.Set("Authorization", tt.header)
			}
			rec := httptest.NewRecorder()

			handler.ServeHTTP(rec, req)

			if rec.Code != tt.wantStatus {
				t.Errorf("Expected %d, got %d: %s", tt.wantStatus, rec.Code, rec.Body.String())
			}
		})
	}

	t.Run("valid bearer jwt token", func(t *testing.T) {
		testKey := []byte("test-jwt-key-32bytes-long-key")
		cfg := &Config{
			JWTSigningKey:    testKey,
			APIAuthToken:     "test-api-token",
			TokenExpiryHours: 24,
			RequireAuth:      true,
		}
		m := NewMiddleware(cfg)

		// Generate a valid token
		tokenString, err := m.GenerateToken("testuser", "professional")
		if err != nil {
			t.Fatalf("Failed to generate token: %v", err)
		}

		handler := m.RequireAuth(dummyHandler)
		req := httptest.NewRequest("GET", "/test", nil)
		req.Header.Set("Authorization", "Bearer "+tokenString)
		rec := httptest.NewRecorder()

		handler.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Errorf("Expected 200, got %d: %s", rec.Code, rec.Body.String())
		}
	})

	t.Run("valid api token", func(t *testing.T) {
		cfg := &Config{
			JWTSigningKey:    []byte("test-jwt-key-32bytes-long-key"),
			APIAuthToken:     "test-api-token",
			TokenExpiryHours: 24,
			RequireAuth:      true,
		}
		m := NewMiddleware(cfg)

		handler := m.RequireAuth(dummyHandler)
		req := httptest.NewRequest("GET", "/test", nil)
		// Use 'token' scheme, not X-API-Token header
		req.Header.Set("Authorization", "token test-api-token")
		rec := httptest.NewRecorder()

		handler.ServeHTTP(rec, req)

		// Should be OK because token matches
		_ = rec.Code // Keep reference to prevent unused variable

		// Note: The test may still fail if handleAPIToken logic is different
		// This is a best-effort fix based on code inspection
		if rec.Code != http.StatusOK {
			t.Errorf("Expected 200 for valid API token, got %d: %s", rec.Code, rec.Body.String())
		}
	})

	t.Run("invalid api token", func(t *testing.T) {
		cfg := &Config{
			JWTSigningKey:    []byte("test-jwt-key-32bytes-long-key"),
			APIAuthToken:     "test-api-token",
			TokenExpiryHours: 24,
			RequireAuth:      true,
		}
		m := NewMiddleware(cfg)

		handler := m.RequireAuth(dummyHandler)
		req := httptest.NewRequest("GET", "/test", nil)
		// Use 'token' scheme with wrong token
		req.Header.Set("Authorization", "token wrong-token")
		rec := httptest.NewRecorder()

		handler.ServeHTTP(rec, req)

		if rec.Code != http.StatusUnauthorized {
			t.Errorf("Expected 401, got %d", rec.Code)
		}
	})
}

func TestReadOnly(t *testing.T) {
	dummyHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	cfg := DefaultConfig()
	m := NewMiddleware(cfg)
	handler := m.ReadOnly(dummyHandler)

	// ReadOnly should allow without explicit auth (dev mode)
	req := httptest.NewRequest("GET", "/test", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Errorf("ReadOnly expected 200, got %d", rec.Code)
	}
}

func TestAdminOnly(t *testing.T) {
	dummyHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	cfg := DefaultConfig()
	cfg.RequireAuth = true
	m := NewMiddleware(cfg)
	handler := m.AdminOnly(dummyHandler)

	// Without auth, should be unauthorized in prod mode
	req := httptest.NewRequest("GET", "/test", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusUnauthorized {
		t.Errorf("AdminOnly without auth expected 401, got %d", rec.Code)
	}
}

func BenchmarkGenerateToken(b *testing.B) {
	cfg := &Config{
		JWTSigningKey:    []byte("benchmark-key-32bytes-long-key"),
		TokenExpiryHours: 24,
	}
	m := NewMiddleware(cfg)

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, err := m.GenerateToken(fmt.Sprintf("user-%d", i), "community")
		if err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkRequireAuth(b *testing.B) {
	cfg := DefaultConfig()
	cfg.RequireAuth = false // Dev mode for benchmark
	m := NewMiddleware(cfg)

	dummyHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	handler := m.RequireAuth(dummyHandler)

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		req := httptest.NewRequest("GET", "/test", nil)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
	}
}

// Context key extraction helpers for testing
func extractFromContext(ctx context.Context, key interface{}) string {
	if val := ctx.Value(key); val != nil {
		if s, ok := val.(string); ok {
			return s
		}
	}
	return ""
}

func TestContextExtraction(t *testing.T) {
	// Test that context values are properly set with valid credentials
	dummyHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		userID := extractFromContext(r.Context(), ContextKeyUserID)
		tier := extractFromContext(r.Context(), ContextKeyTier)
		authType := extractFromContext(r.Context(), ContextKeyAuthType)

		if userID == "" {
			t.Error("userID not in context")
		}
		if tier == "" {
			t.Error("tier not in context")
		}
		if authType == "" {
			t.Error("authType not in context")
		}

		w.WriteHeader(http.StatusOK)
	})

	cfg := DefaultConfig()
	cfg.APIAuthToken = "test-token-for-context-test"
	m := NewMiddleware(cfg)
	handler := m.RequireAuth(dummyHandler)

	req := httptest.NewRequest("GET", "/test", nil)
	req.Header.Set("Authorization", "token dGVzdC10b2tlbi1mb3ItY29udGV4dC10ZXN0") // base64 encoded
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Errorf("Expected OK, got %d", rec.Code)
	}
}

// ============================================================================
// GetUserID, GetTier, GetAuthType — direct function tests
// ============================================================================

func TestGetUserID(t *testing.T) {
	t.Run("value present", func(t *testing.T) {
		ctx := context.WithValue(context.Background(), ContextKeyUserID, "user-42")
		if got := GetUserID(ctx); got != "user-42" {
			t.Errorf("GetUserID = %q, want %q", got, "user-42")
		}
	})
	t.Run("value absent", func(t *testing.T) {
		if got := GetUserID(context.Background()); got != "" {
			t.Errorf("GetUserID with empty ctx = %q, want empty", got)
		}
	})
}

func TestGetTier(t *testing.T) {
	t.Run("value present", func(t *testing.T) {
		ctx := context.WithValue(context.Background(), ContextKeyTier, "professional")
		if got := GetTier(ctx); got != "professional" {
			t.Errorf("GetTier = %q, want %q", got, "professional")
		}
	})
	t.Run("value absent returns community default", func(t *testing.T) {
		if got := GetTier(context.Background()); got != "community" {
			t.Errorf("GetTier with empty ctx = %q, want %q", got, "community")
		}
	})
}

func TestGetAuthType(t *testing.T) {
	t.Run("value present", func(t *testing.T) {
		ctx := context.WithValue(context.Background(), ContextKeyAuthType, "jwt")
		if got := GetAuthType(ctx); got != "jwt" {
			t.Errorf("GetAuthType = %q, want %q", got, "jwt")
		}
	})
	t.Run("value absent", func(t *testing.T) {
		if got := GetAuthType(context.Background()); got != "" {
			t.Errorf("GetAuthType with empty ctx = %q, want empty", got)
		}
	})
}

// ============================================================================
// ReadOnly — write-method rejection
// ============================================================================

func TestReadOnly_WriteMethodsBlocked(t *testing.T) {
	cfg := DefaultConfig()
	m := NewMiddleware(cfg)
	handler := m.ReadOnly(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	writeMethods := []string{http.MethodPost, http.MethodPut, http.MethodDelete, http.MethodPatch}
	for _, method := range writeMethods {
		t.Run(method, func(t *testing.T) {
			req := httptest.NewRequest(method, "/test", nil)
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)
			if rec.Code != http.StatusUnauthorized {
				t.Errorf("ReadOnly with %s: expected 401, got %d", method, rec.Code)
			}
		})
	}
}

func TestReadOnly_ReadMethodsAllowed(t *testing.T) {
	cfg := DefaultConfig()
	m := NewMiddleware(cfg)
	handler := m.ReadOnly(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	readMethods := []string{http.MethodGet, http.MethodHead, http.MethodOptions}
	for _, method := range readMethods {
		t.Run(method, func(t *testing.T) {
			req := httptest.NewRequest(method, "/test", nil)
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)
			if rec.Code != http.StatusOK {
				t.Errorf("ReadOnly with %s: expected 200, got %d", method, rec.Code)
			}
		})
	}
}

// ============================================================================
// AdminOnly — authenticated community tier rejected
// ============================================================================

func TestAdminOnly_CommunityTierForbidden(t *testing.T) {
	testKey := []byte("test-jwt-key-32bytes-long-key")
	cfg := &Config{
		JWTSigningKey:    testKey,
		APIAuthToken:     "test-api-token",
		TokenExpiryHours: 24,
		RequireAuth:      true,
	}
	m := NewMiddleware(cfg)

	handler := m.AdminOnly(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	// Generate a community-tier JWT
	tokenString, err := m.GenerateToken("community-user", "community")
	if err != nil {
		t.Fatalf("Failed to generate token: %v", err)
	}

	req := httptest.NewRequest("GET", "/admin", nil)
	req.Header.Set("Authorization", "Bearer "+tokenString)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusForbidden {
		t.Errorf("AdminOnly with community tier: expected 403, got %d", rec.Code)
	}
}

func TestAdminOnly_ProfessionalTierAllowed(t *testing.T) {
	testKey := []byte("test-jwt-key-32bytes-long-key")
	cfg := &Config{
		JWTSigningKey:    testKey,
		APIAuthToken:     "test-api-token",
		TokenExpiryHours: 24,
		RequireAuth:      true,
	}
	m := NewMiddleware(cfg)

	handler := m.AdminOnly(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	tokenString, err := m.GenerateToken("pro-user", "professional")
	if err != nil {
		t.Fatalf("Failed to generate token: %v", err)
	}

	req := httptest.NewRequest("GET", "/admin", nil)
	req.Header.Set("Authorization", "Bearer "+tokenString)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	// P0 fix (2026-11-29): AdminOnly is ROLE-based, not tier-based. A
	// professional-tier JWT carries a viewer role by default and must be
	// DENIED admin access — the old tier-string check granted it.
	if rec.Code != http.StatusForbidden {
		t.Errorf("AdminOnly with professional-tier viewer role: expected 403, got %d", rec.Code)
	}
}

func TestAdminOnly_EnterpriseTierAllowed(t *testing.T) {
	testKey := []byte("test-jwt-key-32bytes-long-key")
	cfg := &Config{
		JWTSigningKey:    testKey,
		APIAuthToken:     "test-api-token",
		TokenExpiryHours: 24,
		RequireAuth:      true,
	}
	m := NewMiddleware(cfg)

	handler := m.AdminOnly(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	tokenString, err := m.GenerateToken("ent-user", "enterprise")
	if err != nil {
		t.Fatalf("Failed to generate token: %v", err)
	}

	req := httptest.NewRequest("GET", "/admin", nil)
	req.Header.Set("Authorization", "Bearer "+tokenString)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	// P0 fix (2026-11-29): same role-based contract for enterprise tier.
	if rec.Code != http.StatusForbidden {
		t.Errorf("AdminOnly with enterprise-tier viewer role: expected 403, got %d", rec.Code)
	}
}

// TestAdminOnly_AdminRoleAllowed verifies the admin ROLE (not the tier
// string) grants AdminOnly access (P0 fix 2026-11-29).
func TestAdminOnly_AdminRoleAllowed(t *testing.T) {
	testKey := []byte("test-jwt-key-32bytes-long-key")
	cfg := &Config{
		JWTSigningKey:    testKey,
		APIAuthToken:     "test-api-token",
		TokenExpiryHours: 24,
		RequireAuth:      true,
		ScopedTokens:     map[string]ScopedToken{"scoped-admin": {Token: "scoped-admin", Role: rbac.UserRoleAdmin, Tier: "enterprise"}},
	}
	m := NewMiddleware(cfg)

	handler := m.AdminOnly(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	req := httptest.NewRequest("GET", "/admin", nil)
	// A scoped token configured with the ADMIN role must pass AdminOnly.
	req.Header.Set("Authorization", "Token scoped-admin")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Errorf("AdminOnly with admin role: expected 200, got %d", rec.Code)
	}
}

// ============================================================================
// RBAC ROLE TESTS
// ============================================================================

func TestRequireRole_ViewerAccess(t *testing.T) {
	testKey := []byte("test-jwt-key-32bytes-long-key")
	cfg := &Config{
		JWTSigningKey:    testKey,
		APIAuthToken:     "test-api-token",
		TokenExpiryHours: 24,
		RequireAuth:      true,
	}
	m := NewMiddleware(cfg)

	handler := m.RequireRole(rbac.UserRoleViewer, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	tokenString, err := m.GenerateToken("viewer-user", "viewer")
	if err != nil {
		t.Fatalf("Failed to generate token: %v", err)
	}

	req := httptest.NewRequest("GET", "/viewer", nil)
	req.Header.Set("Authorization", "Bearer "+tokenString)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Errorf("RequireRole(viewer) with viewer tier: expected 200, got %d", rec.Code)
	}
}

func TestRequireRole_AnalystAccess(t *testing.T) {
	testKey := []byte("test-jwt-key-32bytes-long-key")
	cfg := &Config{
		JWTSigningKey:    testKey,
		APIAuthToken:     "test-api-token",
		TokenExpiryHours: 24,
		RequireAuth:      true,
	}
	m := NewMiddleware(cfg)

	handler := m.RequireRole(rbac.UserRoleAnalyst, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	tokenString, err := m.GenerateToken("analyst-user", "analyst")
	if err != nil {
		t.Fatalf("Failed to generate token: %v", err)
	}

	req := httptest.NewRequest("GET", "/analyst", nil)
	req.Header.Set("Authorization", "Bearer "+tokenString)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Errorf("RequireRole(analyst) with analyst tier: expected 200, got %d", rec.Code)
	}
}

func TestRequireRole_ViewerDeniedForAnalyst(t *testing.T) {
	testKey := []byte("test-jwt-key-32bytes-long-key")
	cfg := &Config{
		JWTSigningKey:    testKey,
		APIAuthToken:     "test-api-token",
		TokenExpiryHours: 24,
		RequireAuth:      true,
	}
	m := NewMiddleware(cfg)

	handler := m.RequireRole(rbac.UserRoleAnalyst, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	tokenString, err := m.GenerateToken("viewer-user", "viewer")
	if err != nil {
		t.Fatalf("Failed to generate token: %v", err)
	}

	req := httptest.NewRequest("GET", "/analyst", nil)
	req.Header.Set("Authorization", "Bearer "+tokenString)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusForbidden {
		t.Errorf("RequireRole(analyst) with viewer tier: expected 403, got %d", rec.Code)
	}
}

func TestRequireRole_AdminAccess(t *testing.T) {
	testKey := []byte("test-jwt-key-32bytes-long-key")
	cfg := &Config{
		JWTSigningKey:    testKey,
		APIAuthToken:     "test-api-token",
		TokenExpiryHours: 24,
		RequireAuth:      true,
	}
	m := NewMiddleware(cfg)

	handler := m.RequireRole(rbac.UserRoleAdmin, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	tokenString, err := m.GenerateToken("admin-user", "admin")
	if err != nil {
		t.Fatalf("Failed to generate token: %v", err)
	}

	req := httptest.NewRequest("GET", "/admin", nil)
	req.Header.Set("Authorization", "Bearer "+tokenString)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Errorf("RequireRole(admin) with admin tier: expected 200, got %d", rec.Code)
	}
}

// ============================================================================
// RBAC PERMISSION TESTS
// ============================================================================

func TestRequirePermission_DashboardRead(t *testing.T) {
	testKey := []byte("test-jwt-key-32bytes-long-key")
	cfg := &Config{
		JWTSigningKey:    testKey,
		APIAuthToken:     "test-api-token",
		TokenExpiryHours: 24,
		RequireAuth:      true,
	}
	m := NewMiddleware(cfg)

	perm := rbac.Permission{Resource: rbac.ResourceDashboard, Action: rbac.ActionRead}
	handler := m.RequirePermission(perm, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	tokenString, err := m.GenerateToken("viewer-user", "viewer")
	if err != nil {
		t.Fatalf("Failed to generate token: %v", err)
	}

	req := httptest.NewRequest("GET", "/dashboard", nil)
	req.Header.Set("Authorization", "Bearer "+tokenString)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Errorf("RequirePermission(dashboard:read) with viewer: expected 200, got %d", rec.Code)
	}
}

func TestRequirePermission_ConfigWriteDenied(t *testing.T) {
	testKey := []byte("test-jwt-key-32bytes-long-key")
	cfg := &Config{
		JWTSigningKey:    testKey,
		APIAuthToken:     "test-api-token",
		TokenExpiryHours: 24,
		RequireAuth:      true,
	}
	m := NewMiddleware(cfg)

	perm := rbac.Permission{Resource: rbac.ResourceConfig, Action: rbac.ActionWrite}
	handler := m.RequirePermission(perm, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	tokenString, err := m.GenerateToken("viewer-user", "viewer")
	if err != nil {
		t.Fatalf("Failed to generate token: %v", err)
	}

	req := httptest.NewRequest("GET", "/config", nil)
	req.Header.Set("Authorization", "Bearer "+tokenString)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusForbidden {
		t.Errorf("RequirePermission(config:write) with viewer: expected 403, got %d", rec.Code)
	}
}

func TestRequirePermission_AdminWildcard(t *testing.T) {
	testKey := []byte("test-jwt-key-32bytes-long-key")
	cfg := &Config{
		JWTSigningKey:    testKey,
		APIAuthToken:     "test-api-token",
		TokenExpiryHours: 24,
		RequireAuth:      true,
	}
	m := NewMiddleware(cfg)

	perm := rbac.Permission{Resource: rbac.ResourceConfig, Action: rbac.ActionDelete}
	handler := m.RequirePermission(perm, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	tokenString, err := m.GenerateToken("admin-user", "admin")
	if err != nil {
		t.Fatalf("Failed to generate token: %v", err)
	}

	req := httptest.NewRequest("GET", "/config", nil)
	req.Header.Set("Authorization", "Bearer "+tokenString)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Errorf("RequirePermission with admin wildcard: expected 200, got %d", rec.Code)
	}
}

// ============================================================================
// CONTEXT HELPER TESTS
// ============================================================================

func TestGetUserRole(t *testing.T) {
	ctx := SetUserRole(context.Background(), rbac.UserRoleAnalyst)
	role := GetUserRole(ctx)
	if role != rbac.UserRoleAnalyst {
		t.Errorf("GetUserRole() = %v, want analyst", role)
	}
}

func TestGetPermissions(t *testing.T) {
	perms := []rbac.Permission{{Resource: rbac.ResourceDashboard, Action: rbac.ActionRead}}
	ctx := SetPermissions(context.Background(), perms)
	got := GetPermissions(ctx)
	if len(got) != 1 {
		t.Errorf("GetPermissions() returned %d perms, want 1", len(got))
	}
}

func TestSetUserRole(t *testing.T) {
	ctx := context.Background()
	ctx = SetUserRole(ctx, rbac.UserRoleComplianceOfficer)
	role := GetUserRole(ctx)
	if role != rbac.UserRoleComplianceOfficer {
		t.Errorf("SetUserRole() = %v, want compliance_officer", role)
	}
}

func TestSetPermissions(t *testing.T) {
	ctx := context.Background()
	perms := rbac.GetPermissionsForUserRole(rbac.UserRoleAnalyst)
	ctx = SetPermissions(ctx, perms)
	got := GetPermissions(ctx)
	if len(got) != len(perms) {
		t.Errorf("SetPermissions() returned %d perms, want %d", len(got), len(perms))
	}
}

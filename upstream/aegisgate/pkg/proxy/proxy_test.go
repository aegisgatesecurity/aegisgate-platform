package proxy

import (
	"testing"
	"time"
)

// TestNewProxy tests proxy creation with various options
func TestNewProxy(t *testing.T) {
	tests := []struct {
		name string
		opts *Options
	}{
		{
			name: "nil options",
			opts: nil,
		},
		{
			name: "empty options",
			opts: &Options{},
		},
		{
			name: "full options",
			opts: &Options{
				BindAddress: ":8443",
				Upstream:    "http://localhost:8080",
				MaxBodySize: 1024 * 1024,
				Timeout:     30 * time.Second,
				RateLimit:   100,
			},
		},
		{
			name: "with ML enabled",
			opts: &Options{
				BindAddress: ":8443",
				Upstream:    "http://localhost:8080",
			},
		},
		{
			name: "with ML high sensitivity",
			opts: &Options{
				BindAddress: ":8443",
				Upstream:    "http://localhost:8080",
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := New(tt.opts)
			if p == nil {
				t.Fatal("New() returned nil")
			}

			// Verify defaults applied
			if p.options.MaxBodySize == 0 {
				t.Error("MaxBodySize should have a default")
			}
			if p.options.Timeout == 0 {
				t.Error("Timeout should have a default")
			}
			if p.options.RateLimit == 0 {
				t.Error("RateLimit should have a default")
			}
		})
	}
}

// TestProxyOptionsWithML tests ML-specific options
// TestProxyGetStats tests statistics retrieval
func TestProxyGetStats(t *testing.T) {
	p := New(&Options{
		BindAddress: ":8443",
		Upstream:    "http://localhost:8080",
		RateLimit:   100,
	})

	// Get stats before any requests
	stats := p.GetStats()
	if stats == nil {
		t.Fatal("GetStats() returned nil")
	}

	enabled, ok := stats["enabled"].(bool)
	if !ok {
		t.Error("enabled should be a boolean")
	}
	if enabled {
		t.Error("proxy should not be enabled before Start()")
	}

	// Check ML stats when ML is disabled
	_, hasML := stats["ml"]
	if hasML {
		t.Error("ml stats should not be present when ML is disabled")
	}
}

// TestProxyGetStatsWithML tests statistics with ML enabled
// TestProxyGetHealth tests health check
func TestProxyGetHealth(t *testing.T) {
	p := New(&Options{
		BindAddress: ":8443",
		Upstream:    "http://localhost:8080",
	})

	health := p.GetHealth()
	if health == nil {
		t.Fatal("GetHealth() returned nil")
	}

	// Check basic health fields
	if health["status"] != "healthy" {
		t.Errorf("Expected status 'healthy', got '%v'", health["status"])
	}
	if health["bind_address"] != ":8443" {
		t.Errorf("Expected bind_address ':8443', got '%v'", health["bind_address"])
	}
	if health["upstream"] != "http://localhost:8080" {
		t.Errorf("Expected upstream 'http://localhost:8080', got '%v'", health["upstream"])
	}
}

// TestRateLimiter tests rate limiting functionality
func TestRateLimiter(t *testing.T) {
	rl := NewRateLimiter(10) // 10 requests per minute

	// Should allow initial burst
	for i := 0; i < 10; i++ {
		if !rl.Allow() {
			t.Errorf("Request %d should be allowed", i+1)
		}
	}

	// 11th request should be blocked
	if rl.Allow() {
		t.Error("11th request should be blocked")
	}

	rl.Stop()
}

// TestRateLimiterEmptyBucket tests rate limiter with empty bucket
func TestRateLimiterEmptyBucket(t *testing.T) {
	rl := NewRateLimiter(1)

	// Consume the one token
	if !rl.Allow() {
		t.Error("First request should be allowed")
	}

	// Next request should be blocked
	if rl.Allow() {
		t.Error("Second request should be blocked")
	}

	rl.Stop()
}

// TestProxyIsEnabled tests enabled state
func TestProxyIsEnabled(t *testing.T) {
	p := New(&Options{
		BindAddress: ":8443",
		Upstream:    "http://localhost:8080",
	})

	// Before Start(), proxy is not enabled
	if p.IsEnabled() {
		t.Error("Proxy should not be enabled before Start()")
	}
}

// TestProxyGetScanner tests scanner access
func TestProxyGetScanner(t *testing.T) {
	p := New(&Options{
		BindAddress: ":8443",
		Upstream:    "http://localhost:8080",
	})

	scanner := p.GetScanner()
	if scanner == nil {
		t.Error("GetScanner() should not return nil")
	}
}

// TestProxySetScanner tests scanner assignment
func TestProxySetScanner(t *testing.T) {
	p := New(&Options{
		BindAddress: ":8443",
		Upstream:    "http://localhost:8080",
	})

	// Should not panic with nil
	p.SetScanner(nil)

	// Set a new scanner
	// p.SetScanner(scanner.New(nil)) // This would require importing scanner
}

// TestProxyGetMLMiddleware tests ML middleware access
// TestProxyGetStatsStruct tests structured stats
func TestProxyGetStatsStruct(t *testing.T) {
	p := New(&Options{
		BindAddress: ":8443",
		Upstream:    "http://localhost:8080",
		RateLimit:   100,
	})

	stats := p.GetStatsStruct()
	if stats == nil {
		t.Fatal("GetStatsStruct() returned nil")
	}

	if stats.RequestsTotal != 0 {
		t.Errorf("Expected 0 initial requests, got %d", stats.RequestsTotal)
	}
}

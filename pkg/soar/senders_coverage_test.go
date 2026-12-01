package soar

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// Coverage 95% stretch: the ServiceNow and Custom senders — auth header
// variants, payload composition, success/failure paths — against a real
// httptest server.

func newTestManager() *Manager {
	// Fast retries: persistent failures must not stall the suite for
	// the default 3x5s retry budget.
	return NewManager(Config{Global: GlobalConfig{MaxRetries: 1, RetryInterval: time.Millisecond}}, nil)
}

func TestSendServiceNowAuthVariantsAndPayload(t *testing.T) {
	var gotAuth string
	var bodyMap map[string]interface{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		var raw map[string]interface{}
		json.NewDecoder(r.Body).Decode(&raw)
		bodyMap = raw
		w.WriteHeader(201)
	}))
	defer srv.Close()

	// api_key auth -> Bearer header.
	m := newTestManager()
	inc := &Incident{ID: "inc-x", Title: "test title", Description: "base description",
		Severity: SeverityCritical, Details: "extra details", Remediation: "do the thing"}
	cfg := &PlatformConfig{Platform: PlatformServiceNow, Endpoint: srv.URL,
		Auth: AuthConfig{Type: "api_key", APIKey: "k1"}}
	res, err := m.sendServiceNow(context.Background(), inc, cfg)
	if err != nil || res.HTTPStatus != 201 {
		t.Fatalf("api_key path: res=%+v err=%v", res, err)
	}
	if gotAuth != "Bearer k1" {
		t.Fatalf("want Bearer header, got %q", gotAuth)
	}
	// Description composition: Details and Remediation appended.
	if !strings.Contains(bodyMap["description"].(string), "Details: extra details") ||
		!strings.Contains(bodyMap["description"].(string), "Remediation: do the thing") {
		t.Fatalf("description composition wrong: %v", bodyMap["description"])
	}
	if bodyMap["short_description"] != "[AegisGate] test title" {
		t.Fatalf("short_description: %v", bodyMap["short_description"])
	}

	// basic auth -> Basic header.
	cfgBasic := &PlatformConfig{Platform: PlatformServiceNow, Endpoint: srv.URL,
		Auth: AuthConfig{Type: "basic", Username: "u", Password: "p"}}
	if _, err := m.sendServiceNow(context.Background(), testIncident(), cfgBasic); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(gotAuth, "Basic ") {
		t.Fatalf("want Basic header, got %q", gotAuth)
	}
}

func TestSendServiceNowHTTPFailure(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "boom", http.StatusInternalServerError)
	}))
	defer srv.Close()
	m := newTestManager()
	cfg := &PlatformConfig{Platform: PlatformServiceNow, Endpoint: srv.URL,
		Auth: AuthConfig{Type: "api_key", APIKey: "k"}}
	res, err := m.sendServiceNow(context.Background(), testIncident(), cfg)
	if err == nil || res == nil {
		t.Fatalf("persistent 5xx must fail: res=%+v err=%v", res, err)
	}
	if res.Timestamp.IsZero() {
		t.Fatal("result timestamp must be set on failure")
	}
}

func TestSendCustomAuthVariants(t *testing.T) {
	var gotKey, gotSig, gotBasic string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotKey = r.Header.Get("X-API-Key")
		gotSig = r.Header.Get("X-Signature")
		gotBasic = r.Header.Get("Authorization")
		w.WriteHeader(200)
	}))
	defer srv.Close()
	m := newTestManager()
	inc := testIncident()

	// api_key -> X-API-Key.
	if _, err := m.sendCustom(context.Background(), inc,
		&PlatformConfig{Endpoint: srv.URL, Auth: AuthConfig{Type: "api_key", APIKey: "ck"}}); err != nil {
		t.Fatal(err)
	}
	if gotKey != "ck" {
		t.Fatalf("X-API-Key: %q", gotKey)
	}

	// hmac -> X-Signature present with algorithm header.
	if _, err := m.sendCustom(context.Background(), inc,
		&PlatformConfig{Endpoint: srv.URL, Auth: AuthConfig{Type: "hmac", HMACSecret: "s3cret"}}); err != nil {
		t.Fatal(err)
	}
	if gotSig == "" {
		t.Fatal("hmac path must set X-Signature")
	}

	// basic -> Authorization Basic.
	if _, err := m.sendCustom(context.Background(), inc,
		&PlatformConfig{Endpoint: srv.URL, Auth: AuthConfig{Type: "basic", Username: "u", Password: "p"}}); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(gotBasic, "Basic ") {
		t.Fatalf("custom basic auth: %q", gotBasic)
	}
}

func TestSendCustomHTTPFailure(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(404)
	}))
	defer srv.Close()
	m := newTestManager()
	res, err := m.sendCustom(context.Background(), testIncident(),
		&PlatformConfig{Endpoint: srv.URL, Auth: AuthConfig{Type: "api_key", APIKey: "k"}})
	if err == nil || res == nil || res.Error == nil {
		t.Fatalf("404 must fail: %+v %v", res, err)
	}
}

func TestSendersRequestError(t *testing.T) {
	m := newTestManager()
	// Unreachable endpoint -> request error path (DeliveryResult carries
	// the error and a timestamp).
	bad := &PlatformConfig{Endpoint: "http://127.0.0.1:1", Auth: AuthConfig{Type: "api_key", APIKey: "k"}}
	res, err := m.sendServiceNow(context.Background(), testIncident(), bad)
	if err == nil || res == nil {
		t.Fatal("unreachable endpoint must fail")
	}
	if res.Timestamp.IsZero() {
		t.Fatal("result timestamp must be set on request error")
	}
	if _, err := m.sendCustom(context.Background(), testIncident(), bad); err == nil {
		t.Fatal("custom unreachable endpoint must fail")
	}
}

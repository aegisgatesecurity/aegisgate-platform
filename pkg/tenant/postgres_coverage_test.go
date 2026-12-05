// SPDX-License-Identifier: Apache-2.0
// Coverage tests for the PostgreSQL-backed tenant manager and handler paths.
// Requires the local test PostgreSQL instance (see testlab synth stack).

package tenant

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/aegisgatesecurity/aegisgate-platform/pkg/ioc"
)

// testDatabaseURL returns the PostgreSQL URL used by unit tests that need a
// live database (the local synth test stack).
func testDatabaseURL() string {
	if u := os.Getenv("TEST_DATABASE_URL"); u != "" {
		return u
	}
	return "postgres://aegisgate:aegisgate_test_pass@localhost:5433/aegisgate_test?sslmode=disable"
}

// newTestPostgresManager connects to the test database and returns a
// PostgresManager, failing the test if the database is unavailable.
func newTestPostgresManager(t *testing.T) (*PostgresManager, *ioc.PostgresStore) {
	t.Helper()
	cfg := ioc.DefaultDatabaseConfig()
	cfg.URL = testDatabaseURL()
	cfg.MinConns = 1
	store, err := ioc.NewPostgresStore(context.Background(), cfg)
	if err != nil {
		t.Fatalf("NewPostgresStore: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })
	pm, err := NewPostgresManager(store)
	if err != nil {
		t.Fatalf("NewPostgresManager: %v", err)
	}
	t.Cleanup(func() { _ = pm.Close() })
	return pm, store
}

// TestPostgresManagerCRUD exercises the full Create/Get/List/Update/Delete/
// Count lifecycle against PostgreSQL.
func TestPostgresManagerCRUD(t *testing.T) {
	pm, _ := newTestPostgresManager(t)
	ctx := context.Background()

	name := fmt.Sprintf("cov_%s", generateTenantID())
	created, err := pm.Create(ctx, name, "Cov Display", "cov@example.com", "enterprise", 42, 7)
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	t.Cleanup(func() { _ = pm.Delete(context.Background(), created.ID) })

	if created.ID == "" || created.Name != name || created.DisplayName != "Cov Display" ||
		created.Email != "cov@example.com" || created.LicenseTier != "enterprise" ||
		created.MaxUsers != 42 || created.MaxAgents != 7 || !created.Active {
		t.Fatalf("created tenant has wrong fields: %+v", created)
	}

	got, err := pm.Get(ctx, created.ID)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if got.ID != created.ID || got.Name != name || got.MaxUsers != 42 {
		t.Fatalf("Get returned wrong tenant: %+v", got)
	}

	// Count must include the new tenant.
	before, err := pm.Count(ctx)
	if err != nil {
		t.Fatalf("Count: %v", err)
	}
	if before < 1 {
		t.Fatalf("Count expected >=1, got %d", before)
	}

	// List must include the new tenant.
	list, err := pm.List(ctx)
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	found := false
	for _, tn := range list {
		if tn.ID == created.ID {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("List did not include created tenant %s", created.ID)
	}

	// Update multiple fields at once.
	updated, err := pm.Update(ctx, created.ID, map[string]interface{}{
		"displayName": "Updated Display",
		"email":       "updated@example.com",
		"licenseTier": "platinum",
		"maxUsers":    float64(100),
		"maxAgents":   float64(11),
		"active":      false,
	})
	if err != nil {
		t.Fatalf("Update: %v", err)
	}
	if updated.DisplayName != "Updated Display" || updated.Email != "updated@example.com" ||
		updated.LicenseTier != "platinum" || updated.MaxUsers != 100 || updated.MaxAgents != 11 {
		t.Fatalf("Update did not persist fields: %+v", updated)
	}
	if updated.Active {
		t.Fatal("Update should have deactivated the tenant")
	}

	// Updating only the name must not clobber other fields.
	nameOnly, err := pm.Update(ctx, created.ID, map[string]interface{}{"name": name + "_renamed"})
	if err != nil {
		t.Fatalf("Update name-only: %v", err)
	}
	if nameOnly.Name != name+"_renamed" {
		t.Fatalf("name-only update failed: %q", nameOnly.Name)
	}
	if nameOnly.DisplayName != "Updated Display" || nameOnly.Email != "updated@example.com" {
		t.Fatalf("name-only update clobbered other fields: %+v", nameOnly)
	}

	// Empty updates map returns the current tenant unchanged.
	same, err := pm.Update(ctx, created.ID, map[string]interface{}{})
	if err != nil {
		t.Fatalf("Update empty map: %v", err)
	}
	if same.ID != created.ID {
		t.Fatalf("empty update returned wrong tenant: %+v", same)
	}

	// Deleting twice must fail the second time.
	if err := pm.Delete(ctx, created.ID); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if err := pm.Delete(ctx, created.ID); err == nil {
		t.Fatal("Delete of nonexistent tenant should fail")
	}
}

// TestPostgresManagerValidation verifies input validation and error paths.
func TestPostgresManagerValidation(t *testing.T) {
	pm, _ := newTestPostgresManager(t)
	ctx := context.Background()

	// Create requires a name.
	if _, err := pm.Create(ctx, "", "", "", "", 0, 0); err == nil {
		t.Fatal("Create with empty name should fail")
	}

	// Get of a nonexistent tenant fails.
	if _, err := pm.Get(ctx, "tnt_does_not_exist_cov"); err == nil {
		t.Fatal("Get of nonexistent tenant should fail")
	}

	// Update of a nonexistent tenant fails.
	if _, err := pm.Update(ctx, "tnt_does_not_exist_cov", map[string]interface{}{"email": "x@example.com"}); err == nil {
		t.Fatal("Update of nonexistent tenant should fail")
	}

	// Update with empty name value is skipped, but another field still updates.
	created, err := pm.Create(ctx, fmt.Sprintf("cov_%s", generateTenantID()), "", "", "", 1, 1)
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	t.Cleanup(func() { _ = pm.Delete(context.Background(), created.ID) })
	updated, err := pm.Update(ctx, created.ID, map[string]interface{}{"name": "", "email": "kept@example.com"})
	if err != nil {
		t.Fatalf("Update: %v", err)
	}
	if updated.Name == "" {
		t.Fatal("empty name update should have been skipped, name must not be blanked")
	}
	if updated.Email != "kept@example.com" {
		t.Fatalf("email update should apply: %+v", updated)
	}
}

// TestPostgresManagerClosedState verifies every method rejects calls after Close.
func TestPostgresManagerClosedState(t *testing.T) {
	pm, _ := newTestPostgresManager(t)
	ctx := context.Background()
	if err := pm.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	// Double close is a no-op.
	if err := pm.Close(); err != nil {
		t.Fatalf("double Close: %v", err)
	}

	if _, err := pm.Create(ctx, "x", "", "", "", 0, 0); err == nil {
		t.Fatal("Create on closed manager should fail")
	}
	if _, err := pm.Get(ctx, "x"); err == nil {
		t.Fatal("Get on closed manager should fail")
	}
	if _, err := pm.List(ctx); err == nil {
		t.Fatal("List on closed manager should fail")
	}
	if _, err := pm.Update(ctx, "x", map[string]interface{}{"name": "y"}); err == nil {
		t.Fatal("Update on closed manager should fail")
	}
	if err := pm.Delete(ctx, "x"); err == nil {
		t.Fatal("Delete on closed manager should fail")
	}
	if _, err := pm.Count(ctx); err == nil {
		t.Fatal("Count on closed manager should fail")
	}
}

// TestPostgresManagerHandler verifies the Handler method wires the Postgres
// manager into HTTP routing.
func TestPostgresManagerHandler(t *testing.T) {
	pm, _ := newTestPostgresManager(t)
	if pm.Handler() == nil {
		t.Fatal("Handler should not be nil")
	}
}

// TestJoinStrings verifies the SQL clause join helper, including edge cases.
func TestJoinStrings(t *testing.T) {
	if got := joinStrings(nil, ", "); got != "" {
		t.Fatalf("joinStrings(nil) = %q, want empty", got)
	}
	if got := joinStrings([]string{}, ", "); got != "" {
		t.Fatalf("joinStrings([]) = %q, want empty", got)
	}
	if got := joinStrings([]string{"a"}, ", "); got != "a" {
		t.Fatalf("joinStrings single = %q, want a", got)
	}
	if got := joinStrings([]string{"a", "b", "c"}, ", "); got != "a, b, c" {
		t.Fatalf("joinStrings multi = %q, want 'a, b, c'", got)
	}
}

// failingStore is a Store implementation whose methods always fail, used to
// exercise the HTTP handler error branches.
type failingStore struct{}

func (failingStore) Create(context.Context, string, string, string, string, int, int) (*Tenant, error) {
	return nil, fmt.Errorf("create failed")
}
func (failingStore) Get(context.Context, string) (*Tenant, error) {
	return nil, fmt.Errorf("get failed")
}
func (failingStore) List(context.Context) ([]*Tenant, error) {
	return nil, fmt.Errorf("list failed")
}
func (failingStore) Update(context.Context, string, map[string]interface{}) (*Tenant, error) {
	return nil, fmt.Errorf("update failed")
}
func (failingStore) Delete(context.Context, string) error { return fmt.Errorf("delete failed") }
func (failingStore) Count(context.Context) (int, error)   { return 0, fmt.Errorf("count failed") }

// TestHandlerStoreErrors verifies the handler maps store failures to 4xx/5xx.
func TestHandlerStoreErrors(t *testing.T) {
	h := NewHandler(failingStore{})

	// List failure -> 500.
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/api/v1/tenants", nil))
	if w.Code != http.StatusInternalServerError {
		t.Fatalf("list error: got %d, want 500", w.Code)
	}
	var body struct {
		Error string `json:"error"`
	}
	_ = json.NewDecoder(w.Body).Decode(&body)
	if body.Error != "list failed" {
		t.Fatalf("list error body: %+v", body)
	}

	// Create store failure -> 400 with error message.
	w = httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/v1/tenants", strings.NewReader(`{"name":"x"}`))
	h.ServeHTTP(w, req)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("create error: got %d, want 400", w.Code)
	}

	// Get failure -> 404.
	w = httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/api/v1/tenants/abc", nil))
	if w.Code != http.StatusNotFound {
		t.Fatalf("get error: got %d, want 404", w.Code)
	}

	// Update store failure -> 404.
	w = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPut, "/api/v1/tenants/abc", strings.NewReader(`{"name":"x"}`))
	h.ServeHTTP(w, req)
	if w.Code != http.StatusNotFound {
		t.Fatalf("update error: got %d, want 404", w.Code)
	}

	// Delete store failure -> 404.
	w = httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(http.MethodDelete, "/api/v1/tenants/abc", nil))
	if w.Code != http.StatusNotFound {
		t.Fatalf("delete error: got %d, want 404", w.Code)
	}
}

// TestHandlerUpdateInvalidJSON verifies malformed update bodies are rejected.
func TestHandlerUpdateInvalidJSON(t *testing.T) {
	h := NewHandler(&memStore{m: NewManager()})
	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPut, "/api/v1/tenants/abc", strings.NewReader(`{not json`))
	h.ServeHTTP(w, req)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("invalid update JSON: got %d, want 400", w.Code)
	}
}

// TestHandlerUnsupportedMethod verifies unhandled method/path combinations.
func TestHandlerUnsupportedMethod(t *testing.T) {
	h := NewHandler(&memStore{m: NewManager()})
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(http.MethodPatch, "/api/v1/tenants", nil))
	if w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("PATCH: got %d, want 405", w.Code)
	}
	w = httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(http.MethodDelete, "/api/v1/tenants", nil))
	if w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("DELETE on collection: got %d, want 405", w.Code)
	}
}

// TestWriteJSONEncodeError verifies writeJSON logs instead of panicking when
// the payload cannot be encoded.
func TestWriteJSONEncodeError(t *testing.T) {
	w := httptest.NewRecorder()
	// A channel cannot be JSON-encoded; writeJSON must swallow the error.
	writeJSON(w, map[string]interface{}{"ch": make(chan int)})
}

// TestManagerUpdateTypeCoercion verifies the in-memory Manager's update
// branch for every supported field type, including wrong types being ignored.
func TestManagerUpdateTypeCoercion(t *testing.T) {
	m := NewManager()
	tn, err := m.Create("orig", "Orig Display", "orig@example.com", "basic", 1, 1)
	if err != nil {
		t.Fatalf("Create: %v", err)
	}

	updated, err := m.Update(tn.ID, map[string]interface{}{
		"name":        "newname",
		"displayName": "New Display",
		"email":       "new@example.com",
		"licenseTier": "gold",
		"maxUsers":    float64(99),
		"maxAgents":   float64(5),
		"active":      false,
	})
	if err != nil {
		t.Fatalf("Update: %v", err)
	}
	if updated.Name != "newname" || updated.DisplayName != "New Display" ||
		updated.Email != "new@example.com" || updated.LicenseTier != "gold" ||
		updated.MaxUsers != 99 || updated.MaxAgents != 5 || updated.Active {
		t.Fatalf("Update did not apply all fields: %+v", updated)
	}

	// An empty name is ignored by the in-memory manager too.
	updated, err = m.Update(tn.ID, map[string]interface{}{"name": ""})
	if err != nil {
		t.Fatalf("Update empty name: %v", err)
	}
	if updated.Name != "newname" {
		t.Fatalf("empty name should be ignored, got %q", updated.Name)
	}

	// Wrong-typed values are ignored, not fatal.
	updated, err = m.Update(tn.ID, map[string]interface{}{"maxUsers": "not-a-number"})
	if err != nil {
		t.Fatalf("Update wrong type: %v", err)
	}
	if updated.MaxUsers != 99 {
		t.Fatalf("wrong-typed maxUsers should be ignored, got %d", updated.MaxUsers)
	}

	// Missing tenant -> error.
	if _, err := m.Update("missing", nil); err == nil {
		t.Fatal("Update on missing tenant should fail")
	}
	if err := m.Delete("missing"); err == nil {
		t.Fatal("Delete on missing tenant should fail")
	}
}

// TestManagerListEmpty verifies List on a fresh manager returns an empty,
// non-nil slice.
func TestManagerListEmpty(t *testing.T) {
	m := NewManager()
	got := m.List()
	if got == nil || len(got) != 0 {
		t.Fatalf("List on empty manager = %v, want empty non-nil", got)
	}
}

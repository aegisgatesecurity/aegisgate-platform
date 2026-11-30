//go:build integration

// Postgres integration tests for pkg/userstore (the /auth/users backing
// store). Run with:
//
//	go test -v -tags=integration ./pkg/userstore/
//
// Uses the shared testdb harness (same as agentregistry) — requires a
// reachable Postgres per pkg/testdb.
package userstore

import (
	"context"
	"testing"

	"github.com/aegisgatesecurity/aegisgate-platform/pkg/testdb"
)

func setupUserStore(t *testing.T) (*PostgresStore, func()) {
	t.Helper()
	pgStore, cleanup := testdb.SetupTestDB(t)
	store := NewPostgresStore(pgStore.Pool())
	ctx := context.Background()
	if err := store.EnsureSchema(ctx); err != nil {
		t.Fatalf("EnsureSchema: %v", err)
	}
	// isolate per-test data: truncate between suites via cleanup is
	// handled by testdb's schema drop; unique usernames per test below.
	return store, cleanup
}

// Round-trip: create -> list -> verify fields, and password hash is
// persisted but NEVER surfaced by List.
func TestPostgresUserStore_RoundTrip(t *testing.T) {
	store, cleanup := setupUserStore(t)
	defer cleanup()
	ctx := context.Background()

	hash, err := HashPassword("s3cret-pass")
	if err != nil {
		t.Fatalf("HashPassword: %v", err)
	}
	if !VerifyPassword(hash, "s3cret-pass") {
		t.Fatal("hash/verify round-trip failed")
	}
	if VerifyPassword(hash, "wrong-pass") {
		t.Fatal("wrong password verified — hash broken")
	}

	u := &User{ID: "usr_it_1", Username: "it-admin", Role: "admin",
		Email: "a@example.com", PasswordHash: hash, TenantID: "t1"}
	if err := store.Create(ctx, u); err != nil {
		t.Fatalf("Create: %v", err)
	}

	users, err := store.List(ctx)
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(users) != 1 {
		t.Fatalf("expected 1 user, got %d", len(users))
	}
	got := users[0]
	if got.ID != "usr_it_1" || got.Username != "it-admin" || got.Role != "admin" || got.TenantID != "t1" {
		t.Fatalf("round-trip field loss: %+v", got)
	}
	if got.PasswordHash != "" {
		t.Fatalf("SECURITY: List must never surface password material, got %q", got.PasswordHash)
	}
}

// Duplicate username: the Postgres unique constraint must map to
// ErrDuplicateUsername (the 409 contract).
func TestPostgresUserStore_DuplicateUsername(t *testing.T) {
	store, cleanup := setupUserStore(t)
	defer cleanup()
	ctx := context.Background()

	hash, _ := HashPassword("pw-1")
	u1 := &User{ID: "usr_it_2", Username: "dup-user", Role: "viewer", PasswordHash: hash}
	if err := store.Create(ctx, u1); err != nil {
		t.Fatalf("first Create: %v", err)
	}
	u2 := &User{ID: "usr_it_3", Username: "dup-user", Role: "operator", PasswordHash: hash}
	err := store.Create(ctx, u2)
	if err != ErrDuplicateUsername {
		t.Fatalf("duplicate create: want ErrDuplicateUsername, got %v", err)
	}
}

// Cancelled contexts exercise the query error paths of List and Create.
func TestPostgresUserStore_CancelledContext(t *testing.T) {
	store, cleanup := setupUserStore(t)
	defer cleanup()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	if _, err := store.List(ctx); err == nil {
		t.Fatal("List with cancelled context: expected error, got nil")
	}
	u := &User{ID: "usr_it_4", Username: "cc-user", Role: "viewer", PasswordHash: "pbkdf2$10000$aa$bb"}
	if err := store.Create(ctx, u); err == nil {
		t.Fatal("Create with cancelled context: expected error, got nil")
	}
}

// Service-level round-trip through SetStore: the Postgres backing must
// satisfy the Store contract the service drives.
func TestPostgresService_ViaSetStore(t *testing.T) {
	store, cleanup := setupUserStore(t)
	defer cleanup()

	svc := NewService()
	svc.SetStore(store)
	ctx := context.Background()

	created, err := svc.CreateUser(ctx, "svc-admin", "admin", "x@example.com", "svc-pass", "t9")
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	if created.PasswordHash == "" {
		t.Fatal("created user must carry a hash internally")
	}
	if !VerifyPassword(created.PasswordHash, "svc-pass") {
		t.Fatal("created user hash does not verify")
	}

	// duplicate via service -> ErrDuplicateUsername (Postgres path)
	if _, err := svc.CreateUser(ctx, "svc-admin", "viewer", "", "other", ""); err != ErrDuplicateUsername {
		t.Fatalf("service duplicate: want ErrDuplicateUsername, got %v", err)
	}

	users, err := svc.ListUsers(ctx)
	if err != nil {
		t.Fatalf("ListUsers: %v", err)
	}
	if len(users) != 1 || users[0].Username != "svc-admin" {
		t.Fatalf("service list via Postgres: %+v", users)
	}
	if users[0].PasswordHash != "" {
		t.Fatal("SECURITY: service list surfaced password material")
	}
}

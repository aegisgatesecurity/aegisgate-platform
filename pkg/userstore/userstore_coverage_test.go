package userstore

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aegisgatesecurity/aegisgate-platform/pkg/testdb"
	"github.com/jackc/pgx/v5/pgxpool"
	"golang.org/x/crypto/pbkdf2"
)

// Coverage-focused tests: Postgres backing via the ephemeral testdb
// container (same pattern as pkg/cluster/ratelimit_coverage_test.go),
// plus fake-store error paths and untested branches of the service.

// covPool provisions an isolated ephemeral PostgreSQL testcontainer via
// pkg/testdb and returns its pool.
func covPool(t *testing.T) *pgxpool.Pool {
	t.Helper()
	store, cleanup := testdb.SetupTestDB(t)
	t.Cleanup(func() { cleanup() })
	return store.Pool()
}

// ---------------------------------------------------------------------
// PostgresStore coverage (container-backed)
// ---------------------------------------------------------------------

func covPGStore(t *testing.T) *PostgresStore {
	t.Helper()
	store := NewPostgresStore(covPool(t))
	if err := store.EnsureSchema(context.Background()); err != nil {
		t.Fatalf("EnsureSchema: %v", err)
	}
	return store
}

func TestCovPostgresStore_EnsureSchemaIdempotent(t *testing.T) {
	store := covPGStore(t)
	ctx := context.Background()
	// CREATE TABLE IF NOT EXISTS: second call must succeed.
	if err := store.EnsureSchema(ctx); err != nil {
		t.Fatalf("EnsureSchema second call: %v", err)
	}
}

func TestCovPostgresStore_ListEmpty(t *testing.T) {
	store := covPGStore(t)
	users, err := store.List(context.Background())
	if err != nil {
		t.Fatalf("List on empty table: %v", err)
	}
	if len(users) != 0 {
		t.Fatalf("expected 0 users, got %d", len(users))
	}
}

func TestCovPostgresStore_ListOrderedAndFields(t *testing.T) {
	store := covPGStore(t)
	ctx := context.Background()
	hash, err := HashPassword("cov-pw")
	if err != nil {
		t.Fatalf("HashPassword: %v", err)
	}
	for i, name := range []string{"cov-zed", "cov-abc", "cov-mid"} {
		u := &User{ID: "cov_u" + string(rune('0'+i)), Username: name, Role: "viewer",
			Email: name + "@x", PasswordHash: hash, TenantID: "tcov", CreatedAt: time.Now().UTC()}
		if err := store.Create(ctx, u); err != nil {
			t.Fatalf("Create %s: %v", name, err)
		}
	}
	users, err := store.List(ctx)
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(users) != 3 {
		t.Fatalf("expected 3 users, got %d", len(users))
	}
	// ORDER BY created_at must hold given distinct insert instants.
	if users[0].ID != "cov_u0" || users[2].ID != "cov_u2" {
		t.Fatalf("List not ordered by created_at: %s,%s,%s", users[0].ID, users[1].ID, users[2].ID)
	}
	u := users[0]
	if u.Username != "cov-zed" || u.Role != "viewer" || u.Email != "cov-zed@x" || u.TenantID != "tcov" {
		t.Fatalf("round-trip field loss: %+v", u)
	}
	// (pinned-bug #12, FIXED, founder-approved contract): List DOES
	// select password_hash now — Postgres-backed users retain their
	// hash exactly like the in-memory path, so VerifyPassword works
	// on listed users. The hash never reaches the wire: PasswordHash
	// is `json:"-"`, asserted below.
	if u.PasswordHash == "" {
		t.Fatal("List lost password_hash — PG-backed users cannot VerifyPassword")
	}
	if !VerifyPassword(u.PasswordHash, "cov-pw") {
		t.Fatal("listed PG-backed user hash must verify against the original password")
	}
	if VerifyPassword(u.PasswordHash, "wrong-pw") {
		t.Fatal("wrong password must not verify")
	}
	wire, err := json.Marshal(u)
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	if strings.Contains(string(wire), "cov-pw") || strings.Contains(string(wire), u.PasswordHash) {
		t.Fatalf("SECURITY: password material surfaced in JSON: %s", wire)
	}
	if u.CreatedAt.IsZero() {
		t.Fatal("CreatedAt not scanned")
	}
}

func TestCovPostgresStore_DuplicateMapsToSentinel(t *testing.T) {
	store := covPGStore(t)
	ctx := context.Background()
	hash, _ := HashPassword("cov-pw")
	if err := store.Create(ctx, &User{ID: "cov_d1", Username: "cov-dup", Role: "admin", PasswordHash: hash}); err != nil {
		t.Fatalf("first Create: %v", err)
	}
	err := store.Create(ctx, &User{ID: "cov_d2", Username: "cov-dup", Role: "viewer", PasswordHash: hash})
	if err != ErrDuplicateUsername {
		t.Fatalf("duplicate: want ErrDuplicateUsername, got %v", err)
	}
	if errors.Is(err, ErrDuplicateUsername) != true {
		t.Fatal("ErrDuplicateUsername must satisfy errors.Is")
	}
}

func TestCovPostgresStore_ErrorPaths(t *testing.T) {
	store := covPGStore(t)
	// Cancelled context must fail Create and List, not panic.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := store.Create(ctx, &User{ID: "cov_e", Username: "cov-e", Role: "v", PasswordHash: "h"}); err == nil {
		t.Fatal("Create with cancelled context: expected error")
	}
	if _, err := store.List(ctx); err == nil {
		t.Fatal("List with cancelled context: expected error")
	}
	// Non-duplicate SQL errors must pass through unchanged (nil pool path
	// is unreachable without a nil pool; the sentinel mapping is the branch).
}

// ---------------------------------------------------------------------
// Service + fake Store: error paths, duplicate-after-store race, SetStore
// ---------------------------------------------------------------------

type fakeStore struct {
	mu       sync.Mutex
	users    []*User
	listErr  error
	onCreate func(u *User) // hook to simulate a racing insert
}

func (f *fakeStore) List(ctx context.Context) ([]*User, error) {
	if f.listErr != nil {
		return nil, f.listErr
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]*User, len(f.users))
	copy(out, f.users)
	return out, nil
}

func (f *fakeStore) Create(ctx context.Context, u *User) error {
	if f.onCreate != nil {
		f.onCreate(u)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.users = append(f.users, u)
	return nil
}

type errStore struct{ listErr, createErr error }

func (e *errStore) List(ctx context.Context) ([]*User, error) { return nil, e.listErr }
func (e *errStore) Create(ctx context.Context, u *User) error { return e.createErr }

func TestCovSetStoreAndListViaStore(t *testing.T) {
	svc := NewService()
	if svc.store != nil {
		t.Fatal("fresh service must have nil store")
	}
	f := &fakeStore{}
	svc.SetStore(f)
	ctx := context.Background()
	created, err := svc.CreateUser(ctx, "cov-set", "operator", "s@x", "pw", "t")
	if err != nil {
		t.Fatalf("CreateUser via store: %v", err)
	}
	if created.ID == "" || created.Username != "cov-set" || created.TenantID != "t" {
		t.Fatalf("created user fields wrong: %+v", created)
	}
	if created.CreatedAt.IsZero() {
		t.Fatal("CreatedAt not set")
	}
	if !VerifyPassword(created.PasswordHash, "pw") {
		t.Fatal("stored hash must verify against the original password")
	}
	users, err := svc.ListUsers(ctx)
	if err != nil {
		t.Fatalf("ListUsers via store: %v", err)
	}
	if len(users) != 1 || users[0].Username != "cov-set" {
		t.Fatalf("ListUsers via store: %+v", users)
	}
}

func TestCovServiceStoreCreateErrorPropagates(t *testing.T) {
	svc := NewService()
	myErr := errors.New("cov: db down")
	svc.SetStore(&errStore{createErr: myErr})
	if _, err := svc.CreateUser(context.Background(), "cov-x", "v", "", "pw", ""); err != myErr {
		t.Fatalf("CreateUser must propagate store error, got %v", err)
	}
	// In-memory map must NOT gain the user when the store failed.
	svc2 := NewService()
	svc2.SetStore(&errStore{createErr: myErr})
	_, _ = svc2.CreateUser(context.Background(), "cov-y", "v", "", "pw", "")
	svc2.mu.RLock()
	n := len(svc2.users)
	nb := len(svc2.byName)
	svc2.mu.RUnlock()
	if n != 0 || nb != 0 {
		t.Fatalf("user registered despite store Create failure: users=%d byName=%d", n, nb)
	}
}

func TestCovServiceStoreListErrorPropagates(t *testing.T) {
	svc := NewService()
	myErr := errors.New("cov: list down")
	svc.SetStore(&errStore{listErr: myErr})
	if _, err := svc.ListUsers(context.Background()); err != myErr {
		t.Fatalf("ListUsers must propagate store error, got %v", err)
	}
}

func TestCovServiceDuplicateDetectedAfterStoreCreate(t *testing.T) {
	// Race window: the username is registered between the RLock dup
	// check and the final write lock (store.Create side effect).
	svc := NewService()
	ctx := context.Background()
	if _, err := svc.CreateUser(ctx, "cov-race", "v", "", "pw", ""); err != nil {
		t.Fatalf("setup create: %v", err)
	}
	svc2 := NewService()
	racing := &fakeStore{onCreate: func(u *User) {
		// Simulate another goroutine registering the same username
		// between the service's RLock dup-check and its final write
		// lock (i.e. during store.Create).
		svc2.mu.Lock()
		svc2.byName[u.Username] = "usr_racing"
		svc2.mu.Unlock()
	}}
	svc2.SetStore(racing)
	if _, err := svc2.CreateUser(ctx, "cov-race", "v", "", "pw", ""); err != ErrDuplicateUsername {
		t.Fatalf("duplicate registered during store.Create: want ErrDuplicateUsername, got %v", err)
	}
}

func TestCovServiceNilStoreDuplicateNotCheckedAgainstExternalStore(t *testing.T) {
	// Same-name users across two independent services are fine —
	// duplicate detection is per-service.
	s1, s2 := NewService(), NewService()
	ctx := context.Background()
	if _, err := s1.CreateUser(ctx, "cov-shared", "v", "", "pw", ""); err != nil {
		t.Fatal(err)
	}
	if _, err := s2.CreateUser(ctx, "cov-shared", "v", "", "pw", ""); err != nil {
		t.Fatalf("independent services must allow the same username: %v", err)
	}
}

// ---------------------------------------------------------------------
// HashPassword / VerifyPassword / contains branches
// ---------------------------------------------------------------------

func TestCovVerifyPasswordBoundaryIterations(t *testing.T) {
	// Build self-consistent hashes so "valid" cases actually verify
	// (hex salt "6161" == bytes {0x61, 0x61}).
	salt := []byte{0x61, 0x61}
	mk := func(iter int, iterStr string) string {
		key := pbkdf2.Key([]byte("pw"), salt, iter, 32, sha256.New)
		return "pbkdf2$" + iterStr + "$6161$" + hex.EncodeToString(key)
	}
	valid1 := mk(1, "1")
	valid10k := mk(10000, "10000")
	validLeadingZeros := mk(10000, "0000010000")
	cases := []struct {
		hash string
		want bool
	}{
		{valid1, true},                       // minimum valid iteration count
		{valid10k, true},                     // normal
		{validLeadingZeros, true},            // leading zeros still parse to 10000
		{"pbkdf2$0$6161$6161", false},        // zero iterations
		{"pbkdf2$10000001$6161$6161", false}, // over the 10M cap
		{"pbkdf2$$6161$6161", false},         // empty iteration field
		{"pbkdf2$12x4$6161$6161", false},     // non-digit in iteration field
	}
	for _, c := range cases {
		got := VerifyPassword(c.hash, "pw")
		if got != c.want {
			t.Errorf("hash %q: VerifyPassword = %v, want %v", c.hash, got, c.want)
		}
	}
	// 5 parts (extra $) must fail the format check.
	if VerifyPassword("pbkdf2$10000$aa$bb$cc", "pw") {
		t.Fatal("5-part hash must be rejected")
	}
	// Empty key hex decodes to zero-length key -> must fail closed.
	if VerifyPassword("pbkdf2$10000$6161$", "pw") {
		t.Fatal("empty key must be rejected")
	}
	// Correct hash, wrong candidate.
	if VerifyPassword(valid10k, "not-the-password") {
		t.Fatal("wrong candidate must not verify")
	}
}

func TestCovHashPasswordUniqueSalts(t *testing.T) {
	h1, err := HashPassword("same-pw")
	if err != nil {
		t.Fatalf("HashPassword: %v", err)
	}
	h2, err := HashPassword("same-pw")
	if err != nil {
		t.Fatalf("HashPassword: %v", err)
	}
	if h1 == h2 {
		t.Fatal("salts must be random — identical passwords must hash differently")
	}
}

func TestCovContains(t *testing.T) {
	cases := []struct {
		s, sub string
		want   bool
	}{
		{"duplicate key value violates unique constraint", "unique constraint", true},
		{"duplicate key value", "unique constraint", false},
		{"", "x", false},
		{"x", "", true}, // empty substring always matches
		{"abc", "abcd", false},
		{"abc", "abc", true},
	}
	for _, c := range cases {
		if got := contains(c.s, c.sub); got != c.want {
			t.Errorf("contains(%q,%q) = %v, want %v", c.s, c.sub, got, c.want)
		}
	}
}

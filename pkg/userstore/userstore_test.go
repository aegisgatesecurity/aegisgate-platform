package userstore

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
)

// Unit tests for the in-memory default path (no Postgres needed).

func TestHashPasswordFormat(t *testing.T) {
	h, err := HashPassword("unit-pass")
	if err != nil {
		t.Fatalf("HashPassword: %v", err)
	}
	parts := strings.Split(h, "$")
	if len(parts) != 4 || parts[0] != "pbkdf2" || parts[1] != "10000" {
		t.Fatalf("hash format wrong: %q", h)
	}
	if len(parts[2]) != 32 || len(parts[3]) != 64 { // 16-byte salt, 32-byte key hex
		t.Fatalf("salt/key lengths wrong: %q", h)
	}
	if strings.Contains(h, "unit-pass") {
		t.Fatal("SECURITY: hash contains plaintext")
	}
}

func TestVerifyPassword(t *testing.T) {
	h, _ := HashPassword("right-pass")
	if !VerifyPassword(h, "right-pass") {
		t.Fatal("correct password rejected")
	}
	if VerifyPassword(h, "wrong-pass") {
		t.Fatal("wrong password accepted")
	}
	// malformed hashes must fail closed
	for _, bad := range []string{
		"", "plaintext", "pbkdf2$abc$aa$bb", "pbkdf2$0$aa$bb",
		"pbkdf2$10000$nothex$bb", "pbkdf2$10000$aa$nothex",
		"pbkdf2$10000$aa$", "md5$10000$aa$bb",
	} {
		if VerifyPassword(bad, "anything") {
			t.Fatalf("malformed hash %q verified", bad)
		}
	}
}

func TestCreateUserValidation(t *testing.T) {
	svc := NewService()
	ctx := context.Background()
	if _, err := svc.CreateUser(ctx, "", "admin", "", "pw", ""); err == nil {
		t.Fatal("empty username accepted")
	}
	if _, err := svc.CreateUser(ctx, "u", "admin", "", "", ""); err == nil {
		t.Fatal("empty password accepted")
	}
}

func TestCreateUserDuplicate(t *testing.T) {
	svc := NewService()
	ctx := context.Background()
	if _, err := svc.CreateUser(ctx, "dup", "viewer", "", "pw1", ""); err != nil {
		t.Fatalf("first create: %v", err)
	}
	if _, err := svc.CreateUser(ctx, "dup", "viewer", "", "pw2", ""); err != ErrDuplicateUsername {
		t.Fatalf("duplicate: want ErrDuplicateUsername, got %v", err)
	}
}

// The write-only password contract: PasswordHash, TenantID, CreatedAt
// are json:"-" and must never serialize.
func TestUserPasswordWriteOnly(t *testing.T) {
	u := User{ID: "u1", Username: "bob", Role: "admin", Email: "b@x.com",
		PasswordHash: "pbkdf2$10000$aa$bb", TenantID: "t1"}
	b, err := json.Marshal(u)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	s := string(b)
	for _, secret := range []string{"pbkdf2", "t1"} {
		if strings.Contains(s, secret) {
			t.Fatalf("SECURITY: %q serialized: %s", secret, s)
		}
	}
	if !strings.Contains(s, `"username":"bob"`) {
		t.Fatalf("expected fields missing: %s", s)
	}
}

func TestListUsersInMemory(t *testing.T) {
	svc := NewService()
	ctx := context.Background()
	if _, err := svc.CreateUser(ctx, "a", "viewer", "a@x", "pw", "t"); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.CreateUser(ctx, "b", "operator", "b@x", "pw", "t"); err != nil {
		t.Fatal(err)
	}
	users, err := svc.ListUsers(ctx)
	if err != nil {
		t.Fatalf("ListUsers: %v", err)
	}
	if len(users) != 2 {
		t.Fatalf("expected 2 users, got %d", len(users))
	}
	for _, u := range users {
		if u.PasswordHash == "" {
			t.Fatal("in-memory list must keep hash internally (it is json-hidden, not stripped)")
		}
	}
}

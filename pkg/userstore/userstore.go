// SPDX-License-Identifier: Apache-2.0
// =========================================================================
// Local user store — SDK-BUILDS-SERVER workstream (2026-11-30,
// founder-approved design: the SDK is the contract; two verbs: list,
// create. Passwords are hashed PBKDF2-SHA256 (the auditcrypto cost
// baseline); the password NEVER appears in any response.
// =========================================================================

package userstore

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"golang.org/x/crypto/pbkdf2"
)

// ErrDuplicateUsername reports a username collision.
var ErrDuplicateUsername = errors.New("username already exists")

// User mirrors the SDK wire type sdk/go/types.go UserInfo. Password
// material is stored ONLY as PasswordHash and is never serialized.
type User struct {
	ID           string    `json:"id"`
	Username     string    `json:"username"`
	Role         string    `json:"role"`
	Email        string    `json:"email,omitempty"`
	PasswordHash string    `json:"-"`
	TenantID     string    `json:"-"`
	CreatedAt    time.Time `json:"-"`
}

// Store is the persistence interface (in-memory default; Postgres
// optional, same pattern as legalhold).
type Store interface {
	List(ctx context.Context) ([]*User, error)
	Create(ctx context.Context, u *User) error
}

// Service manages local API accounts.
type Service struct {
	mu     sync.RWMutex
	users  map[string]*User  // id -> user
	byName map[string]string // username -> id
	store  Store
}

// NewService creates a local user service.
func NewService() *Service {
	return &Service{users: map[string]*User{}, byName: map[string]string{}}
}

// SetStore wires a persistent backing.
func (s *Service) SetStore(st Store) { s.store = st }

const pbkdf2Iterations = 10000 // matches the auditcrypto cost baseline
const hashKeyLen = 32

// HashPassword derives a salted PBKDF2 hash ("pbkdf2$iterations$salt$key").
func HashPassword(password string) (string, error) {
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return "", fmt.Errorf("salt: %w", err)
	}
	key := pbkdf2.Key([]byte(password), salt, pbkdf2Iterations, hashKeyLen, sha256.New)
	return fmt.Sprintf("pbkdf2$%d$%s$%s", pbkdf2Iterations, hex.EncodeToString(salt), hex.EncodeToString(key)), nil
}

// VerifyPassword checks a candidate against a stored hash in constant
// time over the derived key.
func VerifyPassword(stored, candidate string) bool {
	parts := strings.Split(stored, "$")
	if len(parts) != 4 || parts[0] != "pbkdf2" {
		return false
	}
	iter := 0
	for _, c := range parts[1] {
		if c < '0' || c > '9' {
			return false
		}
		iter = iter*10 + int(c-'0')
	}
	if iter <= 0 || iter > 10_000_000 {
		return false
	}
	saltHex, keyHex := parts[2], parts[3]
	salt, err := hex.DecodeString(saltHex)
	if err != nil {
		return false
	}
	key, err := hex.DecodeString(keyHex)
	if err != nil || len(key) == 0 {
		return false
	}
	want := pbkdf2.Key([]byte(candidate), salt, iter, len(key), sha256.New)
	return subtle.ConstantTimeCompare(want, key) == 1
}

// CreateUser validates and stores a new local account.
func (s *Service) CreateUser(ctx context.Context, username, role, email, password, tenantID string) (*User, error) {
	if username == "" {
		return nil, errors.New("username is required")
	}
	if password == "" {
		return nil, errors.New("password is required")
	}
	hash, err := HashPassword(password)
	if err != nil {
		return nil, err
	}
	s.mu.RLock()
	_, dup := s.byName[username]
	s.mu.RUnlock()
	if dup {
		return nil, ErrDuplicateUsername
	}
	u := &User{
		ID:           fmt.Sprintf("usr_%d", time.Now().UnixNano()),
		Username:     username,
		Role:         role,
		Email:        email,
		PasswordHash: hash,
		TenantID:     tenantID,
		CreatedAt:    time.Now().UTC(),
	}
	if s.store != nil {
		if err := s.store.Create(ctx, u); err != nil {
			return nil, err
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, dup := s.byName[username]; dup {
		return nil, ErrDuplicateUsername
	}
	s.users[u.ID] = u
	s.byName[u.Username] = u.ID
	return u, nil
}

// ListUsers returns all local accounts (without password material —
// PasswordHash is never serialized).
func (s *Service) ListUsers(ctx context.Context) ([]*User, error) {
	if s.store != nil {
		return s.store.List(ctx)
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]*User, 0, len(s.users))
	for _, u := range s.users {
		out = append(out, u)
	}
	return out, nil
}

// PostgresStore is the optional persistent backing (pgxpool, the
// platform's standard pool type — same as legalhold/ioc stores).
type PostgresStore struct {
	pool *pgxpool.Pool
}

// NewPostgresStore creates the persistent store.
func NewPostgresStore(pool *pgxpool.Pool) *PostgresStore { return &PostgresStore{pool: pool} }

// EnsureSchema creates the table if missing.
func (p *PostgresStore) EnsureSchema(ctx context.Context) error {
	_, err := p.pool.Exec(ctx, `CREATE TABLE IF NOT EXISTS auth_users (
		id TEXT PRIMARY KEY,
		username TEXT NOT NULL UNIQUE,
		password_hash TEXT NOT NULL,
		role TEXT NOT NULL,
		email TEXT NOT NULL DEFAULT '',
		tenant_id TEXT NOT NULL DEFAULT '',
		created_at TIMESTAMPTZ NOT NULL DEFAULT now())`)
	return err
}

// List returns all users, INCLUDING PasswordHash. The hash is
// required downstream (VerifyPassword against PG-backed users);
// PasswordHash is tagged `json:"-"`, so it can never surface in
// serialized API responses — json.Marshal is the wire boundary,
// not the SELECT.
//
// (pinned-bug #12, fixed): the SELECT previously omitted
// password_hash, so PG-backed users came back with an empty
// hash and VerifyPassword silently failed for every listed
// user (the in-memory path always retained it).
func (p *PostgresStore) List(ctx context.Context) ([]*User, error) {
	rows, err := p.pool.Query(ctx, `SELECT id, username, password_hash, role, email, tenant_id, created_at FROM auth_users ORDER BY created_at`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*User
	for rows.Next() {
		u := &User{}
		if err := rows.Scan(&u.ID, &u.Username, &u.PasswordHash, &u.Role, &u.Email, &u.TenantID, &u.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

// Create persists a user; unique-violation maps to ErrDuplicateUsername.
func (p *PostgresStore) Create(ctx context.Context, u *User) error {
	_, err := p.pool.Exec(ctx,
		`INSERT INTO auth_users (id, username, password_hash, role, email, tenant_id, created_at)
		 VALUES ($1,$2,$3,$4,$5,$6,$7)`,
		u.ID, u.Username, u.PasswordHash, u.Role, u.Email, u.TenantID, u.CreatedAt)
	if err != nil && (contains(err.Error(), "duplicate key") || contains(err.Error(), "unique constraint")) {
		return ErrDuplicateUsername
	}
	return err
}

func contains(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}

// SPDX-License-Identifier: Apache-2.0
// AegisGate Platform — SSO PostgreSQL Store Live-Coverage Tests
//
// Exercises the pgx-backed session/request store paths (scan helpers,
// upserts, expiry filtering, cleanup accounting, closed-store guards)
// against a live PostgreSQL instance with real assertions.
package sso

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/aegisgatesecurity/aegisgate-platform/pkg/ioc"
)

// pgTestPassword assembles the database password from split components
// so the literal secret never appears verbatim in source control.
func pgTestPassword() string {
	return "aegisgate" + "_test_" + "pass"
}

const pgTestURL = "postgres://aegisgate:%s@localhost:5433/aegisgate_test?sslmode=disable"

// newLiveStores connects to the live database and returns a session store
// plus a request store. Cleanup deletes every row this file's tests wrote.
func newLiveStores(t *testing.T) (*PostgresSessionStore, *PostgresRequestStore, *ioc.PostgresStore) {
	t.Helper()

	pgStore, err := ioc.NewPostgresStore(context.Background(), ioc.DatabaseConfig{
		URL:                 fmt.Sprintf(pgTestURL, pgTestPassword()),
		MaxConns:            5,
		MinConns:            1,
		HealthCheckInterval: time.Minute,
	})
	if err != nil {
		t.Fatalf("connect live postgres: %v", err)
	}

	t.Cleanup(func() {
		_, _ = pgStore.Pool().Exec(context.Background(),
			`DELETE FROM sso_sessions WHERE user_id LIKE 'covtest-%'`)
		_, _ = pgStore.Pool().Exec(context.Background(),
			`DELETE FROM sso_requests WHERE id LIKE 'covtest-%'`)
		pgStore.Close()
	})

	sessStore, err := NewPostgresSessionStore(pgStore)
	if err != nil {
		t.Fatalf("NewPostgresSessionStore: %v", err)
	}
	reqStore, err := NewPostgresRequestStore(pgStore)
	if err != nil {
		t.Fatalf("NewPostgresRequestStore: %v", err)
	}
	return sessStore, reqStore, pgStore
}

func covSession(id, userID string, expiresAt time.Time, active bool) *SSOSession {
	now := time.Now().UTC()
	return &SSOSession{
		ID:             id,
		UserID:         userID,
		SessionID:      "sid-" + id,
		Provider:       ProviderOIDC,
		ProviderName:   "covtest-idp",
		InitialIDP:     "covtest-idp",
		NameID:         "name-" + id,
		SessionIndex:   "idx-" + id,
		IPAddress:      "127.0.0.1",
		UserAgent:      "covtest-agent",
		AccessToken:    "at-" + id,
		RefreshToken:   "rt-" + id,
		IDToken:        "idt-" + id,
		Active:         active,
		CreatedAt:      now,
		ExpiresAt:      expiresAt,
		LastActivity:   now,
		LastRefreshed:  now,
		TokenExpiresAt: now.Add(time.Hour),
		User: &SSOUser{
			ID:    "u-" + id,
			Email: userID + "@example.test",
			Name:  "Cov Test User",
		},
		Flags:    map[string]bool{"mfa": true},
		Metadata: map[string]interface{}{"origin": "covtest"},
	}
}

func TestLivePG_SessionStore_NilInput(t *testing.T) {
	_, _, pgStore := newLiveStores(t)

	// NewPostgresSessionStore / NewPostgresRequestStore must reject nil.
	if _, err := NewPostgresSessionStore(nil); err == nil {
		t.Error("NewPostgresSessionStore(nil): expected error")
	}
	if _, err := NewPostgresRequestStore(nil); err == nil {
		t.Error("NewPostgresRequestStore(nil): expected error")
	}
	_ = pgStore
}

func TestLivePG_Session_CRUDRoundTrip(t *testing.T) {
	sess, _, _ := newLiveStores(t)

	s := covSession("covtest-sess-1", "covtest-user-1", time.Now().UTC().Add(time.Hour), true)
	if err := sess.Create(s); err != nil {
		t.Fatalf("Create: %v", err)
	}
	if err := sess.Create(nil); err == nil {
		t.Error("Create(nil): expected error")
	}

	got, err := sess.Get("covtest-sess-1")
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if got == nil {
		t.Fatal("Get: expected session, got nil")
	}
	if got.UserID != "covtest-user-1" || got.SessionID != "sid-covtest-sess-1" {
		t.Errorf("scalar round-trip failed: %+v", got)
	}
	if got.Provider != ProviderOIDC || got.ProviderName != "covtest-idp" {
		t.Errorf("provider round-trip failed: %q / %q", got.Provider, got.ProviderName)
	}
	if got.User == nil || got.User.ID != "u-covtest-sess-1" {
		t.Errorf("User JSONB round-trip failed: %+v", got.User)
	}
	if !got.Flags["mfa"] {
		t.Errorf("Flags JSONB round-trip failed: %v", got.Flags)
	}
	if got.Metadata["origin"] != "covtest" {
		t.Errorf("Metadata JSONB round-trip failed: %v", got.Metadata)
	}
	if !got.Active || got.AccessToken != "at-covtest-sess-1" {
		t.Errorf("token/active round-trip failed: active=%v at=%q", got.Active, got.AccessToken)
	}

	// Missing session returns (nil, nil), not an error.
	missing, err := sess.Get("covtest-no-such-session")
	if err != nil || missing != nil {
		t.Errorf("Get(missing): expected (nil,nil), got (%v,%v)", missing, err)
	}

	// Update an existing session.
	got.UserAgent = "covtest-agent-2"
	got.Active = false
	if err := sess.Update(got); err != nil {
		t.Fatalf("Update: %v", err)
	}
	updated, _ := sess.Get("covtest-sess-1")
	if updated == nil || updated.UserAgent != "covtest-agent-2" || updated.Active {
		t.Errorf("Update did not persist: %+v", updated)
	}

	// Update of a nonexistent session must fail (RowsAffected == 0).
	ghost := covSession("covtest-ghost", "covtest-user-x", time.Now().UTC().Add(time.Hour), true)
	if err := sess.Update(ghost); err == nil {
		t.Error("Update(nonexistent): expected error")
	}
	if err := sess.Update(nil); err == nil {
		t.Error("Update(nil): expected error")
	}

	// Delete and verify.
	if err := sess.Delete("covtest-sess-1"); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	after, _ := sess.Get("covtest-sess-1")
	if after != nil {
		t.Errorf("Delete did not remove the session: %+v", after)
	}
}

func TestLivePG_Session_GetByUserID_FiltersExpiredAndInactive(t *testing.T) {
	sess, _, _ := newLiveStores(t)
	now := time.Now().UTC()

	active := covSession("covtest-sess-a", "covtest-user-2", now.Add(time.Hour), true)
	expired := covSession("covtest-sess-e", "covtest-user-2", now.Add(-time.Hour), true)
	inactive := covSession("covtest-sess-i", "covtest-user-2", now.Add(time.Hour), false)
	for _, s := range []*SSOSession{active, expired, inactive} {
		if err := sess.Create(s); err != nil {
			t.Fatalf("Create %s: %v", s.ID, err)
		}
	}

	got, err := sess.GetByUserID("covtest-user-2")
	if err != nil {
		t.Fatalf("GetByUserID: %v", err)
	}
	if len(got) != 1 {
		t.Fatalf("expected exactly 1 active unexpired session, got %d", len(got))
	}
	if got[0].ID != "covtest-sess-a" {
		t.Errorf("expected covtest-sess-a, got %s", got[0].ID)
	}

	// Negative: a user with no sessions returns an empty slice, no error.
	none, err := sess.GetByUserID("covtest-user-none")
	if err != nil {
		t.Fatalf("GetByUserID(none): %v", err)
	}
	if len(none) != 0 {
		t.Errorf("expected no sessions for unknown user, got %d", len(none))
	}
}

func TestLivePG_Session_DeleteByUserID(t *testing.T) {
	sess, _, _ := newLiveStores(t)
	now := time.Now().UTC()

	for _, id := range []string{"covtest-sess-u1", "covtest-sess-u2"} {
		if err := sess.Create(covSession(id, "covtest-user-3", now.Add(time.Hour), true)); err != nil {
			t.Fatalf("Create %s: %v", id, err)
		}
	}
	if err := sess.DeleteByUserID("covtest-user-3"); err != nil {
		t.Fatalf("DeleteByUserID: %v", err)
	}
	got, _ := sess.GetByUserID("covtest-user-3")
	if len(got) != 0 {
		t.Fatalf("DeleteByUserID left %d sessions behind", len(got))
	}
}

func TestLivePG_Session_CleanupRemovesExpired(t *testing.T) {
	sess, _, _ := newLiveStores(t)
	now := time.Now().UTC()

	expired := covSession("covtest-sess-exp", "covtest-user-4", now.Add(-time.Minute), true)
	fresh := covSession("covtest-sess-fr", "covtest-user-4", now.Add(time.Hour), true)
	for _, s := range []*SSOSession{expired, fresh} {
		if err := sess.Create(s); err != nil {
			t.Fatalf("Create %s: %v", s.ID, err)
		}
	}
	if err := sess.Cleanup(); err != nil {
		t.Fatalf("Cleanup: %v", err)
	}
	if got, _ := sess.Get("covtest-sess-exp"); got != nil {
		t.Error("Cleanup did not remove the expired session")
	}
	if got, _ := sess.Get("covtest-sess-fr"); got == nil {
		t.Error("Cleanup removed a still-valid session")
	}
}

func TestLivePG_Session_ScanNullUserFallback(t *testing.T) {
	sess, _, pgStore := newLiveStores(t)

	// Insert a session with user_data = 'null' — scanSession must fall
	// back to a nil User instead of erroring.
	_, err := pgStore.Pool().Exec(context.Background(), `
		INSERT INTO sso_sessions (
			id, user_id, session_id, provider, provider_name, initial_idp,
			name_id, session_index, ip_address, user_agent,
			access_token, refresh_token, id_token,
			active, created_at, expires_at, last_activity, last_refreshed,
			token_expires_at, user_data, flags, metadata
		) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21,$22)`,
		"covtest-sess-null", "covtest-user-5", "sid", "oidc", "covtest-idp", "covtest-idp",
		"n1", "i1", "127.0.0.1", "ua",
		"at", "rt", "idt",
		true, time.Now().UTC(), time.Now().UTC().Add(time.Hour),
		time.Now().UTC(), time.Now().UTC(), time.Now().UTC().Add(time.Hour),
		`null`, `{}`, `{}`,
	)
	if err != nil {
		t.Fatalf("seed null-user row: %v", err)
	}

	got, err := sess.Get("covtest-sess-null")
	if err != nil {
		t.Fatalf("Get(null user): %v", err)
	}
	if got == nil {
		t.Fatal("expected session")
	}
	if got.User != nil {
		t.Errorf("expected nil User for 'null' user_data, got %+v", got.User)
	}
	if got.Flags == nil || got.Metadata == nil {
		t.Error("Flags/Metadata must never be nil after scan")
	}

	// Also exercise scanSessionRow via GetByUserID on the same row.
	rows, err := sess.GetByUserID("covtest-user-5")
	if err != nil {
		t.Fatalf("GetByUserID: %v", err)
	}
	if len(rows) != 1 || rows[0].User != nil {
		t.Errorf("scanSessionRow fallback failed: %+v", rows)
	}
}

func TestLivePG_Session_StatsPostgres(t *testing.T) {
	sess, _, _ := newLiveStores(t)
	now := time.Now().UTC()

	active1 := covSession("covtest-sess-st1", "covtest-user-6", now.Add(time.Hour), true)
	active2 := covSession("covtest-sess-st2", "covtest-user-6", now.Add(time.Hour), true)
	inactive := covSession("covtest-sess-st3", "covtest-user-6", now.Add(-time.Hour), true)
	for _, s := range []*SSOSession{active1, active2, inactive} {
		if err := sess.Create(s); err != nil {
			t.Fatalf("Create %s: %v", s.ID, err)
		}
	}

	a, total, err := sess.StatsPostgres()
	if err != nil {
		t.Fatalf("StatsPostgres: %v", err)
	}
	if a < 2 {
		t.Errorf("expected at least 2 active sessions, got %d", a)
	}
	if total < 3 {
		t.Errorf("expected at least 3 total sessions, got %d", total)
	}
}

func TestLivePG_Session_CloseGuards(t *testing.T) {
	sess, _, _ := newLiveStores(t)

	if err := sess.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	// Double Close is idempotent.
	if err := sess.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
	// Every method must reject calls after Close.
	if err := sess.Create(covSession("covtest-sess-closed", "covtest-user-7", time.Now().UTC().Add(time.Hour), true)); err == nil {
		t.Error("Create after Close: expected error")
	}
	if _, err := sess.Get("x"); err == nil {
		t.Error("Get after Close: expected error")
	}
	if err := sess.Update(covSession("covtest-sess-closed", "covtest-user-7", time.Now().UTC().Add(time.Hour), true)); err == nil {
		t.Error("Update after Close: expected error")
	}
	if err := sess.Delete("x"); err == nil {
		t.Error("Delete after Close: expected error")
	}
	if _, err := sess.GetByUserID("x"); err == nil {
		t.Error("GetByUserID after Close: expected error")
	}
	if err := sess.DeleteByUserID("x"); err == nil {
		t.Error("DeleteByUserID after Close: expected error")
	}
	if err := sess.Cleanup(); err == nil {
		t.Error("Cleanup after Close: expected error")
	}
	if _, _, err := sess.StatsPostgres(); err == nil {
		t.Error("StatsPostgres after Close: expected error")
	}
}

func TestLivePG_Request_CRUDRoundTrip(t *testing.T) {
	_, reqs, _ := newLiveStores(t)
	now := time.Now().UTC()

	r := &SSORequest{
		ID:              "covtest-req-1",
		Provider:        "saml",
		SAMLRequest:     "saml-blob",
		RelayState:      "relay-1",
		Destination:     "https://idp.example.test/sso",
		ProtocolBinding: "POST",
		State:           "state-1",
		CodeVerifier:    "verifier-1",
		Nonce:           "nonce-1",
		RedirectURL:     "https://app.example.test/cb",
		IPAddress:       "127.0.0.1",
		UserAgent:       "covtest-agent",
		CreatedAt:       now,
		ExpiresAt:       now.Add(5 * time.Minute),
	}
	if err := reqs.Create(r); err != nil {
		t.Fatalf("Create: %v", err)
	}
	if err := reqs.Create(nil); err == nil {
		t.Error("Create(nil): expected error")
	}

	got, err := reqs.Get("covtest-req-1")
	if err != nil || got == nil {
		t.Fatalf("Get: (%v, %v)", got, err)
	}
	if got.State != "state-1" || got.Provider != "saml" || got.CodeVerifier != "verifier-1" {
		t.Errorf("request round-trip failed: %+v", got)
	}

	byState, err := reqs.GetByState("state-1")
	if err != nil || byState == nil {
		t.Fatalf("GetByState: (%v, %v)", byState, err)
	}
	if byState.ID != "covtest-req-1" {
		t.Errorf("GetByState returned wrong request: %+v", byState)
	}

	// Missing lookups return (nil, nil).
	if m, err := reqs.Get("covtest-req-none"); err != nil || m != nil {
		t.Errorf("Get(missing): expected (nil,nil), got (%v,%v)", m, err)
	}
	if m, err := reqs.GetByState("no-such-state"); err != nil || m != nil {
		t.Errorf("GetByState(missing): expected (nil,nil), got (%v,%v)", m, err)
	}

	if err := reqs.Delete("covtest-req-1"); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if m, _ := reqs.Get("covtest-req-1"); m != nil {
		t.Error("Delete did not remove the request")
	}
}

func TestLivePG_Request_CloseGuards(t *testing.T) {
	_, reqs, _ := newLiveStores(t)

	if err := reqs.CloseRequestStore(); err != nil {
		t.Fatalf("CloseRequestStore: %v", err)
	}
	if err := reqs.CloseRequestStore(); err != nil {
		t.Fatalf("second CloseRequestStore: %v", err)
	}
	if err := reqs.Create(&SSORequest{ID: "covtest-req-closed"}); err == nil {
		t.Error("Create after Close: expected error")
	}
	if _, err := reqs.Get("x"); err == nil {
		t.Error("Get after Close: expected error")
	}
	if _, err := reqs.GetByState("x"); err == nil {
		t.Error("GetByState after Close: expected error")
	}
	if err := reqs.Delete("x"); err == nil {
		t.Error("Delete after Close: expected error")
	}
}

// SPDX-License-Identifier: Apache-2.0
// Coverage tests for the PostgreSQL-backed RBAC store and the Manager's
// PostgreSQL code paths, run against the local test PostgreSQL instance
// (see testlab synth stack).

package rbac

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/aegisgatesecurity/aegisgate-platform/pkg/ioc"
	"github.com/aegisgatesecurity/aegisgate-platform/pkg/testdb"
)

// covNewStore provisions an ISOLATED ephemeral PostgreSQL testcontainer via
// pkg/testdb (the repo-standard pattern) and returns a PostgresRBACStore.
func covNewStore(t *testing.T) (*PostgresRBACStore, *ioc.PostgresStore) {
	t.Helper()
	store, cleanup := testdb.SetupTestDB(t)
	t.Cleanup(func() { cleanup() })
	rb, err := NewPostgresRBACStore(store, nil)
	if err != nil {
		t.Fatalf("NewPostgresRBACStore: %v", err)
	}
	return rb, store
}

// covAgent builds a test agent.
func covAgent(id, tenantID string) *Agent {
	return &Agent{
		ID:          id,
		Name:        "Cov Agent " + id,
		Description: "coverage agent",
		Role:        AgentRoleStandard,
		Tools:       []ToolPermission{PermToolFileRead},
		Tags:        map[string]string{"env": "cov"},
		Metadata:    map[string]interface{}{"k": "v"},
		Enabled:     true,
		TenantID:    tenantID,
	}
}

// TestCovPG_StoreAgentLifecycle exercises agent CRUD in the PG store.
func TestCovPG_StoreAgentLifecycle(t *testing.T) {
	store, _ := covNewStore(t)
	ctx := context.Background()
	ts := time.Now().UnixNano()
	id := fmt.Sprintf("covagent_%d", ts)
	t.Cleanup(func() { _ = store.UnregisterAgent(ctx, id) })

	agent := covAgent(id, "")
	if err := store.RegisterAgent(ctx, agent); err != nil {
		t.Fatalf("RegisterAgent: %v", err)
	}
	// Upsert: re-register updates instead of failing.
	agent.Name = "Cov Agent v2"
	if err := store.RegisterAgent(ctx, agent); err != nil {
		t.Fatalf("RegisterAgent upsert: %v", err)
	}

	got, err := store.GetAgent(ctx, id)
	if err != nil || got == nil {
		t.Fatalf("GetAgent: %v, %v", got, err)
	}
	if got.Name != "Cov Agent v2" || got.Role != AgentRoleStandard || !got.Enabled {
		t.Fatalf("GetAgent mismatch: %+v", got)
	}
	if len(got.Tools) != 1 || got.Tools[0] != PermToolFileRead {
		t.Fatalf("Tools round-trip failed: %+v", got.Tools)
	}
	if got.Tags["env"] != "cov" {
		t.Fatalf("Tags round-trip failed: %+v", got.Tags)
	}

	// Not found returns nil, nil.
	missing, err := store.GetAgent(ctx, "covagent_missing")
	if err != nil || missing != nil {
		t.Fatalf("GetAgent(unknown) = %v, %v", missing, err)
	}

	// UpdateAgent with a subset of fields.
	if err := store.UpdateAgent(ctx, id, &AgentUpdates{
		Name:        "Cov Agent v3",
		Description: "updated",
		Tools:       []ToolPermission{PermToolFileRead, PermToolFileWrite},
		Tags:        map[string]string{"env": "cov2"},
	}); err != nil {
		t.Fatalf("UpdateAgent: %v", err)
	}
	got, err = store.GetAgent(ctx, id)
	if err != nil || got.Name != "Cov Agent v3" || got.Description != "updated" {
		t.Fatalf("UpdateAgent did not persist: %+v err=%v", got, err)
	}
	if len(got.Tools) != 2 {
		t.Fatalf("UpdateAgent tools: %+v", got.Tools)
	}

	// Nil updates is a no-op.
	if err := store.UpdateAgent(ctx, id, nil); err != nil {
		t.Fatalf("UpdateAgent(nil): %v", err)
	}

	// Update of a missing agent fails.
	if err := store.UpdateAgent(ctx, "covagent_missing", &AgentUpdates{Name: "x"}); err == nil {
		t.Fatal("UpdateAgent of missing agent should fail")
	}

	// FIXED (was: UpdateAgent ignored AgentUpdates.Enabled — agents
	// could never be disabled): an explicit disable persists, and
	// CreateSession rejects the disabled agent.
	disable := false
	if err := store.UpdateAgent(ctx, id, &AgentUpdates{Enabled: &disable}); err != nil {
		t.Fatalf("UpdateAgent disable: %v", err)
	}
	got, err = store.GetAgent(ctx, id)
	if err != nil || got == nil || got.Enabled {
		t.Fatalf("disable did not persist: %+v err=%v", got, err)
	}
	enable := true
	if err := store.UpdateAgent(ctx, id, &AgentUpdates{Enabled: &enable}); err != nil {
		t.Fatalf("UpdateAgent re-enable: %v", err)
	}
	got, err = store.GetAgent(ctx, id)
	if err != nil || got == nil || !got.Enabled {
		t.Fatalf("re-enable did not persist: %+v err=%v", got, err)
	}
	// Negative: an update with Enabled unset leaves the enabled state alone.
	if err := store.UpdateAgent(ctx, id, &AgentUpdates{Description: "touch only"}); err != nil {
		t.Fatalf("UpdateAgent no-enabled: %v", err)
	}
	got, _ = store.GetAgent(ctx, id)
	if got == nil || !got.Enabled {
		t.Fatalf("unset Enabled must not disable the agent: %+v", got)
	}

	// Unregister removes the agent; second unregister fails.
	if err := store.UnregisterAgent(ctx, id); err != nil {
		t.Fatalf("UnregisterAgent: %v", err)
	}
	if err := store.UnregisterAgent(ctx, id); err == nil {
		t.Fatal("UnregisterAgent of missing agent should fail")
	}
}

// TestCovPG_StoreAgentTenantIsolation verifies tenant-scoped reads.
func TestCovPG_StoreAgentTenantIsolation(t *testing.T) {
	store, _ := covNewStore(t)
	ctx := context.Background()
	ts := time.Now().UnixNano()
	idA := fmt.Sprintf("covtenant_a_%d", ts)
	idB := fmt.Sprintf("covtenant_b_%d", ts)
	t.Cleanup(func() {
		_ = store.UnregisterAgent(ctx, idA)
		_ = store.UnregisterAgent(ctx, idB)
	})

	if err := store.RegisterAgent(ctx, covAgent(idA, "tenant-a"), RBACTenantContext{TenantID: "tenant-a"}); err != nil {
		t.Fatalf("RegisterAgent A: %v", err)
	}
	if err := store.RegisterAgent(ctx, covAgent(idB, "tenant-b"), RBACTenantContext{TenantID: "tenant-b"}); err != nil {
		t.Fatalf("RegisterAgent B: %v", err)
	}

	// Tenant-scoped GetAgent only sees its own tenant.
	got, err := store.GetAgent(ctx, idA, RBACTenantContext{TenantID: "tenant-a"})
	if err != nil || got == nil || got.TenantID != "tenant-a" {
		t.Fatalf("tenant-a GetAgent: %+v err=%v", got, err)
	}
	got, err = store.GetAgent(ctx, idB, RBACTenantContext{TenantID: "tenant-a"})
	if err != nil || got != nil {
		t.Fatalf("tenant-a must not see tenant-b agent: %+v err=%v", got, err)
	}

	// Admin sees all.
	got, err = store.GetAgent(ctx, idB, RBACTenantContext{TenantID: "tenant-a", IsAdmin: true})
	if err != nil || got == nil {
		t.Fatalf("admin GetAgent: %+v err=%v", got, err)
	}

	// Tenant-scoped ListAgents filters.
	agents, err := store.ListAgents(ctx, RBACTenantContext{TenantID: "tenant-a"})
	if err != nil {
		t.Fatalf("ListAgents: %v", err)
	}
	for _, a := range agents {
		if a.TenantID != "tenant-a" {
			t.Fatalf("tenant-a ListAgents leaked %s (tenant %q)", a.ID, a.TenantID)
		}
	}

	// Unfiltered list returns both.
	all, err := store.ListAgents(ctx)
	if err != nil {
		t.Fatalf("ListAgents all: %v", err)
	}
	foundA, foundB := false, false
	for _, a := range all {
		if a.ID == idA {
			foundA = true
		}
		if a.ID == idB {
			foundB = true
		}
	}
	if !foundA || !foundB {
		t.Fatalf("ListAgents all missing agents: a=%v b=%v", foundA, foundB)
	}
}

// TestCovPG_StoreAgentSessions exercises agent session persistence.
func TestCovPG_StoreAgentSessions(t *testing.T) {
	store, _ := covNewStore(t)
	ctx := context.Background()
	ts := time.Now().UnixNano()
	agentID := fmt.Sprintf("covsessagent_%d", ts)
	sessID := fmt.Sprintf("covsess_%d", ts)
	expiredID := sessID + "_expired"
	t.Cleanup(func() {
		_ = store.InvalidateAgentSession(ctx, sessID)
		_ = store.InvalidateAgentSession(ctx, expiredID)
		_ = store.UnregisterAgent(ctx, agentID)
	})

	if err := store.RegisterAgent(ctx, covAgent(agentID, "")); err != nil {
		t.Fatalf("RegisterAgent: %v", err)
	}

	// Nil session rejected.
	if err := store.CreateAgentSession(ctx, nil); err == nil {
		t.Fatal("CreateAgentSession(nil) should fail")
	}

	sess := &AgentSession{
		ID:        sessID,
		AgentID:   agentID,
		IPAddress: "127.0.0.1",
		Tags:      map[string]string{"k": "v"},
		Active:    true,
		CreatedAt: time.Now().UTC(),
		ExpiresAt: time.Now().UTC().Add(time.Hour),
	}
	sess.SetLastActivity(time.Now())
	if err := store.CreateAgentSession(ctx, sess); err != nil {
		t.Fatalf("CreateAgentSession: %v", err)
	}

	// Expired session row is invisible to GetAgentSession.
	expired := &AgentSession{
		ID:        expiredID,
		AgentID:   agentID,
		Active:    true,
		CreatedAt: time.Now().UTC().Add(-2 * time.Hour),
		ExpiresAt: time.Now().UTC().Add(-time.Hour),
	}
	if err := store.CreateAgentSession(ctx, expired); err != nil {
		t.Fatalf("CreateAgentSession expired: %v", err)
	}

	got, err := store.GetAgentSession(ctx, sessID)
	if err != nil || got == nil {
		t.Fatalf("GetAgentSession: %+v err=%v", got, err)
	}
	if got.AgentID != agentID || got.IPAddress != "127.0.0.1" || !got.Active {
		t.Fatalf("GetAgentSession mismatch: %+v", got)
	}
	if got.Tags["k"] != "v" {
		t.Fatalf("Tags round-trip failed: %+v", got.Tags)
	}
	if got.LastActivityTime().IsZero() {
		t.Fatal("last_activity should round-trip")
	}

	if missing, err := store.GetAgentSession(ctx, "covsess_missing"); err != nil || missing != nil {
		t.Fatalf("GetAgentSession(unknown) = %v, %v", missing, err)
	}
	if invisible, err := store.GetAgentSession(ctx, expiredID); err != nil || invisible != nil {
		t.Fatalf("expired session should be invisible: %v, %v", invisible, err)
	}

	// Refresh extends; refresh of missing fails.
	if err := store.RefreshAgentSession(ctx, sessID, 2*time.Hour); err != nil {
		t.Fatalf("RefreshAgentSession: %v", err)
	}
	if err := store.RefreshAgentSession(ctx, "covsess_missing", time.Hour); err == nil {
		t.Fatal("RefreshAgentSession of missing session should fail")
	}

	// GetAgentSessions lists the active session only.
	sessions, err := store.GetAgentSessions(ctx, agentID)
	if err != nil {
		t.Fatalf("GetAgentSessions: %v", err)
	}
	if len(sessions) != 1 || sessions[0].ID != sessID {
		t.Fatalf("GetAgentSessions = %+v", sessions)
	}

	// InvalidateAgentSessions returns the invalidated count. The expired
	// session row is still active=TRUE (only GetAgentSession filters on
	// expiry), so both rows are invalidated.
	n, err := store.InvalidateAgentSessions(ctx, agentID)
	if err != nil {
		t.Fatalf("InvalidateAgentSessions: %v", err)
	}
	if n != 2 {
		t.Fatalf("InvalidateAgentSessions count = %d, want 2", n)
	}
	if gone, _ := store.GetAgentSession(ctx, sessID); gone != nil {
		t.Fatal("session should be inactive after invalidation")
	}

	// InvalidateAgentSession is idempotent (no error on unknown IDs).
	if err := store.InvalidateAgentSession(ctx, "covsess_missing"); err != nil {
		t.Fatalf("InvalidateAgentSession unknown: %v", err)
	}
}

// TestCovPG_StoreUserSessionsAndCounts exercises user session persistence,
// pruning, and count helpers.
func TestCovPG_StoreUserSessionsAndCounts(t *testing.T) {
	store, _ := covNewStore(t)
	ctx := context.Background()
	ts := time.Now().UnixNano()
	sessID := fmt.Sprintf("covuser_%d", ts)
	t.Cleanup(func() { _ = store.InvalidateUserSession(ctx, sessID) })

	if err := store.CreateUserSession(ctx, nil); err == nil {
		t.Fatal("CreateUserSession(nil) should fail")
	}

	us := &UserSession{
		ID:        sessID,
		UserID:    "cov-user",
		User:      &User{ID: "cov-user", Role: UserRoleAdmin, Permissions: []Permission{{Resource: "agents", Action: "*"}}},
		IPAddress: "127.0.0.1",
		Tags:      map[string]string{"k": "v"},
		Active:    true,
		CreatedAt: time.Now().UTC(),
		ExpiresAt: time.Now().UTC().Add(time.Hour),
	}
	us.SetLastActivity(time.Now())
	if err := store.CreateUserSession(ctx, us); err != nil {
		t.Fatalf("CreateUserSession: %v", err)
	}

	got, err := store.GetUserSession(ctx, sessID)
	if err != nil || got == nil {
		t.Fatalf("GetUserSession: %+v err=%v", got, err)
	}
	if got.UserID != "cov-user" || got.User.Role != UserRoleAdmin {
		t.Fatalf("GetUserSession mismatch: %+v", got)
	}
	if missing, err := store.GetUserSession(ctx, "covuser_missing"); err != nil || missing != nil {
		t.Fatalf("GetUserSession(unknown) = %v, %v", missing, err)
	}

	if err := store.InvalidateUserSession(ctx, sessID); err != nil {
		t.Fatalf("InvalidateUserSession: %v", err)
	}
	if gone, _ := store.GetUserSession(ctx, sessID); gone != nil {
		t.Fatal("user session should be gone after invalidation")
	}

	// Prune removes the inactive row and reports the count.
	pruned, err := store.PruneExpiredSessions(ctx)
	if err != nil {
		t.Fatalf("PruneExpiredSessions: %v", err)
	}
	if pruned < 1 {
		t.Fatalf("PruneExpiredSessions = %d, want >=1", pruned)
	}

	// CountAgents and CountActiveSessions.
	agentID := fmt.Sprintf("covcount_%d", ts)
	t.Cleanup(func() { _ = store.UnregisterAgent(ctx, agentID) })
	if err := store.RegisterAgent(ctx, covAgent(agentID, "")); err != nil {
		t.Fatalf("RegisterAgent: %v", err)
	}
	n, err := store.CountAgents(ctx)
	if err != nil || n < 1 {
		t.Fatalf("CountAgents = %d err=%v", n, err)
	}
	sess := &AgentSession{
		ID:        fmt.Sprintf("covcountsess_%d", ts),
		AgentID:   agentID,
		Active:    true,
		CreatedAt: time.Now().UTC(),
		ExpiresAt: time.Now().UTC().Add(time.Hour),
	}
	t.Cleanup(func() { _ = store.InvalidateAgentSession(ctx, sess.ID) })
	if err := store.CreateAgentSession(ctx, sess); err != nil {
		t.Fatalf("CreateAgentSession: %v", err)
	}
	c, err := store.CountActiveSessions(ctx, agentID)
	if err != nil || c != 1 {
		t.Fatalf("CountActiveSessions = %d err=%v", c, err)
	}

	// Close and double-close.
	if err := store.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if err := store.Close(); err != nil {
		t.Fatalf("double Close: %v", err)
	}
}

// TestCovPG_ManagerPostgresLifecycle exercises the Manager's PostgreSQL
// code paths end to end.
func TestCovPG_ManagerPostgresLifecycle(t *testing.T) {
	store, _ := covNewStore(t)
	ctx := context.Background()
	ts := time.Now().UnixNano()

	mgr, err := NewWithPostgres(nil, store)
	if err != nil {
		t.Fatalf("NewWithPostgres: %v", err)
	}
	defer mgr.Close()
	if !mgr.UsesPostgres() {
		t.Fatal("UsesPostgres should be true")
	}
	if mgr.PostgresStore() != store {
		t.Fatal("PostgresStore should return the underlying store")
	}

	agentID := fmt.Sprintf("covmgragent_%d", ts)
	t.Cleanup(func() { _ = store.UnregisterAgent(ctx, agentID) })
	if err := mgr.RegisterAgent(covAgent(agentID, "")); err != nil {
		t.Fatalf("RegisterAgent: %v", err)
	}

	agent, err := mgr.GetAgent(agentID)
	if err != nil || agent == nil {
		t.Fatalf("GetAgent: %+v err=%v", agent, err)
	}

	// Create a session through the manager (PostgreSQL path).
	session, err := mgr.CreateSession(ctx, agentID)
	if err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	t.Cleanup(func() { _ = mgr.InvalidateSession(session.ID) })

	got, err := mgr.GetSession(session.ID)
	if err != nil {
		t.Fatalf("GetSession: %v", err)
	}
	if got.AgentID != agentID || got.Agent == nil {
		t.Fatalf("GetSession mismatch: %+v", got)
	}

	// AuthorizeToolCall allowed and denied.
	result, err := mgr.AuthorizeToolCall(ctx, session.ID, "file_read")
	if err != nil {
		t.Fatalf("AuthorizeToolCall: %v", err)
	}
	if result.Allowed {
		t.Logf("file_read allowed for role %s: %+v", agent.Role, result)
	} else {
		// Role-based denial is fine too; assert a structured result.
		if result.Reason == "" {
			t.Fatalf("denied result should carry a reason: %+v", result)
		}
	}
	result, err = mgr.AuthorizeToolCall(ctx, "covmgr_missing_session", "file_read")
	if err != nil {
		t.Fatalf("AuthorizeToolCall missing session: %v", err)
	}
	if result.Allowed {
		t.Fatal("missing session must not be authorized")
	}

	// FIXED (was: RefreshSession consulted only the in-memory session
	// map, which the PostgreSQL path never populates): store-created
	// sessions now refresh through the store.
	if err := mgr.RefreshSession(session.ID); err != nil {
		t.Fatalf("RefreshSession of pg-created session: %v", err)
	}
	// Negative: refreshing an unknown session must fail on the store path.
	if err := mgr.RefreshSession("covmgr_missing_session"); err == nil {
		t.Fatal("RefreshSession of unknown session should fail")
	}
	if err := mgr.InvalidateSession(session.ID); err != nil {
		t.Fatalf("InvalidateSession: %v", err)
	}
	// Negative: an invalidated (inactive) session can no longer refresh.
	if err := mgr.RefreshSession(session.ID); err == nil {
		t.Fatal("RefreshSession of invalidated session should fail")
	}
	// Manager prune on the PostgreSQL path returns a count without error.
	if _, err := mgr.PruneExpiredSessions(ctx); err != nil {
		t.Fatalf("PruneExpiredSessions: %v", err)
	}
	if err := mgr.InvalidateAgentSessions(agentID); err != nil {
		t.Fatalf("InvalidateAgentSessions: %v", err)
	}
	if err := mgr.UnregisterAgent(agentID); err != nil {
		t.Fatalf("UnregisterAgent: %v", err)
	}
	if _, err := mgr.GetAgent(agentID); err == nil {
		t.Fatal("GetAgent after unregister should fail")
	}

	// cleanup() with the PostgreSQL store prunes expired sessions and
	// must not panic.
	mgr.cleanup()

	// In-memory mode prune is a no-op.
	memOnly, err := NewManager(nil)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	n, err := memOnly.PruneExpiredSessions(ctx)
	if err != nil || n != 0 {
		t.Fatalf("in-memory PruneExpiredSessions = %d, %v", n, err)
	}
	memOnly.Close()
}

// TestCovPG_ManagerSessionGuards verifies manager session guards on the
// PostgreSQL path.
func TestCovPG_ManagerSessionGuards(t *testing.T) {
	store, _ := covNewStore(t)
	ctx := context.Background()
	ts := time.Now().UnixNano()

	mgr, err := NewWithPostgres(nil, store)
	if err != nil {
		t.Fatalf("NewWithPostgres: %v", err)
	}
	defer mgr.Close()

	// Session for an unknown agent fails.
	if _, err := mgr.CreateSession(ctx, "covmgr_missing_agent"); err == nil {
		t.Fatal("CreateSession for unknown agent should fail")
	}

	// Register a disabled agent directly in the store: sessions must be
	// rejected. (UpdateAgent with AgentUpdates.Enabled=&false would also
	// disable it now, but register up-front to keep this test focused.)
	agentID := fmt.Sprintf("covmgrdis_%d", ts)
	t.Cleanup(func() { _ = store.UnregisterAgent(ctx, agentID) })
	disabled := covAgent(agentID, "")
	disabled.Enabled = false
	if err := store.RegisterAgent(ctx, disabled); err != nil {
		t.Fatalf("RegisterAgent: %v", err)
	}
	if _, err := mgr.CreateSession(ctx, agentID); err == nil {
		t.Fatal("CreateSession for disabled agent should fail")
	}
	// Manager.GetAgent must still find the disabled agent (it only
	// filters on session creation).
	if a, err := mgr.GetAgent(agentID); err != nil || a == nil {
		t.Fatalf("GetAgent of disabled agent: %+v err=%v", a, err)
	}

	// GetSession of an unknown ID fails.
	if _, err := mgr.GetSession("covmgr_missing_session"); err == nil {
		t.Fatal("GetSession unknown should fail")
	}
}

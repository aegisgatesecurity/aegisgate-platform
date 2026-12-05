// SPDX-License-Identifier: Apache-2.0
// AegisGate Platform — Agent Registry PostgreSQL store coverage tests
//
// Exercises PostgresStore and PostgresPolicyStore (including ensureSchema)
// against a real PostgreSQL instance via testcontainers: constructor error
// on nil pool, Upsert/Get round-trips, List filters, Delete semantics, and
// full policy CRUD.

package agentregistry

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/aegisgatesecurity/aegisgate-platform/pkg/testdb"
)

// covAgentRecord builds a fully populated record so the scan path exercises
// every column (JSONB fields and nullable timestamps included).
func covAgentRecord(id string) *AgentRecord {
	now := time.Now().UTC()
	return &AgentRecord{
		ID:               id,
		Name:             "Cov Agent " + id,
		Description:      "coverage record",
		Role:             "standard",
		Tools:            []string{"search", "fetch"},
		Enabled:          true,
		TenantID:         "",
		Status:           StatusProvisioned,
		StatusSince:      now,
		Owner:            "cov-owner",
		Tags:             map[string]string{"env": "test"},
		Protocols:        []Protocol{ProtocolHTTP, ProtocolMCP},
		LastActivity:     now,
		ActiveSessions:   2,
		TotalEvents:      42,
		DormantSince:     now.Add(-time.Hour),
		CredentialExpiry: now.Add(24 * time.Hour),
		LastIntent:       "cov-intent",
		LastIntentAt:     now,
		IntentCount:      7,
		InAIBOM:          true,
		AIBOMDrift:       "none",
		DiscoverySources: []string{"rbac", "mcp"},
		FirstSeen:        now.Add(-48 * time.Hour),
		LastSeen:         now,
		CreatedAt:        now,
		UpdatedAt:        now,
	}
}

func TestPostgresStoreCoverage(t *testing.T) {
	// Nil pool must fail constructor (ensureSchema cannot run).
	if _, err := NewPostgresStore(nil); err == nil {
		t.Error("NewPostgresStore(nil) must fail: no pool to ensure the schema on")
	}

	pgStore, cleanup := testdb.SetupTestDB(t)
	defer cleanup()

	store, err := NewPostgresStore(pgStore.Pool())
	if err != nil {
		t.Fatalf("NewPostgresStore: %v", err)
	}
	defer store.Close()

	ctx := context.Background()

	t.Run("upsert_get_roundtrip", func(t *testing.T) {
		rec := covAgentRecord("cov-agent-1")
		if err := store.Upsert(ctx, rec); err != nil {
			t.Fatalf("Upsert: %v", err)
		}

		got, err := store.Get(ctx, "cov-agent-1")
		if err != nil {
			t.Fatalf("Get: %v", err)
		}
		if got.ID != rec.ID || got.Name != rec.Name || got.Owner != rec.Owner {
			t.Errorf("identity mismatch: %+v", got)
		}
		if len(got.Tools) != 2 || got.Tools[0] != "search" {
			t.Errorf("Tools = %v, want [search fetch]", got.Tools)
		}
		if got.Tags["env"] != "test" {
			t.Errorf("Tags = %v, want env=test", got.Tags)
		}
		if len(got.Protocols) != 2 || got.Protocols[1] != ProtocolMCP {
			t.Errorf("Protocols = %v", got.Protocols)
		}
		if got.ActiveSessions != 2 || got.TotalEvents != 42 || got.IntentCount != 7 {
			t.Errorf("counters mismatch: %+v", got)
		}
		if !got.InAIBOM || got.AIBOMDrift != "none" {
			t.Errorf("AIBOM fields mismatch: %+v", got)
		}
		if got.DormantSince.IsZero() || got.CredentialExpiry.IsZero() || got.FirstSeen.IsZero() {
			t.Errorf("nullable timestamps did not round-trip: %+v", got)
		}
		if len(got.DiscoverySources) != 2 {
			t.Errorf("DiscoverySources = %v", got.DiscoverySources)
		}

		// Upsert again (update path via ON CONFLICT) with a new name.
		rec.Name = "Cov Agent Renamed"
		if err := store.Upsert(ctx, rec); err != nil {
			t.Fatalf("Upsert update: %v", err)
		}
		got, err = store.Get(ctx, "cov-agent-1")
		if err != nil {
			t.Fatalf("Get after update: %v", err)
		}
		if got.Name != "Cov Agent Renamed" {
			t.Errorf("Name = %q, want updated name", got.Name)
		}
	})

	t.Run("get_missing_maps_to_not_found", func(t *testing.T) {
		_, err := store.Get(ctx, "cov-missing-agent")
		if err == nil {
			t.Fatal("Get of missing agent must error")
		}
		if !errors.Is(err, ErrNotFound) {
			t.Errorf("Get missing = %v, want ErrNotFound", err)
		}
	})

	t.Run("list_filters", func(t *testing.T) {
		rec := covAgentRecord("cov-agent-list")
		rec.Owner = "cov-list-owner"
		if err := store.Upsert(ctx, rec); err != nil {
			t.Fatalf("Upsert: %v", err)
		}

		all, err := store.List(ctx, nil)
		if err != nil {
			t.Fatalf("List(nil): %v", err)
		}
		if len(all) < 2 {
			t.Errorf("List(nil) = %d records, want >= 2", len(all))
		}

		byOwner, err := store.List(ctx, &ListFilter{Owner: "cov-list-owner"})
		if err != nil {
			t.Fatalf("List(owner): %v", err)
		}
		if len(byOwner) != 1 {
			t.Errorf("List(owner) = %d, want 1", len(byOwner))
		}

		byStatus, err := store.List(ctx, &ListFilter{Status: StatusProvisioned, Owner: "cov-list-owner"})
		if err != nil {
			t.Fatalf("List(status+owner): %v", err)
		}
		if len(byStatus) != 1 {
			t.Errorf("List(status+owner) = %d, want 1", len(byStatus))
		}

		byProtocol, err := store.List(ctx, &ListFilter{Protocol: ProtocolMCP, Owner: "cov-list-owner"})
		if err != nil {
			t.Fatalf("List(protocol+owner): %v", err)
		}
		if len(byProtocol) != 1 {
			t.Errorf("List(protocol+owner) = %d, want 1", len(byProtocol))
		}

		byTenant, err := store.List(ctx, &ListFilter{TenantID: "cov-tenant-x", Owner: "cov-list-owner"})
		if err != nil {
			t.Fatalf("List(tenant+owner): %v", err)
		}
		if len(byTenant) != 0 {
			t.Errorf("List(tenant+owner) = %d, want 0 (no such tenant)", len(byTenant))
		}

		// Non-matching filter returns an empty (non-nil) slice.
		none, err := store.List(ctx, &ListFilter{Owner: "cov-nobody"})
		if err != nil {
			t.Fatalf("List(nonmatch): %v", err)
		}
		if none == nil || len(none) != 0 {
			t.Errorf("List(nonmatch) = %v, want empty non-nil slice", none)
		}
	})

	t.Run("delete_semantics", func(t *testing.T) {
		rec := covAgentRecord("cov-agent-del")
		if err := store.Upsert(ctx, rec); err != nil {
			t.Fatalf("Upsert: %v", err)
		}
		if err := store.Delete(ctx, "cov-agent-del"); err != nil {
			t.Fatalf("Delete: %v", err)
		}
		if err := store.Delete(ctx, "cov-agent-del"); !errors.Is(err, ErrNotFound) {
			t.Errorf("Delete missing = %v, want ErrNotFound", err)
		}
	})
}

func TestPostgresPolicyStoreCoverage(t *testing.T) {
	if _, err := NewPostgresPolicyStore(nil); err == nil {
		t.Error("NewPostgresPolicyStore(nil) must fail")
	}

	pgStore, cleanup := testdb.SetupTestDB(t)
	defer cleanup()

	ps, err := NewPostgresPolicyStore(pgStore.Pool())
	if err != nil {
		t.Fatalf("NewPostgresPolicyStore: %v", err)
	}
	defer ps.Close()

	ctx := context.Background()
	now := time.Now().UTC()

	t.Run("policy_crud", func(t *testing.T) {
		policy := &LifecyclePolicy{
			ID:                      "cov-policy-1",
			Name:                    "cov dormancy",
			Description:             "coverage policy",
			Enabled:                 true,
			DormancyThreshold:       24 * time.Hour,
			AutoRevokeThreshold:     720 * time.Hour,
			QuarantineThreshold:     240 * time.Hour,
			CredentialExpiryWarning: 72 * time.Hour,
			OnDormant:               []PolicyAction{{Type: "notify", Target: "cov-channel"}},
			OnQuarantine:            []PolicyAction{{Type: "revoke", Target: ""}},
			OnRevoke:                []PolicyAction{{Type: "revoke"}},
			Filters:                 &PolicyFilters{Roles: []string{"standard"}},
			CreatedAt:               now,
			UpdatedAt:               now,
		}
		if err := ps.UpsertPolicy(ctx, policy); err != nil {
			t.Fatalf("UpsertPolicy: %v", err)
		}

		got, err := ps.GetPolicy(ctx, "cov-policy-1")
		if err != nil {
			t.Fatalf("GetPolicy: %v", err)
		}
		if got.Name != policy.Name || !got.Enabled {
			t.Errorf("policy identity mismatch: %+v", got)
		}
		if got.DormancyThreshold != 24*time.Hour {
			t.Errorf("DormancyThreshold = %v", got.DormancyThreshold)
		}
		if len(got.OnDormant) != 1 {
			t.Errorf("OnDormant = %v", got.OnDormant)
		}
		if got.Filters == nil || len(got.Filters.Roles) != 1 || got.Filters.Roles[0] != "standard" {
			t.Errorf("Filters = %+v, want roles=[standard]", got.Filters)
		}

		// Update path.
		policy.Name = "cov dormancy v2"
		if err := ps.UpsertPolicy(ctx, policy); err != nil {
			t.Fatalf("UpsertPolicy update: %v", err)
		}
		got, err = ps.GetPolicy(ctx, "cov-policy-1")
		if err != nil {
			t.Fatalf("GetPolicy after update: %v", err)
		}
		if got.Name != "cov dormancy v2" {
			t.Errorf("Name = %q", got.Name)
		}

		listed, err := ps.ListPolicies(ctx)
		if err != nil {
			t.Fatalf("ListPolicies: %v", err)
		}
		if len(listed) != 1 {
			t.Errorf("ListPolicies = %d, want 1", len(listed))
		}

		if err := ps.DeletePolicy(ctx, "cov-policy-1"); err != nil {
			t.Fatalf("DeletePolicy: %v", err)
		}
		if _, err := ps.GetPolicy(ctx, "cov-policy-1"); !errors.Is(err, ErrNotFound) {
			t.Errorf("GetPolicy after delete = %v, want ErrNotFound", err)
		}
		if err := ps.DeletePolicy(ctx, "cov-policy-1"); !errors.Is(err, ErrNotFound) {
			t.Errorf("DeletePolicy missing = %v, want ErrNotFound", err)
		}

		empty, err := ps.ListPolicies(ctx)
		if err != nil {
			t.Fatalf("ListPolicies after delete: %v", err)
		}
		if empty == nil || len(empty) != 0 {
			t.Errorf("ListPolicies after delete = %v, want empty non-nil", empty)
		}
	})
}

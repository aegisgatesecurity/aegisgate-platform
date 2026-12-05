// SPDX-License-Identifier: Apache-2.0
// Coverage tests for the PostgreSQL incident/playbook/detection-rule stores
// against the local test PostgreSQL instance (see testlab synth stack).

package incident

import (
	"context"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

// covPGURL returns the PostgreSQL URL used by these unit tests.
func covPGURL() string {
	if u := os.Getenv("TEST_DATABASE_URL"); u != "" {
		return u
	}
	return "postgres://aegisgate:aegisgate_test_pass@localhost:5433/aegisgate_test?sslmode=disable"
}

// covPool connects to the test database.
func covPool(t *testing.T) *pgxpool.Pool {
	t.Helper()
	pool, err := pgxpool.New(context.Background(), covPGURL())
	if err != nil {
		t.Fatalf("pgxpool.New: %v", err)
	}
	t.Cleanup(pool.Close)
	return pool
}

// covIncident builds a fully populated incident for round-trip tests.
func covIncident(id string) *Incident {
	now := time.Now().UTC().Truncate(time.Microsecond)
	return &Incident{
		ID:          id,
		Title:       "Cov incident " + id,
		Description: "coverage test incident",
		Severity:    SeverityHigh,
		Status:      StatusNew,
		Source:      SourceAutoRule,
		SessionID:   "cov-session",
		AgentID:     "cov-agent",
		Tags:        []string{"cov", "test"},
		Metadata:    map[string]string{"env": "cov"},
		TenantID:    "",
		CreatedAt:   now,
		UpdatedAt:   now,
	}
}

// TestCovPG_IncidentStoreCRUD exercises the incident store lifecycle.
func TestCovPG_IncidentStoreCRUD(t *testing.T) {
	pool := covPool(t)
	store := NewPostgresIncidentStore(pool)
	ctx := context.Background()
	id := fmt.Sprintf("covinc_%d", time.Now().UnixNano())
	t.Cleanup(func() { _, _ = pool.Exec(ctx, `DELETE FROM incidents WHERE id = $1`, id) })

	inc := covIncident(id)
	inc.CorrelationEventIDs = []string{"evt-1", "evt-2"}
	inc.ComplianceMappings = []ComplianceMapping{{Framework: "HIPAA", ControlID: "164.308(a)"}}
	if err := store.CreateIncident(ctx, inc); err != nil {
		t.Fatalf("CreateIncident: %v", err)
	}

	// Duplicate create must fail with a clear error.
	err := store.CreateIncident(ctx, inc)
	if err == nil || !strings.Contains(err.Error(), "already exists") {
		t.Fatalf("duplicate CreateIncident error = %v, want 'already exists'", err)
	}

	// Get round-trips all fields, including merged transient fields.
	got, err := store.GetIncident(ctx, id)
	if err != nil {
		t.Fatalf("GetIncident: %v", err)
	}
	if got.Title != inc.Title || got.Severity != SeverityHigh || got.Status != StatusNew ||
		got.Source != SourceAutoRule || got.SessionID != "cov-session" || got.AgentID != "cov-agent" {
		t.Fatalf("GetIncident field mismatch: %+v", got)
	}
	if len(got.Tags) != 2 || got.Tags[0] != "cov" {
		t.Fatalf("Tags round-trip failed: %v", got.Tags)
	}
	if got.Metadata["env"] != "cov" {
		t.Fatalf("Metadata round-trip failed: %v", got.Metadata)
	}
	if len(got.CorrelationEventIDs) != 2 || got.CorrelationEventIDs[0] != "evt-1" {
		t.Fatalf("CorrelationEventIDs round-trip failed: %v", got.CorrelationEventIDs)
	}
	if len(got.ComplianceMappings) != 1 || got.ComplianceMappings[0].Framework != "HIPAA" {
		t.Fatalf("ComplianceMappings round-trip failed: %v", got.ComplianceMappings)
	}

	// Get of unknown and empty IDs.
	missing, err := store.GetIncident(ctx, "covinc_missing")
	if err != nil || missing != nil {
		t.Fatalf("GetIncident(unknown) = %v, %v; want nil, nil", missing, err)
	}
	if _, err := store.GetIncident(ctx, ""); err == nil {
		t.Fatal("GetIncident('') should fail")
	}

	// Update with changed fields.
	got.Status = StatusInvestigating
	got.Assignee = "cov-analyst"
	got.ResolvedAt = time.Now().UTC().Truncate(time.Microsecond)
	if err := store.UpdateIncident(ctx, got); err != nil {
		t.Fatalf("UpdateIncident: %v", err)
	}
	updated, err := store.GetIncident(ctx, id)
	if err != nil {
		t.Fatalf("GetIncident after update: %v", err)
	}
	if updated.Status != StatusInvestigating || updated.Assignee != "cov-analyst" {
		t.Fatalf("UpdateIncident did not persist: %+v", updated)
	}
	if updated.ResolvedAt.IsZero() {
		t.Fatal("ResolvedAt should round-trip")
	}

	// Update of a nonexistent incident fails.
	ghost := covIncident("covinc_ghost")
	if err := store.UpdateIncident(ctx, ghost); err == nil {
		t.Fatal("UpdateIncident of missing incident should fail")
	}

	// Create with nil playbook run entries must not fail.
	inc2 := covIncident(fmt.Sprintf("covinc2_%d", time.Now().UnixNano()))
	inc2.PlaybookRuns = []*PlaybookRun{nil, {ID: "covrun1", PlaybookID: "pb", Status: "completed", StartedAt: time.Now().UTC()}}
	t.Cleanup(func() { _, _ = pool.Exec(ctx, `DELETE FROM incidents WHERE id = $1`, inc2.ID) })
	if err := store.CreateIncident(ctx, inc2); err != nil {
		t.Fatalf("CreateIncident with runs: %v", err)
	}
	withRuns, err := store.GetIncident(ctx, inc2.ID)
	if err != nil {
		t.Fatalf("GetIncident with runs: %v", err)
	}
	if len(withRuns.PlaybookRuns) != 1 || withRuns.PlaybookRuns[0].ID != "covrun1" {
		t.Fatalf("PlaybookRuns round-trip: %+v", withRuns.PlaybookRuns)
	}
	if withRuns.PlaybookRuns[0].Status != "completed" {
		t.Fatalf("run status: %+v", withRuns.PlaybookRuns[0])
	}

	if err := store.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
}

// TestCovPG_IncidentStoreList verifies every ListIncidents filter branch.
func TestCovPG_IncidentStoreList(t *testing.T) {
	pool := covPool(t)
	store := NewPostgresIncidentStore(pool)
	ctx := context.Background()
	ts := time.Now().UnixNano()

	ids := []string{
		fmt.Sprintf("covlist_a_%d", ts), // high / investigating / cov-agent
		fmt.Sprintf("covlist_b_%d", ts), // medium / resolved / cov-agent-2
	}
	t.Cleanup(func() {
		_, _ = pool.Exec(ctx, `DELETE FROM incidents WHERE id LIKE $1`, fmt.Sprintf("covlist_%%_%d", ts))
	})

	a := covIncident(ids[0])
	a.Status = StatusInvestigating
	b := covIncident(ids[1])
	b.Severity = SeverityMedium
	b.Status = StatusResolved
	b.AgentID = "cov-agent-2"
	b.SessionID = "cov-session-2"
	b.Tags = []string{"cov"}
	for _, inc := range []*Incident{a, b} {
		if err := store.CreateIncident(ctx, inc); err != nil {
			t.Fatalf("CreateIncident %s: %v", inc.ID, err)
		}
	}

	// Nil query returns at least both.
	got, err := store.ListIncidents(ctx, nil)
	if err != nil {
		t.Fatalf("ListIncidents(nil): %v", err)
	}
	if len(got) < 2 {
		t.Fatalf("ListIncidents(nil) = %d entries, want >=2", len(got))
	}

	// Filter by status (other test data may also match; assert inclusion
	// and that every result has the filtered status).
	got, err = store.ListIncidents(ctx, &IncidentQuery{Status: []IncidentStatus{StatusInvestigating}})
	if err != nil {
		t.Fatalf("ListIncidents status: %v", err)
	}
	if !idListContains(idsOf(got), ids[0]) {
		t.Fatalf("ListIncidents status filter missing %s: %v", ids[0], idsOf(got))
	}
	for _, inc := range got {
		if inc.Status != StatusInvestigating {
			t.Fatalf("ListIncidents status filter returned wrong status: %+v", inc)
		}
	}

	// Filter by severity.
	got, err = store.ListIncidents(ctx, &IncidentQuery{Severity: []IncidentSeverity{SeverityMedium}})
	if err != nil {
		t.Fatalf("ListIncidents severity: %v", err)
	}
	if !idListContains(idsOf(got), ids[1]) {
		t.Fatalf("ListIncidents severity filter missing %s: %v", ids[1], idsOf(got))
	}
	for _, inc := range got {
		if inc.Severity != SeverityMedium {
			t.Fatalf("ListIncidents severity filter returned wrong severity: %+v", inc)
		}
	}

	// Filter by source (both are auto_rule).
	got, err = store.ListIncidents(ctx, &IncidentQuery{Source: []IncidentSource{SourceAutoRule}})
	if err != nil {
		t.Fatalf("ListIncidents source: %v", err)
	}
	if len(got) < 2 {
		t.Fatalf("ListIncidents source filter = %d, want >=2", len(got))
	}

	// Filter by agent and session (unique values, so exact match).
	got, err = store.ListIncidents(ctx, &IncidentQuery{AgentID: "cov-agent-2"})
	if err != nil || len(got) != 1 || got[0].ID != ids[1] {
		t.Fatalf("ListIncidents agent filter = %+v err=%v", idsOf(got), err)
	}
	got, err = store.ListIncidents(ctx, &IncidentQuery{SessionID: "cov-session-2"})
	if err != nil || len(got) != 1 || got[0].ID != ids[1] {
		t.Fatalf("ListIncidents session filter = %+v err=%v", idsOf(got), err)
	}

	// Filter by tags containment.
	got, err = store.ListIncidents(ctx, &IncidentQuery{Tags: []string{"cov", "test"}})
	if err != nil {
		t.Fatalf("ListIncidents tags: %v", err)
	}
	if len(got) != 1 || got[0].ID != ids[0] {
		t.Fatalf("ListIncidents tags filter = %+v", idsOf(got))
	}

	// Time-window filter: from now+1h excludes everything.
	got, err = store.ListIncidents(ctx, &IncidentQuery{From: time.Now().Add(time.Hour), To: time.Now().Add(2 * time.Hour)})
	if err != nil {
		t.Fatalf("ListIncidents time: %v", err)
	}
	if len(got) != 0 {
		t.Fatalf("ListIncidents future window = %+v, want none", idsOf(got))
	}

	// Limit and offset.
	got, err = store.ListIncidents(ctx, &IncidentQuery{Limit: 1})
	if err != nil || len(got) != 1 {
		t.Fatalf("ListIncidents limit 1 = %d err=%v", len(got), err)
	}
	offset, err := store.ListIncidents(ctx, &IncidentQuery{Offset: 1000})
	if err != nil || len(offset) != 0 {
		t.Fatalf("ListIncidents offset 1000 = %d err=%v", len(offset), err)
	}
}

// idListContains reports whether the list contains the target ID.
func idListContains(ids []string, target string) bool {
	for _, id := range ids {
		if id == target {
			return true
		}
	}
	return false
}

// idsOf extracts incident IDs for failure messages.
func idsOf(incs []*Incident) []string {
	ids := make([]string, len(incs))
	for i, inc := range incs {
		ids[i] = inc.ID
	}
	return ids
}

// TestCovPG_PlaybookStoreCRUD exercises the playbook store lifecycle.
func TestCovPG_PlaybookStoreCRUD(t *testing.T) {
	pool := covPool(t)
	store := NewPostgresPlaybookStore(pool)
	ctx := context.Background()
	id := fmt.Sprintf("covpb_%d", time.Now().UnixNano())
	t.Cleanup(func() { _, _ = pool.Exec(ctx, `DELETE FROM playbooks WHERE id = $1`, id) })

	pb := &Playbook{
		ID:          id,
		Name:        "Cov Playbook",
		Description: "coverage playbook",
		Severity:    SeverityCritical,
		Source:      SourceSOC,
		Tags:        []string{"cov"},
		Steps: []*PlaybookStep{
			{ID: "step1", Name: "Notify", Action: "notify", OnFailure: "continue", Required: true},
		},
		AutoExecute: true,
		CreatedAt:   time.Now().UTC(),
		UpdatedAt:   time.Now().UTC(),
	}
	if err := store.CreatePlaybook(ctx, pb); err != nil {
		t.Fatalf("CreatePlaybook: %v", err)
	}
	if err := store.CreatePlaybook(ctx, pb); err == nil {
		t.Fatal("duplicate CreatePlaybook should fail")
	}

	got, err := store.GetPlaybook(ctx, id)
	if err != nil {
		t.Fatalf("GetPlaybook: %v", err)
	}
	if got.Name != "Cov Playbook" || got.Severity != SeverityCritical || got.Source != SourceSOC || !got.AutoExecute {
		t.Fatalf("GetPlaybook mismatch: %+v", got)
	}
	if len(got.Steps) != 1 || got.Steps[0].Action != "notify" {
		t.Fatalf("Steps round-trip failed: %+v", got.Steps)
	}
	if len(got.Tags) != 1 || got.Tags[0] != "cov" {
		t.Fatalf("Tags round-trip failed: %v", got.Tags)
	}

	// Nil tags playbooks must persist [] and scan back.
	nilTags := &Playbook{ID: id + "_niltags", Name: "Nil Tags", Severity: SeverityLow, Source: SourceAPI, CreatedAt: time.Now().UTC(), UpdatedAt: time.Now().UTC()}
	t.Cleanup(func() { _, _ = pool.Exec(ctx, `DELETE FROM playbooks WHERE id = $1`, nilTags.ID) })
	if err := store.CreatePlaybook(ctx, nilTags); err != nil {
		t.Fatalf("CreatePlaybook nil tags: %v", err)
	}

	missing, err := store.GetPlaybook(ctx, "covpb_missing")
	if err != nil || missing != nil {
		t.Fatalf("GetPlaybook(unknown) = %v, %v", missing, err)
	}

	// List by severity / source / both / none.
	bySeverity, err := store.ListPlaybooks(ctx, SeverityCritical, "")
	if err != nil {
		t.Fatalf("ListPlaybooks severity: %v", err)
	}
	found := false
	for _, p := range bySeverity {
		if p.ID == id {
			found = true
		}
	}
	if !found {
		t.Fatalf("ListPlaybooks(severity) missing %s", id)
	}
	bySource, err := store.ListPlaybooks(ctx, "", SourceAPI)
	if err != nil {
		t.Fatalf("ListPlaybooks source: %v", err)
	}
	if len(bySource) == 0 {
		t.Fatal("ListPlaybooks(source) should include the nil-tags playbook")
	}
	all, err := store.ListPlaybooks(ctx, "", "")
	if err != nil || len(all) < 2 {
		t.Fatalf("ListPlaybooks all = %d err=%v", len(all), err)
	}

	// Update.
	got.Name = "Cov Playbook v2"
	if err := store.UpdatePlaybook(ctx, got); err != nil {
		t.Fatalf("UpdatePlaybook: %v", err)
	}
	if err := store.UpdatePlaybook(ctx, &Playbook{ID: "covpb_missing", Name: "x", UpdatedAt: time.Now().UTC()}); err == nil {
		t.Fatal("UpdatePlaybook of missing playbook should fail")
	}

	// Delete.
	if err := store.DeletePlaybook(ctx, nilTags.ID); err != nil {
		t.Fatalf("DeletePlaybook: %v", err)
	}
	if err := store.DeletePlaybook(ctx, nilTags.ID); err == nil {
		t.Fatal("DeletePlaybook of missing playbook should fail")
	}
	if err := store.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
}

// TestCovPG_DetectionRuleStoreCRUD exercises the detection rule store.
func TestCovPG_DetectionRuleStoreCRUD(t *testing.T) {
	pool := covPool(t)
	store := NewPostgresDetectionRuleStore(pool)
	ctx := context.Background()
	id := fmt.Sprintf("covrule_%d", time.Now().UnixNano())
	t.Cleanup(func() { _, _ = pool.Exec(ctx, `DELETE FROM detection_rules WHERE id = $1`, id) })

	rule := &DetectionRule{
		ID:                 id,
		Name:               "Cov Rule",
		Description:        "coverage rule",
		Enabled:            true,
		Source:             SourceCorrelation,
		Severity:           SeverityHigh,
		Patterns:           []string{"pattern-1"},
		EventTypes:         []string{"tool.call"},
		MinEvents:          2,
		TimeWindow:         time.Minute,
		PlaybookID:         "pb-cov",
		AutoCreate:         true,
		AutoExecute:        true,
		ComplianceMappings: []ComplianceMapping{{Framework: "SOC2", ControlID: "CC7.2"}},
		CreatedAt:          time.Now().UTC(),
		UpdatedAt:          time.Now().UTC(),
	}
	if err := store.CreateRule(ctx, rule); err != nil {
		t.Fatalf("CreateRule: %v", err)
	}
	if err := store.CreateRule(ctx, rule); err == nil {
		t.Fatal("duplicate CreateRule should fail")
	}

	got, err := store.GetRule(ctx, id)
	if err != nil {
		t.Fatalf("GetRule: %v", err)
	}
	if got.Name != "Cov Rule" || got.Severity != SeverityHigh || got.Source != SourceCorrelation ||
		got.MinEvents != 2 || got.TimeWindow != time.Minute || got.PlaybookID != "pb-cov" ||
		!got.AutoCreate || !got.AutoExecute || !got.Enabled {
		t.Fatalf("GetRule mismatch: %+v", got)
	}
	if len(got.Patterns) != 1 || len(got.EventTypes) != 1 {
		t.Fatalf("array round-trip failed: %+v", got)
	}
	if len(got.ComplianceMappings) != 1 || got.ComplianceMappings[0].Framework != "SOC2" {
		t.Fatalf("ComplianceMappings round-trip failed: %+v", got.ComplianceMappings)
	}

	missing, err := store.GetRule(ctx, "covrule_missing")
	if err != nil || missing != nil {
		t.Fatalf("GetRule(unknown) = %v, %v", missing, err)
	}

	// List all and enabled-only.
	disabled := &DetectionRule{ID: id + "_off", Name: "Cov Rule Disabled", Severity: SeverityLow, Source: SourceAPI, CreatedAt: time.Now().UTC(), UpdatedAt: time.Now().UTC()}
	t.Cleanup(func() { _, _ = pool.Exec(ctx, `DELETE FROM detection_rules WHERE id = $1`, disabled.ID) })
	if err := store.CreateRule(ctx, disabled); err != nil {
		t.Fatalf("CreateRule disabled: %v", err)
	}
	all, err := store.ListRules(ctx, false)
	if err != nil || len(all) < 2 {
		t.Fatalf("ListRules(false) = %d err=%v", len(all), err)
	}
	enabledOnly, err := store.ListRules(ctx, true)
	if err != nil {
		t.Fatalf("ListRules(true): %v", err)
	}
	foundEnabled, foundDisabled := false, false
	for _, r := range enabledOnly {
		if r.ID == id {
			foundEnabled = true
		}
		if r.ID == disabled.ID {
			foundDisabled = true
		}
	}
	if !foundEnabled {
		t.Fatalf("ListRules(true) missing enabled rule %s", id)
	}
	if foundDisabled {
		t.Fatal("ListRules(true) must not include disabled rules")
	}

	// Update and delete.
	got.Name = "Cov Rule v2"
	got.Enabled = false
	if err := store.UpdateRule(ctx, got); err != nil {
		t.Fatalf("UpdateRule: %v", err)
	}
	if err := store.UpdateRule(ctx, &DetectionRule{ID: "covrule_missing", UpdatedAt: time.Now().UTC()}); err == nil {
		t.Fatal("UpdateRule of missing rule should fail")
	}
	if err := store.DeleteRule(ctx, disabled.ID); err != nil {
		t.Fatalf("DeleteRule: %v", err)
	}
	if err := store.DeleteRule(ctx, disabled.ID); err == nil {
		t.Fatal("DeleteRule of missing rule should fail")
	}
	if err := store.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
}

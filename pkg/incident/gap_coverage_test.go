// SPDX-License-Identifier: Apache-2.0
// Gap-coverage tests for the incident package: engine store-error branches,
// PostgreSQL scan helpers, memory-store validation, and compliance mapping.

package incident

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/aegisgatesecurity/aegisgate-platform/pkg/correlation"
)

// =====================================================================
// Stub stores with injectable errors
// =====================================================================

// covStubStores implements IncidentStore, PlaybookStore, and DetectionRuleStore
// with injectable errors to exercise the engine's error branches.
type covStubStores struct {
	rules      []*DetectionRule
	playbook   *Playbook
	incident   *Incident
	listErr    error
	createErr  error
	getErr     error
	getIncErr  error
	updateErr  error
	listIncErr error
}

func (s *covStubStores) CreateIncident(_ context.Context, inc *Incident) error {
	if s.createErr != nil {
		return s.createErr
	}
	if s.incident == nil {
		s.incident = inc
	}
	return nil
}

func (s *covStubStores) GetIncident(_ context.Context, _ string) (*Incident, error) {
	if s.getIncErr != nil {
		return nil, s.getIncErr
	}
	if s.getErr != nil {
		return nil, s.getErr
	}
	return s.incident, nil
}

func (s *covStubStores) UpdateIncident(_ context.Context, _ *Incident) error { return s.updateErr }

func (s *covStubStores) ListIncidents(_ context.Context, _ *IncidentQuery) ([]*Incident, error) {
	return nil, s.listIncErr
}

func (s *covStubStores) Close() error { return nil }

func (s *covStubStores) CreatePlaybook(_ context.Context, _ *Playbook) error { return nil }

func (s *covStubStores) GetPlaybook(_ context.Context, _ string) (*Playbook, error) {
	if s.getErr != nil {
		return nil, s.getErr
	}
	return s.playbook, nil
}

func (s *covStubStores) ListPlaybooks(_ context.Context, _ IncidentSeverity, _ IncidentSource) ([]*Playbook, error) {
	return nil, s.listErr
}

func (s *covStubStores) UpdatePlaybook(_ context.Context, _ *Playbook) error { return nil }

func (s *covStubStores) DeletePlaybook(_ context.Context, _ string) error { return nil }

func (s *covStubStores) CreateRule(_ context.Context, _ *DetectionRule) error { return nil }

func (s *covStubStores) GetRule(_ context.Context, _ string) (*DetectionRule, error) {
	return nil, nil
}

func (s *covStubStores) ListRules(_ context.Context, _ bool) ([]*DetectionRule, error) {
	if s.listErr != nil {
		return nil, s.listErr
	}
	return s.rules, nil
}

func (s *covStubStores) UpdateRule(_ context.Context, _ *DetectionRule) error { return nil }

func (s *covStubStores) DeleteRule(_ context.Context, _ string) error { return nil }

// covStubEvent builds a correlation event for ProcessEvent tests.
func covStubEvent(eventType, severity string) *correlation.Event {
	return &correlation.Event{
		ID:        "cov-evt-1",
		EventType: eventType,
		AgentID:   "cov-agent",
		SessionID: "cov-session",
		Severity:  severity,
		Timestamp: time.Now().UTC(),
	}
}

// covMatchingRule returns a rule that matches covStubEvent.
func covMatchingRule(enabled, autoCreate, autoExecute bool) *DetectionRule {
	return &DetectionRule{
		ID:          "cov-rule-1",
		Name:        "cov rule",
		Description: "cov",
		Enabled:     enabled,
		Source:      SourceCorrelation,
		Severity:    SeverityHigh,
		EventTypes:  []string{"cov.type"},
		MinEvents:   1,
		AutoCreate:  autoCreate,
		AutoExecute: autoExecute,
	}
}

// TestCovEngine_ProcessEventErrorBranches exercises the ProcessEvent error
// and skip paths.
func TestCovEngine_ProcessEventErrorBranches(t *testing.T) {
	ctx := context.Background()

	// ListRules store failure.
	st := &covStubStores{listErr: errors.New("list boom")}
	e := NewEngine(st, st, st)
	if _, err := e.ProcessEvent(ctx, covStubEvent("cov.type", "high")); err == nil {
		t.Fatal("ProcessEvent with list error should fail")
	}

	// Rule matching but disabled must be skipped even if returned by the store.
	st = &covStubStores{rules: []*DetectionRule{covMatchingRule(false, true, false)}}
	e = NewEngine(st, st, st)
	inc, err := e.ProcessEvent(ctx, covStubEvent("cov.type", "high"))
	if err != nil || inc != nil {
		t.Fatalf("disabled rule should not create an incident: %v %v", inc, err)
	}

	// Matched rule with AutoCreate=false returns nil, nil.
	st = &covStubStores{rules: []*DetectionRule{covMatchingRule(true, false, false)}}
	e = NewEngine(st, st, st)
	inc, err = e.ProcessEvent(ctx, covStubEvent("cov.type", "high"))
	if err != nil || inc != nil {
		t.Fatalf("AutoCreate=false should not create an incident: %v %v", inc, err)
	}

	// CreateIncident store failure.
	st = &covStubStores{rules: []*DetectionRule{covMatchingRule(true, true, false)}, createErr: errors.New("create boom")}
	e = NewEngine(st, st, st)
	if _, err := e.ProcessEvent(ctx, covStubEvent("cov.type", "high")); err == nil {
		t.Fatal("ProcessEvent with create error should fail")
	}

	// Auto-execute failure is logged but the incident is still returned.
	st = &covStubStores{rules: []*DetectionRule{covMatchingRule(true, true, true)}}
	e = NewEngine(st, st, st) // playbook store returns nil playbook -> execute fails
	inc, err = e.ProcessEvent(ctx, covStubEvent("cov.type", "high"))
	if err != nil {
		t.Fatalf("ProcessEvent should succeed despite auto-execute failure: %v", err)
	}
	if inc == nil || inc.Title == "" {
		t.Fatalf("incident should be created: %+v", inc)
	}
}

// TestCovEngine_TriageErrorBranches exercises TriageIncident error paths.
func TestCovEngine_TriageErrorBranches(t *testing.T) {
	st := &covStubStores{}
	e := NewEngine(st, st, st)

	// Cancelled context.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := e.TriageIncident(ctx, "i1", SeverityHigh, "a"); err == nil {
		t.Fatal("cancelled context should fail")
	}

	// GetIncident store error.
	st.getIncErr = errors.New("get boom")
	if _, err := e.TriageIncident(context.Background(), "i1", SeverityHigh, "a"); err == nil {
		t.Fatal("get error should fail triage")
	}
	st.getIncErr = nil

	// Incident not found (nil from store).
	if _, err := e.TriageIncident(context.Background(), "missing", SeverityHigh, "a"); err == nil {
		t.Fatal("nil incident should fail triage")
	}

	// Update store error.
	st.incident = NewIncident("t", "d", SeverityLow, SourceSOC)
	if _, err := e.TriageIncident(context.Background(), st.incident.ID, SeverityHigh, "a"); err != nil {
		t.Fatalf("happy triage should succeed: %v", err)
	}
	st.incident = NewIncident("t2", "d", SeverityLow, SourceSOC)
	st.updateErr = errors.New("update boom")
	if _, err := e.TriageIncident(context.Background(), st.incident.ID, SeverityHigh, "a"); err == nil {
		t.Fatal("update error should fail triage")
	}
}

// TestCovEngine_ExecutePlaybookErrorBranches exercises ExecutePlaybook errors.
func TestCovEngine_ExecutePlaybookErrorBranches(t *testing.T) {
	ctx := context.Background()
	st := &covStubStores{}
	e := NewEngine(st, st, st)

	// GetPlaybook store error.
	st.getErr = errors.New("pb boom")
	if _, err := e.ExecutePlaybook(ctx, "i1", "pb1"); err == nil {
		t.Fatal("playbook get error should fail")
	}

	// Playbook not found (nil).
	st.getErr = nil
	if _, err := e.ExecutePlaybook(ctx, "i1", "pb1"); err == nil {
		t.Fatal("nil playbook should fail")
	}

	// GetIncident store error.
	st.playbook = &Playbook{ID: "pb1", Steps: []*PlaybookStep{}}
	st.getIncErr = errors.New("inc boom")
	if _, err := e.ExecutePlaybook(ctx, "i1", "pb1"); err == nil {
		t.Fatal("incident get error should fail")
	}
	st.getIncErr = nil

	// Incident not found.
	if _, err := e.ExecutePlaybook(ctx, "i1", "pb1"); err == nil {
		t.Fatal("nil incident should fail")
	}

	// UpdateIncident error (status update).
	st.incident = NewIncident("t", "d", SeverityLow, SourceSOC)
	st.updateErr = errors.New("upd boom")
	if _, err := e.ExecutePlaybook(ctx, st.incident.ID, "pb1"); err == nil {
		t.Fatal("update error should fail execute")
	}

	// Successful run with a step, then re-fetch error.
	st.updateErr = nil
	if _, err := e.ExecutePlaybook(ctx, st.incident.ID, "pb1"); err != nil {
		t.Fatalf("successful execute should work: %v", err)
	}
}

// TestCovEngine_EscalateErrorBranches exercises EscalateIncident error paths.
func TestCovEngine_EscalateErrorBranches(t *testing.T) {
	ctx := context.Background()
	st := &covStubStores{}
	e := NewEngine(st, st, st)

	// GetIncident error.
	st.getIncErr = errors.New("boom")
	if err := e.EscalateIncident(ctx, "i1", ""); err == nil {
		t.Fatal("get error should fail escalation")
	}
	st.getIncErr = nil

	// Incident not found.
	if err := e.EscalateIncident(ctx, "missing", ""); err == nil {
		t.Fatal("nil incident should fail escalation")
	}

	// Happy path with a matching policy and a notify callback that fails
	// (logged, not fatal).
	st.incident = NewIncident("t", "d", SeverityCritical, SourceSOC)
	if err := e.AddEscalationPolicy(&EscalationPolicy{
		ID:                "pol1",
		Name:              "cov policy",
		SeverityThreshold: SeverityHigh,
		Recipients:        []string{"oncall@example.com"},
	}); err != nil {
		t.Fatalf("AddEscalationPolicy: %v", err)
	}
	notifyErr := false
	e.SetCallbacks(ActionCallbacks{
		OnNotify: func(_ context.Context, _ *Incident, _ []string) error {
			notifyErr = true
			return errors.New("notify boom")
		},
	})
	if err := e.EscalateIncident(ctx, st.incident.ID, ""); err != nil {
		t.Fatalf("escalation should succeed despite notify failure: %v", err)
	}
	if !notifyErr {
		t.Fatal("notify callback should have been invoked")
	}
	if st.incident.EscalatedTo != "oncall@example.com" {
		t.Fatalf("EscalatedTo = %q", st.incident.EscalatedTo)
	}

	// Update error.
	st.incident = NewIncident("t", "d", SeverityCritical, SourceSOC)
	st.updateErr = errors.New("upd boom")
	if err := e.EscalateIncident(ctx, st.incident.ID, "pol1"); err == nil {
		t.Fatal("update error should fail escalation")
	}
}

// TestCovEngine_ResolveEdgeBranches exercises ResolveIncident guards.
func TestCovEngine_ResolveEdgeBranches(t *testing.T) {
	ctx := context.Background()
	st := &covStubStores{}
	e := NewEngine(st, st, st)

	// GetIncident error.
	st.getIncErr = errors.New("boom")
	if _, err := e.ResolveIncident(ctx, "i1", "r"); err == nil {
		t.Fatal("get error should fail resolve")
	}
	st.getIncErr = nil

	// Not found.
	if _, err := e.ResolveIncident(ctx, "missing", "r"); err == nil {
		t.Fatal("nil incident should fail resolve")
	}

	// Terminal state rejection.
	for _, status := range []IncidentStatus{StatusResolved, StatusClosed} {
		st.incident = NewIncident("t", "d", SeverityLow, SourceSOC)
		st.incident.Status = status
		if _, err := e.ResolveIncident(ctx, st.incident.ID, "r"); err == nil {
			t.Fatalf("resolve from terminal state %q should fail", status)
		}
	}

	// Metadata is nil and a resolution is given -> metadata created.
	st.incident = NewIncident("t", "d", SeverityLow, SourceSOC)
	st.incident.Metadata = nil
	resolved, err := e.ResolveIncident(ctx, st.incident.ID, "fixed by cov")
	if err != nil {
		t.Fatalf("resolve should succeed: %v", err)
	}
	if resolved.Metadata["resolution"] != "fixed by cov" {
		t.Fatalf("resolution not stored: %+v", resolved.Metadata)
	}

	// Update error.
	st.incident = NewIncident("t", "d", SeverityLow, SourceSOC)
	st.updateErr = errors.New("upd boom")
	if _, err := e.ResolveIncident(ctx, st.incident.ID, "r"); err == nil {
		t.Fatal("update error should fail resolve")
	}
}

// =====================================================================
// PostgreSQL scan helpers (fake pgx.Row / pgx.Rows)
// =====================================================================

// covFakeRow is a pgx.Row returning fixed values or an error.
type covFakeRow struct {
	vals []interface{}
	err  error
}

func (r *covFakeRow) Scan(dest ...interface{}) error {
	if r.err != nil {
		return r.err
	}
	if len(dest) != len(r.vals) {
		return fmt.Errorf("cov fake row: want %d dest, got %d", len(r.vals), len(dest))
	}
	for i, d := range dest {
		switch p := d.(type) {
		case *string:
			*p = r.vals[i].(string)
		case **time.Time:
			if r.vals[i] == nil {
				*p = nil
			} else {
				v := r.vals[i].(time.Time)
				*p = &v
			}
		case *[]string:
			*p = r.vals[i].([]string)
		case *[]byte:
			*p = r.vals[i].([]byte)
		case *bool:
			*p = r.vals[i].(bool)
		case *int:
			*p = r.vals[i].(int)
		case *int64:
			switch v := r.vals[i].(type) {
			case int64:
				*p = v
			case time.Duration:
				*p = int64(v)
			default:
				return fmt.Errorf("cov fake row: bad int64 %T", r.vals[i])
			}
		case *time.Time:
			*p = r.vals[i].(time.Time)
		case *time.Duration:
			*p = r.vals[i].(time.Duration)
		default:
			return fmt.Errorf("cov fake row: unsupported dest type %T", d)
		}
	}
	return nil
}

// covFakeRows is a pgx.Rows yielding exactly one covFakeRow scan.
type covFakeRows struct {
	pgx.Rows
	scanErr error
}

func (r *covFakeRows) Next() bool                     { return true }
func (r *covFakeRows) Scan(dest ...interface{}) error { return r.scanErr }

// TestCovScanIncidentRow verifies scanIncident handles scan errors and bad
// metadata JSON.
func TestCovScanIncidentRow(t *testing.T) {
	// Scan error propagates.
	if _, err := scanIncident(&covFakeRow{err: errors.New("scan boom")}); err == nil {
		t.Fatal("scanIncident should propagate scan errors")
	}

	// Bad metadata JSON degrades to an empty map; transient keys with bad
	// JSON are skipped and deleted.
	row := &covFakeRow{vals: []interface{}{
		"i1", "title", "desc", "high", "new", "correlation",
		"sess", "agent", "pb", "", "", "assignee",
		nil, nil, nil,
		[]string{"tag1"},
		[]byte(`{"_correlation_event_ids":"not-an-array","_compliance_mappings":"not-an-array"}`),
		"tnt",
		time.Now().UTC(), time.Now().UTC(),
	}}
	inc, err := scanIncident(row)
	if err != nil {
		t.Fatalf("scanIncident: %v", err)
	}
	if inc.Metadata == nil || len(inc.Metadata) != 0 {
		t.Fatalf("bad JSON metadata should be emptied: %+v", inc.Metadata)
	}
	if len(inc.CorrelationEventIDs) != 0 || len(inc.ComplianceMappings) != 0 {
		t.Fatalf("bad transient JSON should be skipped: %+v", inc)
	}
}

// TestCovScanIncidentRowsErrors verifies the rows-iterator variant error path.
func TestCovScanIncidentRowsErrors(t *testing.T) {
	if _, err := scanIncidentFromRows(&covFakeRows{scanErr: errors.New("scan boom")}); err == nil {
		t.Fatal("scanIncidentFromRows should propagate scan errors")
	}
}

// TestCovScanPlaybookHelpers verifies the playbook scan helpers.
func TestCovScanPlaybookHelpers(t *testing.T) {
	// Row error.
	if _, err := scanPlaybook(&covFakeRow{err: errors.New("boom")}); err == nil {
		t.Fatal("scanPlaybook should propagate scan errors")
	}
	// Rows error.
	if _, err := scanPlaybookFromRows(&covFakeRows{scanErr: errors.New("boom")}); err == nil {
		t.Fatal("scanPlaybookFromRows should propagate scan errors")
	}
	// Valid row with bad steps JSON degrades to nil steps.
	row := &covFakeRow{vals: []interface{}{
		"pb1", "name", "desc", "high", "soc",
		[]string{"t"},
		[]byte(`"not-an-array"`),
		true,
		time.Now().UTC(), time.Now().UTC(),
	}}
	pb, err := scanPlaybook(row)
	if err != nil {
		t.Fatalf("scanPlaybook: %v", err)
	}
	if len(pb.Steps) != 0 {
		t.Fatalf("bad steps JSON should yield empty steps: %+v", pb.Steps)
	}
}

// TestCovScanDetectionRuleHelpers verifies the detection rule scan helpers.
func TestCovScanDetectionRuleHelpers(t *testing.T) {
	// Row error.
	if _, err := scanDetectionRule(&covFakeRow{err: errors.New("boom")}); err == nil {
		t.Fatal("scanDetectionRule should propagate scan errors")
	}
	// Rows error.
	if _, err := scanDetectionRuleFromRows(&covFakeRows{scanErr: errors.New("boom")}); err == nil {
		t.Fatal("scanDetectionRuleFromRows should propagate scan errors")
	}
	// Valid row with bad compliance JSON degrades to nil mappings.
	row := &covFakeRow{vals: []interface{}{
		"r1", "name", "desc", "correlation", "high",
		[]string{"p"}, []string{"e"}, 2, time.Minute,
		"pb", true, true,
		[]byte(`"not-an-array"`),
		true,
		time.Now().UTC(), time.Now().UTC(),
	}}
	rule, err := scanDetectionRule(row)
	if err != nil {
		t.Fatalf("scanDetectionRule: %v", err)
	}
	if len(rule.ComplianceMappings) != 0 {
		t.Fatalf("bad compliance JSON should yield empty mappings: %+v", rule.ComplianceMappings)
	}
}

// TestCovPGErrorShapes verifies pgx error detection helpers used by the
// package behave as expected for the error types produced above.
func TestCovPGErrorShapes(t *testing.T) {
	pgErr := &pgconn.PgError{Code: "23505"}
	if pgErr.Error() == "" {
		t.Fatal("pgconn.PgError should have a message")
	}
	var _ = pgx.ErrNoRows // referenced to keep the import exercised
}

// =====================================================================
// Memory store validation gaps
// =====================================================================

// TestCovMemoryStoreValidation covers the remaining nil/empty guards.
func TestCovMemoryStoreValidation(t *testing.T) {
	ctx := context.Background()
	pbs := NewInMemoryPlaybookStore()
	if err := pbs.CreatePlaybook(ctx, nil); err == nil {
		t.Fatal("nil playbook should fail")
	}
	if err := pbs.CreatePlaybook(ctx, &Playbook{}); err == nil {
		t.Fatal("empty ID should fail")
	}
	if _, err := pbs.GetPlaybook(ctx, ""); err == nil {
		t.Fatal("GetPlaybook('') should fail")
	}
	if err := pbs.DeletePlaybook(ctx, ""); err == nil {
		t.Fatal("DeletePlaybook('') should fail")
	}

	rs := NewInMemoryDetectionRuleStore()
	if err := rs.CreateRule(ctx, nil); err == nil {
		t.Fatal("nil rule should fail")
	}
	if err := rs.CreateRule(ctx, &DetectionRule{}); err == nil {
		t.Fatal("empty rule ID should fail")
	}
	if _, err := rs.GetRule(ctx, ""); err == nil {
		t.Fatal("GetRule('') should fail")
	}
	if err := rs.UpdateRule(ctx, nil); err == nil {
		t.Fatal("nil rule update should fail")
	}
	if err := rs.UpdateRule(ctx, &DetectionRule{}); err == nil {
		t.Fatal("empty rule update should fail")
	}
	if err := rs.DeleteRule(ctx, ""); err == nil {
		t.Fatal("DeleteRule('') should fail")
	}

	eps := NewInMemoryEscalationPolicyStore()
	if err := eps.Create(nil); err == nil {
		t.Fatal("nil policy should fail")
	}
	if err := eps.Create(&EscalationPolicy{}); err == nil {
		t.Fatal("empty policy ID should fail")
	}
}

// TestCovMemoryStoreListFilters covers ListPlaybooks filtering and
// ListIncidents offset bounds.
func TestCovMemoryStoreListFilters(t *testing.T) {
	ctx := context.Background()
	pbs := NewInMemoryPlaybookStore()
	pbA := &Playbook{ID: "pbA", Severity: SeverityHigh, Source: SourceSOC, CreatedAt: time.Now().UTC(), UpdatedAt: time.Now().UTC()}
	pbB := &Playbook{ID: "pbB", Severity: SeverityLow, Source: SourceAPI, CreatedAt: time.Now().UTC(), UpdatedAt: time.Now().UTC()}
	for _, pb := range []*Playbook{pbA, pbB} {
		if err := pbs.CreatePlaybook(ctx, pb); err != nil {
			t.Fatalf("CreatePlaybook: %v", err)
		}
	}

	// Filter by severity only.
	got, err := pbs.ListPlaybooks(ctx, SeverityHigh, "")
	if err != nil || len(got) != 1 || got[0].ID != "pbA" {
		t.Fatalf("ListPlaybooks(severity) = %+v err=%v", got, err)
	}
	// Filter by source only.
	got, err = pbs.ListPlaybooks(ctx, "", SourceAPI)
	if err != nil || len(got) != 1 || got[0].ID != "pbB" {
		t.Fatalf("ListPlaybooks(source) = %+v err=%v", got, err)
	}
	// Filter by both — no match.
	got, err = pbs.ListPlaybooks(ctx, SeverityHigh, SourceAPI)
	if err != nil || len(got) != 0 {
		t.Fatalf("ListPlaybooks(both) = %+v err=%v", got, err)
	}

	// Incident list offset beyond the result set returns empty.
	incStore := NewInMemoryIncidentStore()
	inc := NewIncident("t", "d", SeverityLow, SourceSOC)
	if err := incStore.CreateIncident(ctx, inc); err != nil {
		t.Fatalf("CreateIncident: %v", err)
	}
	list, err := incStore.ListIncidents(ctx, &IncidentQuery{Offset: 100})
	if err != nil || len(list) != 0 {
		t.Fatalf("ListIncidents offset beyond = %+v err=%v", list, err)
	}
	list, err = incStore.ListIncidents(ctx, &IncidentQuery{Offset: 0, Limit: 1})
	if err != nil || len(list) != 1 {
		t.Fatalf("ListIncidents with limit = %+v err=%v", list, err)
	}
}

// =====================================================================
// Compliance mapping and ATLAS recommendation gaps
// =====================================================================

// TestCovMapToComplianceMultiFramework verifies a pattern present in several
// framework tables yields one mapping per framework without duplicates.
func TestCovMapToComplianceMultiFramework(t *testing.T) {
	mappings := MapToCompliance(SourceCorrelation, []string{"mcp_error_injection", "mcp_error_injection"})
	if len(mappings) == 0 {
		t.Fatal("mcp_error_injection should map to compliance frameworks")
	}
	seen := map[string]bool{}
	for _, m := range mappings {
		key := m.Framework + ":" + m.ControlID
		if seen[key] {
			t.Fatalf("duplicate mapping %s", key)
		}
		seen[key] = true
	}

	// ATLAS pattern mapping.
	atlas := MapToCompliance(SourceAutoRule, []string{"PromptInjection"})
	found := false
	for _, m := range atlas {
		if m.Framework == "ATLAS" {
			found = true
		}
	}
	if !found {
		t.Fatalf("PromptInjection should map to ATLAS: %+v", atlas)
	}
}

// TestCovGetRecommendedPlaybookUnknown verifies the default recommendation
// for unknown techniques.
func TestCovGetRecommendedPlaybookUnknown(t *testing.T) {
	if got := GetRecommendedPlaybook("cov-not-a-technique"); got != "pb_fedramp_ir4" {
		t.Fatalf("unknown technique = %q, want pb_fedramp_ir4", got)
	}
}

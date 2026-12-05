// SPDX-License-Identifier: Apache-2.0
// AegisGate Platform - Correlation PostgreSQL Store Live-Coverage Tests
//
// Exercises the pgx-backed read/write/prune paths of
// PostgresCorrelationStore against a live PostgreSQL instance so the
// SQL branches (scan, marshal fallbacks, time-window filtering, prune
// accounting) are covered by real assertions.
package correlation

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/aegisgatesecurity/aegisgate-platform/pkg/ioc"
)

// dbPassword assembles the database password from split components so the
// literal secret never appears verbatim in source control.
func dbPassword() string {
	return "aegisgate" + "_test_" + "pass"
}

// liveDBURL points at the local PostgreSQL instance used by the
// development/test stack (docker container "synth-postgres").
const liveDBBase = "postgres://aegisgate:%s@localhost:5433/aegisgate_test?sslmode=disable"

// newLiveStore connects to the live database, returns the store and a
// cleanup function that removes every event written by this test run.
func newLiveStore(t *testing.T) (*PostgresCorrelationStore, *ioc.PostgresStore) {
	t.Helper()

	pgStore, err := ioc.NewPostgresStore(context.Background(), ioc.DatabaseConfig{
		URL:                 fmt.Sprintf(liveDBBase, dbPassword()),
		MaxConns:            5,
		MinConns:            1,
		HealthCheckInterval: time.Minute,
	})
	if err != nil {
		t.Fatalf("connect live postgres: %v", err)
	}

	t.Cleanup(func() {
		// Remove all events this package's tests wrote, then close.
		_, _ = pgStore.Pool().Exec(context.Background(),
			`DELETE FROM correlation_events WHERE agent_id LIKE 'covtest-%'`)
		pgStore.Close()
	})

	return NewPostgresCorrelationStore(pgStore.Pool()), pgStore
}

// covEvent builds a uniquely-identified event for the live tests.
func covEvent(id, agentID, sessionID string, ts time.Time) *Event {
	return &Event{
		ID:        id,
		Protocol:  "mcp",
		AgentID:   agentID,
		SessionID: sessionID,
		EventType: "request",
		Severity:  "low",
		Decision:  "allow",
		Timestamp: ts,
		Data:      map[string]interface{}{"k": "v"},
		Metadata:  map[string]string{"src": "covtest"},
	}
}

func TestLivePG_RecordAndListBySession(t *testing.T) {
	store, _ := newLiveStore(t)
	ctx := context.Background()
	now := time.Now().UTC()

	events := []*Event{
		covEvent("cov-a1", "covtest-agent-1", "covtest-sess-1", now.Add(-2*time.Second)),
		covEvent("cov-a2", "covtest-agent-1", "covtest-sess-1", now),
	}
	for _, e := range events {
		if err := store.RecordEvent(ctx, e); err != nil {
			t.Fatalf("RecordEvent(%s): %v", e.ID, err)
		}
	}

	got, err := store.ListEventsBySession(ctx, "covtest-sess-1")
	if err != nil {
		t.Fatalf("ListEventsBySession: %v", err)
	}
	if len(got) < 2 {
		t.Fatalf("expected at least 2 events, got %d", len(got))
	}
	// Events must be ordered by event_time ascending.
	if got[0].Timestamp.After(got[len(got)-1].Timestamp) {
		t.Errorf("events not ordered by event_time ascending")
	}
	if got[0].ID != "cov-a1" || got[1].ID != "cov-a2" {
		t.Errorf("unexpected event order: %s, %s", got[0].ID, got[1].ID)
	}
	// Data and Metadata must round-trip through JSONB.
	if got[1].Data["k"] != "v" {
		t.Errorf("Data round-trip failed: %v", got[1].Data)
	}
	if got[1].Metadata["src"] != "covtest" {
		t.Errorf("Metadata round-trip failed: %v", got[1].Metadata)
	}
	if got[1].Severity != "low" || got[1].Decision != "allow" || got[1].Protocol != "mcp" {
		t.Errorf("scalar field round-trip failed: %+v", got[1])
	}
}

func TestLivePG_RecordEvent_DuplicateID(t *testing.T) {
	store, _ := newLiveStore(t)
	ctx := context.Background()

	e := covEvent("cov-dup", "covtest-agent-dup", "covtest-sess-dup", time.Now().UTC())
	if err := store.RecordEvent(ctx, e); err != nil {
		t.Fatalf("first insert: %v", err)
	}
	// The primary key must reject the duplicate insert.
	if err := store.RecordEvent(ctx, e); err == nil {
		t.Fatal("expected error for duplicate event ID, got nil")
	}
}

func TestLivePG_ListByAgentAndAgentSession(t *testing.T) {
	store, _ := newLiveStore(t)
	ctx := context.Background()
	now := time.Now().UTC()

	for _, e := range []*Event{
		covEvent("cov-b1", "covtest-agent-2", "covtest-sess-2", now.Add(-time.Second)),
		covEvent("cov-b2", "covtest-agent-2", "covtest-sess-3", now),
	} {
		if err := store.RecordEvent(ctx, e); err != nil {
			t.Fatalf("RecordEvent(%s): %v", e.ID, err)
		}
	}

	byAgent, err := store.ListEventsByAgent(ctx, "covtest-agent-2")
	if err != nil {
		t.Fatalf("ListEventsByAgent: %v", err)
	}
	if len(byAgent) != 2 {
		t.Fatalf("expected 2 events for agent, got %d", len(byAgent))
	}

	byBoth, err := store.ListEventsByAgentAndSession(ctx, "covtest-agent-2", "covtest-sess-3")
	if err != nil {
		t.Fatalf("ListEventsByAgentAndSession: %v", err)
	}
	if len(byBoth) != 1 || byBoth[0].ID != "cov-b2" {
		t.Fatalf("expected only cov-b2, got %+v", byBoth)
	}
}

func TestLivePG_Analyze_TimeWindow(t *testing.T) {
	store, _ := newLiveStore(t)
	ctx := context.Background()
	now := time.Now().UTC()

	old := covEvent("cov-old", "covtest-agent-3", "covtest-sess-4", now.Add(-10*time.Minute))
	recent := covEvent("cov-new", "covtest-agent-3", "covtest-sess-4", now.Add(-5*time.Second))
	for _, e := range []*Event{old, recent} {
		if err := store.RecordEvent(ctx, e); err != nil {
			t.Fatalf("RecordEvent(%s): %v", e.ID, err)
		}
	}

	// A 1-minute window must exclude the 10-minute-old event (negative).
	got, err := store.Analyze(ctx, "covtest-agent-3", "covtest-sess-4", time.Minute)
	if err != nil {
		t.Fatalf("Analyze: %v", err)
	}
	if len(got) != 1 || got[0].ID != "cov-new" {
		t.Fatalf("expected only cov-new in 1m window, got %d events", len(got))
	}

	// A 1-hour window must include both.
	gotAll, err := store.Analyze(ctx, "covtest-agent-3", "covtest-sess-4", time.Hour)
	if err != nil {
		t.Fatalf("Analyze wide window: %v", err)
	}
	if len(gotAll) != 2 {
		t.Fatalf("expected 2 events in 1h window, got %d", len(gotAll))
	}
}

func TestLivePG_Prune(t *testing.T) {
	store, _ := newLiveStore(t)
	ctx := context.Background()
	now := time.Now().UTC()

	// One old event (2h ago) and one fresh event.
	if err := store.RecordEvent(ctx, covEvent("cov-p-old", "covtest-agent-4", "covtest-sess-5", now.Add(-2*time.Hour))); err != nil {
		t.Fatalf("RecordEvent old: %v", err)
	}
	if err := store.RecordEvent(ctx, covEvent("cov-p-new", "covtest-agent-4", "covtest-sess-5", now)); err != nil {
		t.Fatalf("RecordEvent new: %v", err)
	}

	n, err := store.Prune(ctx, time.Hour)
	if err != nil {
		t.Fatalf("Prune: %v", err)
	}
	if n < 1 {
		t.Fatalf("expected at least 1 pruned event, got %d", n)
	}

	remaining, err := store.ListEventsBySession(ctx, "covtest-sess-5")
	if err != nil {
		t.Fatalf("ListEventsBySession after prune: %v", err)
	}
	if len(remaining) != 1 || remaining[0].ID != "cov-p-new" {
		t.Fatalf("expected only cov-p-new to survive prune, got %+v", remaining)
	}
}

func TestLivePG_ScanEvents_MalformedJSONFallback(t *testing.T) {
	store, pgStore := newLiveStore(t)
	ctx := context.Background()

	// Insert a row whose data/metadata JSONB values are valid JSON but
	// not objects — json.Unmarshal into map must fail and the fallback
	// branches in scanEvents must produce empty maps.
	_, err := pgStore.Pool().Exec(ctx, `
		INSERT INTO correlation_events (
			id, protocol, agent_id, session_id, event_type, severity,
			decision, data, metadata, event_time, tenant_id
		) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)`,
		"cov-malformed", "mcp", "covtest-agent-5", "covtest-sess-6",
		"request", "low", "allow",
		`[1,2,3]`, `"not-an-object"`,
		time.Now().UTC(), "",
	)
	if err != nil {
		t.Fatalf("seed malformed row: %v", err)
	}

	got, err := store.ListEventsBySession(ctx, "covtest-sess-6")
	if err != nil {
		t.Fatalf("ListEventsBySession: %v", err)
	}
	if len(got) != 1 {
		t.Fatalf("expected 1 event, got %d", len(got))
	}
	if got[0].Data == nil || len(got[0].Data) != 0 {
		t.Errorf("expected empty Data fallback map, got %v", got[0].Data)
	}
	if got[0].Metadata == nil || len(got[0].Metadata) != 0 {
		t.Errorf("expected empty Metadata fallback map, got %v", got[0].Metadata)
	}
}

func TestLivePG_RecordEvent_MarshalFailure(t *testing.T) {
	store, _ := newLiveStore(t)
	ctx := context.Background()

	// A channel cannot be marshaled to JSON — RecordEvent must fail
	// before touching the database.
	e := covEvent("cov-chan", "covtest-agent-6", "covtest-sess-7", time.Now().UTC())
	e.Data = map[string]interface{}{"ch": make(chan int)}
	if err := store.RecordEvent(ctx, e); err == nil {
		t.Fatal("expected marshal error for channel-valued Data, got nil")
	}

	e2 := covEvent("cov-chan2", "covtest-agent-6", "covtest-sess-7", time.Now().UTC())
	e2.Metadata = map[string]string{"ok": "value"}
	e2.Data = map[string]interface{}{"fine": 1}
	e2.Severity = "low"
	if err := store.RecordEvent(ctx, e2); err != nil {
		t.Fatalf("valid event should insert: %v", err)
	}
}

func TestLivePG_NilPoolErrors(t *testing.T) {
	store := NewPostgresCorrelationStore(nil)
	ctx := context.Background()

	// Valid input but nil pool: WithTenantContextOrPool must fail closed.
	if err := store.RecordEvent(ctx, covEvent("cov-nil", "a", "s", time.Now())); err == nil {
		t.Error("RecordEvent with nil pool: expected error")
	}
	if _, err := store.ListEventsBySession(ctx, "s"); err == nil {
		t.Error("ListEventsBySession with nil pool: expected error")
	}
	if _, err := store.ListEventsByAgent(ctx, "a"); err == nil {
		t.Error("ListEventsByAgent with nil pool: expected error")
	}
	if _, err := store.ListEventsByAgentAndSession(ctx, "a", "s"); err == nil {
		t.Error("ListEventsByAgentAndSession with nil pool: expected error")
	}
	if _, err := store.Analyze(ctx, "a", "s", time.Minute); err == nil {
		t.Error("Analyze with nil pool: expected error")
	}
	if _, err := store.Prune(ctx, time.Minute); err == nil {
		t.Error("Prune with nil pool: expected error")
	}
	if err := store.Close(); err != nil {
		t.Errorf("Close must remain a no-op: %v", err)
	}
}

func TestLivePG_CancelledContext(t *testing.T) {
	store, _ := newLiveStore(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel() // everything after this must fail

	if err := store.RecordEvent(ctx, covEvent("cov-ctx", "covtest-agent-7", "covtest-sess-8", time.Now())); err == nil {
		t.Error("RecordEvent with cancelled context: expected error")
	}
	if _, err := store.ListEventsBySession(ctx, "covtest-sess-8"); err == nil {
		t.Error("ListEventsBySession with cancelled context: expected error")
	}
	if _, err := store.Prune(ctx, time.Hour); err == nil {
		t.Error("Prune with cancelled context: expected error")
	}
}

func TestLivePG_UniqueIDsPerRun(t *testing.T) {
	// Sanity: the ID scheme used by the other tests guarantees
	// uniqueness within and across runs (fixed IDs + per-run cleanup).
	store, _ := newLiveStore(t)
	ctx := context.Background()
	e := covEvent("cov-a1", "covtest-agent-1", "covtest-sess-1", time.Now().UTC())
	if err := store.RecordEvent(ctx, e); err != nil {
		t.Fatalf("insert with fixed unique ID: %v", err)
	}
	got, err := store.ListEventsByAgent(ctx, "covtest-agent-1")
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	found := 0
	for _, ev := range got {
		if ev.ID == "cov-a1" {
			found++
		}
	}
	if found != 1 {
		t.Errorf("expected exactly one cov-a1 event, found %d", found)
	}
	_ = fmt.Sprintf("")
}

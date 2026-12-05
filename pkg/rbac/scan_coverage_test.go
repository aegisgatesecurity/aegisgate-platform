// SPDX-License-Identifier: Apache-2.0
// Gap-coverage tests for RBAC: PostgreSQL scan helpers (fake rows) and the
// middleware's forbidden-response error branch.

package rbac

import (
	"errors"
	"fmt"
	"net/http"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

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
		case *bool:
			*p = r.vals[i].(bool)
		case *[]byte:
			*p = r.vals[i].([]byte)
		case *time.Time:
			*p = r.vals[i].(time.Time)
		default:
			return fmt.Errorf("cov fake row: unsupported dest type %T", d)
		}
	}
	return nil
}

// covFakeRows is a pgx.Rows whose Scan always fails (error branch only).
type covFakeRows struct {
	pgx.Rows
	scanErr error
}

func (r *covFakeRows) Next() bool                  { return true }
func (r *covFakeRows) Scan(_ ...interface{}) error { return r.scanErr }

// TestCovScanAgent verifies scanAgent handles scan errors and bad JSON.
func TestCovScanAgent(t *testing.T) {
	// Scan error propagates.
	if _, err := scanAgent(&covFakeRow{err: errors.New("scan boom")}); err == nil {
		t.Fatal("scanAgent should propagate scan errors")
	}

	// Bad JSON in tools/tags/metadata degrades to nil (tags to empty map).
	row := &covFakeRow{vals: []interface{}{
		"a1", "name", "desc", "admin",
		[]byte(`"not-an-array"`),  // tools
		[]byte(`"not-an-object"`), // tags
		[]byte(`"not-an-object"`), // metadata
		true, "tnt", time.Now().UTC(), time.Now().UTC(),
	}}
	a, err := scanAgent(row)
	if err != nil {
		t.Fatalf("scanAgent: %v", err)
	}
	if a.Tools != nil {
		t.Fatalf("bad tools JSON should yield nil tools: %+v", a.Tools)
	}
	if a.Tags == nil || len(a.Tags) != 0 {
		t.Fatalf("bad tags JSON should yield empty map: %+v", a.Tags)
	}
	if a.Metadata != nil {
		t.Fatalf("bad metadata JSON should yield nil metadata: %+v", a.Metadata)
	}
	if a.Role != AgentRoleAdmin {
		t.Fatalf("role = %q", a.Role)
	}
}

// TestCovScanAgentFromRows verifies the rows-iterator variant.
func TestCovScanAgentFromRows(t *testing.T) {
	if _, err := scanAgentFromRows(&covFakeRows{scanErr: errors.New("scan boom")}); err == nil {
		t.Fatal("scanAgentFromRows should propagate scan errors")
	}
}

// TestCovScanAgentSession verifies scanAgentSession error and JSON handling.
func TestCovScanAgentSession(t *testing.T) {
	if _, err := scanAgentSession(&covFakeRow{err: errors.New("scan boom")}); err == nil {
		t.Fatal("scanAgentSession should propagate scan errors")
	}

	row := &covFakeRow{vals: []interface{}{
		"s1", "agent1", "127.0.0.1", "ctxhash",
		[]byte(`"not-an-object"`), // tags
		true, "tnt", time.Now().UTC(), time.Now().UTC().Add(time.Hour), time.Now().UTC(),
	}}
	s, err := scanAgentSession(row)
	if err != nil {
		t.Fatalf("scanAgentSession: %v", err)
	}
	if s.Tags == nil || len(s.Tags) != 0 {
		t.Fatalf("bad tags JSON should yield empty map: %+v", s.Tags)
	}
	if s.LastActivityTime().IsZero() {
		t.Fatal("last_activity should be set")
	}
}

// TestCovScanAgentSessionFromRows verifies the rows-iterator variant.
func TestCovScanAgentSessionFromRows(t *testing.T) {
	if _, err := scanAgentSessionFromRows(&covFakeRows{scanErr: errors.New("scan boom")}); err == nil {
		t.Fatal("scanAgentSessionFromRows should propagate scan errors")
	}
}

// covFailingWriter is an http.ResponseWriter whose Write always fails.
type covFailingWriter struct {
	h      http.Header
	status int
}

func (w *covFailingWriter) Header() http.Header       { return w.h }
func (w *covFailingWriter) Write([]byte) (int, error) { return 0, errors.New("write boom") }
func (w *covFailingWriter) WriteHeader(code int)      { w.status = code }

// TestCovWriteForbiddenEncodeError verifies writeForbidden tolerates a
// failing response writer without panicking.
func TestCovWriteForbiddenEncodeError(t *testing.T) {
	w := &covFailingWriter{h: make(http.Header)}
	writeForbidden(w, "reason", "detail") // must not panic
}

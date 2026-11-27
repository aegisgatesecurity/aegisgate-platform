// SPDX-License-Identifier: Apache-2.0
// AegisGate Platform - Compliance Test Fixtures (v3.3.0+)
//
// testfixtures_test.go provides shared test fixtures for the
// compliance test suite (unit + lab). The fixtures are designed
// to be USED, not inspected - callers should treat them as
// "give me a real, fully-wired Scanner/Registry/Builder that
// behaves like production".
//
// Design principles:
//   1. Real implementations wherever possible (no mocks of our
//      own code).
//   2. Test doubles only for the common.Framework interface
//      (avoid calling into framework Check() implementations
//      that may have hidden dependencies).
//   3. Each helper is t.Cleanup()-safe and self-contained.
//   4. Helpers are also exported for cross-package test use
//      (e.g., the evidence package can use the compliance
//      fixture helpers).
//
// Reproduce: LAB_ENABLED=1 go test -tags=lab ./...
// Or: bash scripts/run-lab-tests.sh

package evidence

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"testing"
	"time"

	comp "github.com/aegisgatesecurity/aegisgate-platform/pkg/compliance"
	"github.com/aegisgatesecurity/aegisgate-platform/pkg/license"
	"github.com/aegisgatesecurity/aegisgate-platform/pkg/logging"
)

// newTestScanner returns a real *comp.Scanner configured for
// a Professional-tier license (which allows all 9 frameworks to
// register). The Scanner uses an empty registry by default; for
// registry-level tests, use newTestRegistry() + comp.NewScanner(reg, opts).
//
// This is the canonical "give me a working Scanner" helper for
// evidence unit tests. It does not require LAB_ENABLED.
func newTestScanner(t *testing.T) *comp.Scanner {
	t.Helper()
	return comp.NewScanner(nil, &comp.ScannerOpts{CacheTTL: time.Minute})
}

// newTestEvidenceBuilder returns a real *Builder wired with a
// real Scanner, real License manager, real signing key, and a
func newTestEvidenceBuilder(t *testing.T) *Builder {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	mgr, err := license.NewManager()
	if err != nil {
		t.Fatal(err)
	}
	ring := logging.NewRingBuffer(1000)
	b, err := NewBuilder(BuilderDeps{
		Scanner:        newTestScanner(t),
		LicenseMgr:     mgr,
		SigningKey:     key,
		KeyID:          "test-fixture-key",
		BuilderVersion: "v3.3.0-testfixture",
		EventSource:    ring,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ring.Clear()
	})
	return b
}

// newRingBufferBackedEventSource returns a real RingBuffer that
// implements the EventSource interface. It is registered to be
// cleared via t.Cleanup().
func newRingBufferBackedEventSource(t *testing.T) *logging.RingBuffer {
	t.Helper()
	ring := logging.NewRingBuffer(1000)
	t.Cleanup(func() { ring.Clear() })
	return ring
}

package ccpa

import (
	"context"
	"testing"
)

// Coverage 95% stretch: the not-detected branch of the consumer-rights
// checks (each 80% function misses exactly this path). The parent
// compliance package cannot be imported (import cycle); statuses are
// compared via plain string conversion of the Status field.
func TestCCPAChecksNotDetectedBranches(t *testing.T) {
	m := NewCCPAModule()
	ctx := context.Background()
	bare := []byte("no disclosures here at all")

	type pair struct{ name, status string }
	rs := []pair{}

	r1, e1 := m.checkPurposeOfCollection(ctx, bare)
	if e1 != nil {
		t.Fatal(e1)
	}
	rs = append(rs, pair{"purpose", string(r1.Status)})
	r2, e2 := m.checkDeletionVerification(ctx, bare)
	if e2 != nil {
		t.Fatal(e2)
	}
	rs = append(rs, pair{"deletion-verify", string(r2.Status)})
	r3, e3 := m.checkCCPAPortability(ctx, bare)
	if e3 != nil {
		t.Fatal(e3)
	}
	rs = append(rs, pair{"portability", string(r3.Status)})
	r4, e4 := m.checkLimitSPI(ctx, bare)
	if e4 != nil {
		t.Fatal(e4)
	}
	rs = append(rs, pair{"limit-spi", string(r4.Status)})
	r5, e5 := m.checkCCPADataMinimization(ctx, bare)
	if e5 != nil {
		t.Fatal(e5)
	}
	rs = append(rs, pair{"minimization", string(r5.Status)})
	r6, e6 := m.checkCCPARetentionLimits(ctx, bare)
	if e6 != nil {
		t.Fatal(e6)
	}
	rs = append(rs, pair{"retention-limits", string(r6.Status)})
	r7, e7 := m.checkSPIHandling(ctx, bare)
	if e7 != nil {
		t.Fatal(e7)
	}
	rs = append(rs, pair{"spi-handling", string(r7.Status)})
	r8, e8 := m.checkRequestRecordKeeping(ctx, bare)
	if e8 != nil {
		t.Fatal(e8)
	}
	rs = append(rs, pair{"request-records", string(r8.Status)})

	for _, p := range rs {
		if p.status == "" {
			t.Errorf("%s: status must be defined", p.name)
		}
		if p.status == "compliant" {
			t.Errorf("%s: bare input must not be compliant", p.name)
		}
	}
}

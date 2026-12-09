package pqcsign

import (
	"testing"
	"time"
)

func TestSunsetPolicyClassicalAcceptable(t *testing.T) {
	cutoff, err := time.Parse(time.RFC3339, "2027-06-30T23:59:59Z")
	if err != nil {
		t.Fatalf("parsing cutoff: %v", err)
	}

	policy := &SunsetPolicy{ClassicalCutoff: cutoff}

	cases := []struct {
		name     string
		issuedAt string
		want     bool
	}{
		{"at cutoff is acceptable", "2027-06-30T23:59:59Z", true},
		{"before cutoff is acceptable", "2027-06-30T00:00:00Z", true},
		{"after cutoff is rejected", "2027-07-01T00:00:00Z", false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			issuedAt, err := time.Parse(time.RFC3339, tc.issuedAt)
			if err != nil {
				t.Fatalf("parsing issuedAt %q: %v", tc.issuedAt, err)
			}
			if got := policy.ClassicalAcceptable(issuedAt); got != tc.want {
				t.Errorf("ClassicalAcceptable(%s) = %v, want %v", tc.issuedAt, got, tc.want)
			}
		})
	}
}

func TestSunsetPolicyZeroValueFailClosed(t *testing.T) {
	policy := &SunsetPolicy{}

	cases := []struct {
		name     string
		issuedAt string
	}{
		{"zero issuedAt", "0001-01-01T00:00:00Z"},
		{"before cutoff", "2027-06-30T00:00:00Z"},
		{"at cutoff", "2027-06-30T23:59:59Z"},
		{"after cutoff", "2027-07-01T00:00:00Z"},
		{"far future", "2999-12-31T23:59:59Z"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			issuedAt, err := time.Parse(time.RFC3339, tc.issuedAt)
			if err != nil {
				t.Fatalf("parsing issuedAt %q: %v", tc.issuedAt, err)
			}
			if policy.ClassicalAcceptable(issuedAt) {
				t.Errorf("zero-value SunsetPolicy.ClassicalAcceptable(%s) = true, want false (fail-closed)", tc.issuedAt)
			}
		})
	}
}

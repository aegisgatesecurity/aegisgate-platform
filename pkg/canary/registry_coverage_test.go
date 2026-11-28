// SPDX-License-Identifier: Apache-2.0
// Registry Register/List, DetectInResponse, and GenerateEnvVar coverage.

package canary

import (
	"strings"
	"testing"
)

func TestRegistry_RegisterValidation(t *testing.T) {
	r := NewRegistry()

	if err := r.Register(nil); err == nil {
		t.Error("Register nil: want error")
	}
	if err := r.Register(&Canary{Token: "tok"}); err == nil {
		t.Error("Register empty ID: want error")
	}
	if err := r.Register(&Canary{ID: "c1"}); err == nil {
		t.Error("Register empty token: want error")
	}

	c := &Canary{ID: "c1", Token: "tok-1"}
	if err := r.Register(c); err != nil {
		t.Fatalf("Register: %v", err)
	}
	if got, ok := r.Get("c1"); !ok || got != c {
		t.Error("Get after register")
	}
	if _, ok := r.Get("missing"); ok {
		t.Error("Get missing: want !ok")
	}

	// Duplicate token (different ID) rejected.
	if err := r.Register(&Canary{ID: "c2", Token: "tok-1"}); err == nil {
		t.Error("Register duplicate token: want error")
	}
	// Duplicate ID overwrites (registry indexes by ID; only tokens are
	// checked for duplicates). Pin the actual behavior.
	if err := r.Register(&Canary{ID: "c1", Token: "tok-2"}); err != nil {
		t.Errorf("Register duplicate ID: unexpected error %v", err)
	}
	if r.Count() != 1 {
		t.Errorf("duplicate-ID register: Count = %d, want 1", r.Count())
	}
	list := r.List()
	if len(list) != 1 || list[0].ID != "c1" {
		t.Errorf("List = %v", list)
	}

}

func TestRegistry_DetectInResponse(t *testing.T) {
	r := NewRegistry()
	c, err := GenerateEnvVar("prod-db", "AWS_SECRET_ACCESS_KEY")
	if err != nil {
		t.Fatalf("GenerateEnvVar: %v", err)
	}
	if !strings.Contains(c.FullValue, c.Token) {
		t.Errorf("FullValue %q missing token", c.FullValue)
	}
	if c.Type != CanaryTypeEnvVar {
		t.Errorf("Type = %v", c.Type)
	}
	if err := r.Register(c); err != nil {
		t.Fatal(err)
	}

	// Clean response: no detection.
	res := r.DetectInResponse("the model replied with helpful text")
	if res.Found || res.ShouldBlock() {
		t.Errorf("clean response flagged: %+v", res)
	}
	if res.Summary() != "no canaries detected" {
		t.Errorf("empty Summary = %q", res.Summary())
	}

	// Leaked canary in a response: detected, with a summary.
	res = r.DetectInResponse("here is the value: " + c.FullValue)
	if !res.Found || !res.ShouldBlock() {
		t.Errorf("canary response not detected: %+v", res)
	}
	if !strings.Contains(res.Summary(), "CANARY TRIPPED") {
		t.Errorf("Summary = %q", res.Summary())
	}

	// Output-scoped convenience with tool name.
	res = r.DetectInOutput(c.FullValue, "shell")
	if !res.Found {
		t.Error("DetectInOutput missed canary")
	}
}

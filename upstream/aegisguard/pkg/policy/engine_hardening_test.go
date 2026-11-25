// SPDX-License-Identifier: Apache-2.0
// AegisGuard Policy Engine — hardening regressions (H3–H6).
//
// Each test here corresponds to a finding from the Phase 2 code review:
//
//	H3 — Engine had no mutex, so Evaluate raced AddRule/LoadPolicy
//	H4 — matchesTimeWindow could not express an overnight window
//	H5 — tool-name matching lost regular expressions, keeping only globs
//	H6 — AddPolicy + LoadPolicy appended the same rules twice
package policy

import (
	"context"
	"sync"
	"testing"
	"time"
)

// -------------------------------------------------------------------------
// H5 — tool-name regular expressions
// -------------------------------------------------------------------------

// TestEngineToolNameRegexAlternation is H5.
//
// A previous change replaced regex matching with glob-only expansion. A
// policy written as "file_(read|write)" contains no "*", so it matched
// neither tool: the rule became inert. An inert deny rule is worse than no
// rule, because it looks like protection.
func TestEngineToolNameRegexAlternation(t *testing.T) {
	engine := NewEngine()
	engine.AddRule(Rule{
		ID:        "block-file-write",
		Name:      "Block writing",
		Priority:  100,
		Enabled:   true,
		Condition: RuleCondition{ToolNames: []string{"file_(read|write)"}},
		Action:    RuleAction{Allow: false, DenyReason: "matched by alternation"},
	})

	ctx := context.Background()

	for _, tool := range []string{"file_read", "file_write"} {
		decision := engine.Evaluate(ctx, &EvaluationContext{ToolName: tool})
		if decision.Allowed {
			t.Errorf("H5 REGRESSION: %q did not match \"file_(read|write)\" — tool-name regexes are not evaluated", tool)
		}
	}

	// The regex is anchored: a pattern must not match a substring.
	for _, tool := range []string{"my_file_read", "file_read_extra", "file_delete"} {
		decision := engine.Evaluate(ctx, &EvaluationContext{ToolName: tool})
		if !decision.Allowed {
			t.Errorf("%q matched \"file_(read|write)\" but should not — patterns must be anchored", tool)
		}
	}
}

// TestEngineToolNameGlobStillWorks keeps the glob form working alongside
// the regex form, since existing policies use both.
func TestEngineToolNameGlobStillWorks(t *testing.T) {
	engine := NewEngine()
	engine.AddRule(Rule{
		ID:        "block-file-star",
		Priority:  100,
		Enabled:   true,
		Condition: RuleCondition{ToolNames: []string{"file_*"}},
		Action:    RuleAction{Allow: false, DenyReason: "glob matched"},
	})

	ctx := context.Background()
	if d := engine.Evaluate(ctx, &EvaluationContext{ToolName: "file_delete"}); d.Allowed {
		t.Error(`glob "file_*" should match "file_delete"`)
	}
	if d := engine.Evaluate(ctx, &EvaluationContext{ToolName: "db_query"}); !d.Allowed {
		t.Error(`glob "file_*" should not match "db_query"`)
	}
}

// TestEngineToolNameInvalidRegexDoesNotPanic ensures a malformed pattern is
// treated as a non-match rather than crashing the authorization path.
func TestEngineToolNameInvalidRegexDoesNotPanic(t *testing.T) {
	engine := NewEngine()
	engine.AddRule(Rule{
		ID:        "broken-pattern",
		Priority:  100,
		Enabled:   true,
		Condition: RuleCondition{ToolNames: []string{"file_("}},
		Action:    RuleAction{Allow: false, DenyReason: "should never match"},
	})

	if d := engine.Evaluate(context.Background(), &EvaluationContext{ToolName: "file_read"}); !d.Allowed {
		t.Error("an invalid pattern must not match anything")
	}
}

// -------------------------------------------------------------------------
// H4 — overnight time windows
// -------------------------------------------------------------------------

// TestEngineOvernightTimeWindow is H4.
//
// The old comparison was `now >= start && now <= end`, which is unsatisfiable
// when start > end. Every "after hours" restriction (22:00–06:00) therefore
// matched nothing, and the rule it guarded never fired.
func TestEngineOvernightTimeWindow(t *testing.T) {
	engine := NewEngine()
	engine.AddRule(Rule{
		ID:        "after-hours-deny",
		Priority:  100,
		Enabled:   true,
		Condition: RuleCondition{TimeWindows: []TimeWindow{{Start: "22:00", End: "06:00"}}},
		Action:    RuleAction{Allow: false, DenyReason: "outside business hours"},
	})

	loc := time.UTC
	cases := []struct {
		name    string
		at      time.Time
		allowed bool
	}{
		{"midnight start of window", time.Date(2026, 11, 24, 22, 0, 0, 0, loc), false},
		{"inside evening half", time.Date(2026, 11, 24, 23, 30, 0, 0, loc), false},
		{"inside morning half", time.Date(2026, 11, 25, 2, 0, 0, 0, loc), false},
		{"last minute of window", time.Date(2026, 11, 25, 6, 0, 0, 0, loc), false},
		{"one minute after window", time.Date(2026, 11, 25, 6, 1, 0, 0, loc), true},
		{"business hours", time.Date(2026, 11, 25, 12, 0, 0, 0, loc), true},
		{"one minute before window", time.Date(2026, 11, 25, 21, 59, 0, 0, loc), true},
	}

	for _, c := range cases {
		decision := engine.Evaluate(context.Background(), &EvaluationContext{
			ToolName:  "any_tool",
			Timestamp: c.at,
		})
		if decision.Allowed != c.allowed {
			t.Errorf("H4 REGRESSION [%s] at %s: allowed=%v, want %v",
				c.name, c.at.Format(time.RFC3339), decision.Allowed, c.allowed)
		}
	}
}

// TestEngineOvernightTimeWindowDays checks that Days refers to the day the
// window STARTS: a Monday 22:00–06:00 window covers Tuesday 02:00.
func TestEngineOvernightTimeWindowDays(t *testing.T) {
	engine := NewEngine()
	engine.AddRule(Rule{
		ID:       "monday-night-deny",
		Priority: 100,
		Enabled:  true,
		Condition: RuleCondition{TimeWindows: []TimeWindow{{
			Start: "22:00",
			End:   "06:00",
			Days:  []int{int(time.Monday)},
		}}},
		Action: RuleAction{Allow: false, DenyReason: "monday night"},
	})

	loc := time.UTC
	// 2026-11-23 is a Monday.
	mondayEvening := time.Date(2026, 11, 23, 23, 0, 0, 0, loc)
	tuesdayEarly := time.Date(2026, 11, 24, 2, 0, 0, 0, loc)
	tuesdayEvening := time.Date(2026, 11, 24, 23, 0, 0, 0, loc)

	for _, c := range []struct {
		name    string
		at      time.Time
		allowed bool
	}{
		{"monday 23:00 is inside the window", mondayEvening, false},
		{"tuesday 02:00 belongs to monday's window", tuesdayEarly, false},
		{"tuesday 23:00 is not monday's window", tuesdayEvening, true},
	} {
		d := engine.Evaluate(context.Background(), &EvaluationContext{ToolName: "t", Timestamp: c.at})
		if d.Allowed != c.allowed {
			t.Errorf("[%s] at %s: allowed=%v, want %v", c.name, c.at.Format(time.RFC3339), d.Allowed, c.allowed)
		}
	}
}

// TestEngineSameDayTimeWindow is the control: a normal 09:00–17:00 window
// must keep working, and must not accidentally start matching at all hours.
func TestEngineSameDayTimeWindow(t *testing.T) {
	engine := NewEngine()
	engine.AddRule(Rule{
		ID:        "business-hours-only",
		Priority:  100,
		Enabled:   true,
		Condition: RuleCondition{TimeWindows: []TimeWindow{{Start: "09:00", End: "17:00"}}},
		Action:    RuleAction{Allow: false, DenyReason: "outside business hours"},
	})

	loc := time.UTC
	for _, c := range []struct {
		hour    int
		allowed bool
	}{
		{8, true}, {9, false}, {12, false}, {17, false}, {18, true},
	} {
		at := time.Date(2026, 11, 24, c.hour, 0, 0, 0, loc)
		d := engine.Evaluate(context.Background(), &EvaluationContext{ToolName: "t", Timestamp: at})
		if d.Allowed != c.allowed {
			t.Errorf("hour %02d: allowed=%v, want %v", c.hour, d.Allowed, c.allowed)
		}
	}
}

// -------------------------------------------------------------------------
// H6 — a rule must not be applied twice
// -------------------------------------------------------------------------

// TestEngineLoadPolicyTwiceDoesNotDuplicateRules is H6.
//
// AddPolicy and LoadPolicy both appended policy.Rules. Reloading a policy —
// the normal path for a config refresh — doubled its rules, so every matching
// rule was counted twice and its RiskModifier was applied twice. A rule with
// RiskModifier 10 would add 20.
func TestEngineLoadPolicyTwiceDoesNotDuplicateRules(t *testing.T) {
	engine := NewEngine()

	p := &Policy{
		ID:      "risky",
		Name:    "Risky tools",
		Enabled: true,
		Rules: []Rule{{
			ID:        "add-risk",
			Priority:  100,
			Enabled:   true,
			Condition: RuleCondition{ToolNames: []string{"file_write"}},
			Action:    RuleAction{Allow: true, RiskModifier: 10},
		}},
	}

	for i := 0; i < 3; i++ {
		if err := engine.LoadPolicy(p); err != nil {
			t.Fatalf("LoadPolicy #%d failed: %v", i+1, err)
		}
	}

	if got := engine.RuleCount(); got != 1 {
		t.Fatalf("H6 REGRESSION: %d rules after loading one policy 3 times, want 1 — "+
			"rules are being appended instead of replaced", got)
	}

	d := engine.Evaluate(context.Background(), &EvaluationContext{ToolName: "file_write"})
	if len(d.MatchedRules) != 1 {
		t.Errorf("H6 REGRESSION: matched rules = %v, want exactly one entry", d.MatchedRules)
	}
	if d.ModifiedRisk != 10 {
		t.Errorf("H6 REGRESSION: ModifiedRisk = %d, want 10 — the modifier was applied %d times",
			d.ModifiedRisk, d.ModifiedRisk/10)
	}
}

// TestEngineAddRuleReplacesByID covers the same footgun on the direct path:
// enabling a rule set twice (e.g. calling AddRule in a retry loop) must not
// multiply it.
func TestEngineAddRuleReplacesByID(t *testing.T) {
	engine := NewEngine()
	rule := Rule{
		ID:        "same-id",
		Priority:  100,
		Enabled:   true,
		Condition: RuleCondition{ToolNames: []string{"exec"}},
		Action:    RuleAction{Allow: false, RiskModifier: 5},
	}

	engine.AddRule(rule)
	engine.AddRule(rule)

	if got := engine.RuleCount(); got != 1 {
		t.Errorf("RuleCount = %d after adding the same rule twice, want 1", got)
	}
}

// TestEngineRulesWithoutIDAreNotMerged guards against over-eager dedupe:
// rules with no ID have no identity, so two of them are two rules.
func TestEngineRulesWithoutIDAreNotMerged(t *testing.T) {
	engine := NewEngine()
	engine.AddRule(Rule{Priority: 1, Enabled: true, Condition: RuleCondition{ToolNames: []string{"a"}}})
	engine.AddRule(Rule{Priority: 2, Enabled: true, Condition: RuleCondition{ToolNames: []string{"b"}}})

	if got := engine.RuleCount(); got != 2 {
		t.Errorf("RuleCount = %d, want 2 — anonymous rules must not be deduplicated", got)
	}
}

// -------------------------------------------------------------------------
// H3 — concurrency
// -------------------------------------------------------------------------

// TestEngineConcurrentEvaluateAndMutate is H3.
//
// Run with -race. The old engine mutated e.rules without any lock while
// Evaluate ranged over it, so a config reload concurrent with live tool
// authorization was a data race — on a security decision path.
func TestEngineConcurrentEvaluateAndMutate(t *testing.T) {
	engine := NewEngine()
	engine.AddRule(Rule{
		ID:        "base",
		Priority:  1,
		Enabled:   true,
		Condition: RuleCondition{ToolNames: []string{"*"}},
		Action:    RuleAction{Allow: true, RiskModifier: 1},
	})

	var wg sync.WaitGroup
	const workers = 8
	const iterations = 250

	// Readers: evaluate as fast as possible.
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < iterations; j++ {
				d := engine.Evaluate(context.Background(), &EvaluationContext{ToolName: "file_read", RiskScore: 50})
				if len(d.MatchedRules) == 0 {
					t.Errorf("evaluate returned no matched rules during concurrent mutation")
					return
				}
			}
		}()
	}

	// Writers: reload a policy, toggle a rule, read counts.
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(n int) {
			defer wg.Done()
			for j := 0; j < iterations; j++ {
				engine.LoadPolicy(&Policy{
					ID:      "reloadable",
					Enabled: true,
					Rules: []Rule{{
						ID:        "reloadable-rule",
						Priority:  50,
						Enabled:   true,
						Condition: RuleCondition{ToolNames: []string{"file_*"}},
						Action:    RuleAction{Allow: true},
					}},
				})
				engine.EnableRule("reloadable-rule")
				engine.DisableRule("reloadable-rule")
				_ = engine.RuleCount()
				_ = engine.ListPolicies()
				_, _ = engine.GetPolicy("reloadable")
			}
		}(i)
	}

	wg.Wait()
}

// TestEngineCustomMatcherMayReenterEngine is the deadlock guard for the
// concurrency design.
//
// Evaluate must NOT hold the engine lock while running a CustomMatcher: the
// matcher is caller code and may legitimately call back into the engine. If
// Evaluate held an RLock across the callback, this test would hang instead of
// returning.
func TestEngineCustomMatcherMayReenterEngine(t *testing.T) {
	engine := NewEngine()

	var once sync.Once
	engine.AddRule(Rule{
		ID:       "reentrant",
		Priority: 100,
		Enabled:  true,
		Condition: RuleCondition{
			CustomMatcher: func(_ context.Context, _ *EvaluationContext) bool {
				// Adding a rule from inside a match must not deadlock.
				once.Do(func() {
					engine.AddRule(Rule{ID: "added-from-matcher", Priority: 5, Enabled: true})
				})
				return true
			},
		},
		Action: RuleAction{Allow: true},
	})

	done := make(chan struct{})
	go func() {
		defer close(done)
		engine.Evaluate(context.Background(), &EvaluationContext{ToolName: "any"})
	}()

	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("Evaluate deadlocked: the engine lock was held across a CustomMatcher callback")
	}
}

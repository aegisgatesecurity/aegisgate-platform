// Package policy - Policy engine for agent security rules
// Evaluates security policies against agent actions
package policy

import (
	"context"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

// Engine evaluates security policies.
//
// Concurrency: an Engine is safe for concurrent use. Every method that reads
// or mutates rules/policies takes mu. Evaluate snapshots the enabled rules
// under a read lock and releases it before running match logic, because
// RuleCondition.CustomMatcher is arbitrary caller code that may re-enter the
// engine (e.g. call AddRule). Holding a lock across that call would deadlock
// exactly the way a recursive RLock does in sync.RWMutex.
type Engine struct {
	mu       sync.RWMutex
	rules    []Rule
	policies map[string]*Policy
}

// compiledPatterns caches anchored tool-name regexes so that Evaluate does not
// recompile every policy pattern on every tool call. A pattern that failed to
// compile is cached as a nil value, so the failure is not retried per call.
var compiledPatterns sync.Map // string -> *regexp.Regexp (nil means invalid)

// compileToolPattern compiles and caches an anchored tool-name pattern.
// It returns nil when the pattern is not a valid regular expression.
func compileToolPattern(pattern string) *regexp.Regexp {
	if cached, ok := compiledPatterns.Load(pattern); ok {
		re, _ := cached.(*regexp.Regexp)
		return re
	}
	re, err := regexp.Compile("^(?:" + pattern + ")$")
	if err != nil {
		compiledPatterns.Store(pattern, (*regexp.Regexp)(nil))
		return nil
	}
	compiledPatterns.Store(pattern, re)
	return re
}

// Rule represents a single security rule
type Rule struct {
	ID          string
	Name        string
	Description string
	Condition   RuleCondition
	Action      RuleAction
	Priority    int
	Enabled     bool
}

// RuleCondition defines when a rule applies
type RuleCondition struct {
	ToolNames     []string
	RiskAbove     int
	SessionTags   map[string]string
	AgentIDs      []string
	AgentRoles    []string          // restrict to specific roles
	ParamPatterns map[string]string // param name → regex pattern
	TimeWindows   []TimeWindow
	CustomMatcher func(context.Context, *EvaluationContext) bool
}

// TimeWindow defines a time-based condition
type TimeWindow struct {
	Start string // HH:MM format
	End   string
	Days  []int // 0=Sunday, 6=Saturday
}

// RuleAction defines what happens when a rule matches
type RuleAction struct {
	Allow          bool
	DenyReason     string
	LogLevel       string
	NotifyChannels []string
	AddTags        map[string]string
	RiskModifier   int
}

// Policy is a collection of rules
type Policy struct {
	ID          string
	Name        string
	Description string
	Version     string
	Rules       []Rule
	Enabled     bool
}

// EvaluationContext contains context for policy evaluation
type EvaluationContext struct {
	ToolName  string
	SessionID string
	AgentID   string
	AgentRole string
	RiskScore int
	Params    map[string]interface{}
	Tags      map[string]string
	Timestamp time.Time
}

// Decision represents the result of policy evaluation
type Decision struct {
	Allowed      bool
	Reason       string
	MatchedRules []string
	ModifiedRisk int
}

// NewEngine creates a new policy engine
func NewEngine() *Engine {
	return &Engine{
		rules:    make([]Rule, 0),
		policies: make(map[string]*Policy),
	}
}

// AddRule adds a rule to the engine.
//
// Rules are keyed by ID: adding a rule whose ID already exists REPLACES the
// existing rule instead of appending a second copy. Appending duplicates
// caused the matched rule to be counted twice and its RiskModifier to be
// applied twice. Rules with an empty ID are never treated as duplicates,
// since they carry no identity to deduplicate on.
func (e *Engine) AddRule(rule Rule) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.upsertRules([]Rule{rule})
}

// AddPolicy adds a policy to the engine.
func (e *Engine) AddPolicy(policy Policy) {
	for i := range policy.Rules {
		policy.Rules[i].Enabled = policy.Enabled
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	e.policies[policy.ID] = &policy
	e.upsertRules(policy.Rules)
}

// upsertRules inserts or replaces rules by ID, then re-sorts by priority.
// Caller must hold e.mu for writing.
func (e *Engine) upsertRules(incoming []Rule) {
	index := make(map[string]int, len(e.rules))
	for i := range e.rules {
		if e.rules[i].ID != "" {
			index[e.rules[i].ID] = i
		}
	}

	for _, r := range incoming {
		if r.ID != "" {
			if i, ok := index[r.ID]; ok {
				e.rules[i] = r
				continue
			}
		}
		e.rules = append(e.rules, r)
		if r.ID != "" {
			index[r.ID] = len(e.rules) - 1
		}
	}
	e.sortRules()
}

// sortRules sorts rules by priority (highest first).
// Caller must hold e.mu for writing.
func (e *Engine) sortRules() {
	sort.SliceStable(e.rules, func(i, j int) bool {
		return e.rules[i].Priority > e.rules[j].Priority
	})
}

// Evaluate evaluates all applicable rules and returns a decision.
// Rules are evaluated in priority order (highest first). The first
// matching rule makes the allow/deny decision. Subsequent matching
// rules can still modify risk score.
//
// The rule set is snapshotted under the read lock and evaluated after the
// lock is released: CustomMatcher callbacks may re-enter the engine, and
// holding the lock across them would deadlock.
func (e *Engine) Evaluate(ctx context.Context, evalCtx *EvaluationContext) Decision {
	matchedRules := make([]string, 0)
	modifiedRisk := 0
	allow := true
	reason := "allowed by default"
	decisionMade := false

	e.mu.RLock()
	rules := make([]Rule, len(e.rules))
	copy(rules, e.rules)
	e.mu.RUnlock()

	for _, rule := range rules {
		if !rule.Enabled {
			continue
		}

		if e.matchesCondition(ctx, &rule.Condition, evalCtx) {
			matchedRules = append(matchedRules, rule.ID)
			modifiedRisk += rule.Action.RiskModifier

			if !decisionMade {
				// First (highest priority) matching rule makes the decision
				if !rule.Action.Allow {
					allow = false
					reason = rule.Action.DenyReason
					if reason == "" {
						reason = "denied by policy rule: " + rule.ID
					}
				} else {
					allow = true
					reason = "allowed by policy rule: " + rule.ID
				}
				decisionMade = true
			}
		}
	}

	return Decision{
		Allowed:      allow,
		Reason:       reason,
		MatchedRules: matchedRules,
		ModifiedRisk: modifiedRisk,
	}
}

// matchesCondition checks if an evaluation context matches a rule condition
func (e *Engine) matchesCondition(ctx context.Context, cond *RuleCondition, evalCtx *EvaluationContext) bool {
	// Check tool names. Three forms are supported, in this order:
	//   1. "*"                  — matches every tool
	//   2. exact name           — matches that tool only
	//   3. glob (contains "*")  — "file_*" matches "file_read"
	//   4. regular expression   — "file_(read|write)" matches both
	//
	// Form 4 was lost in a previous change that left only glob expansion, so
	// existing policies written as alternations silently stopped matching
	// anything at all — a policy that matches nothing denies nothing. The
	// regex is anchored so a pattern only matches whole tool names; use a glob
	// or an explicit ".*" to match prefixes.
	if len(cond.ToolNames) > 0 {
		found := false
		for _, name := range cond.ToolNames {
			if name == "*" || name == evalCtx.ToolName {
				found = true
				break
			}
			// Glob-style wildcards (e.g. "file_*").
			if strings.Contains(name, "*") {
				pattern := "^" + strings.ReplaceAll(regexp.QuoteMeta(name), "\\*", ".*") + "$"
				if matched, _ := regexp.MatchString(pattern, evalCtx.ToolName); matched {
					found = true
					break
				}
				continue
			}
			// Regular expression (e.g. "file_(read|write)").
			if re := compileToolPattern(name); re != nil && re.MatchString(evalCtx.ToolName) {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}

	// Check risk score
	if cond.RiskAbove > 0 && evalCtx.RiskScore <= cond.RiskAbove {
		return false
	}

	// Check agent IDs
	if len(cond.AgentIDs) > 0 {
		found := false
		for _, id := range cond.AgentIDs {
			if id == evalCtx.AgentID {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}

	// Check agent roles
	if len(cond.AgentRoles) > 0 {
		found := false
		for _, role := range cond.AgentRoles {
			if role == evalCtx.AgentRole {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}

	// Check session tags
	for k, v := range cond.SessionTags {
		if evalCtx.Tags == nil {
			return false
		}
		if evalCtx.Tags[k] != v {
			return false
		}
	}

	// Check parameter patterns (param name → regex pattern)
	for paramName, pattern := range cond.ParamPatterns {
		val, ok := evalCtx.Params[paramName]
		if !ok {
			return false
		}
		strVal := fmt.Sprintf("%v", val)
		matched, err := regexp.MatchString(pattern, strVal)
		if err != nil || !matched {
			return false
		}
	}

	// Check time windows
	if len(cond.TimeWindows) > 0 {
		ts := evalCtx.Timestamp
		if ts.IsZero() {
			ts = time.Now()
		}
		matched := false
		for _, tw := range cond.TimeWindows {
			if e.matchesTimeWindow(tw, ts) {
				matched = true
				break
			}
		}
		if !matched {
			return false
		}
	}

	// Check custom matcher
	if cond.CustomMatcher != nil {
		return cond.CustomMatcher(ctx, evalCtx)
	}

	return true
}

// matchesTimeWindow checks if a timestamp falls within a time window.
//
// Windows that wrap past midnight are supported: a window is "overnight" when
// End is earlier than Start (e.g. 22:00–06:00). The previous implementation
// required now >= start && now <= end, which can never be true for such a
// window, so any overnight restriction silently matched nothing.
//
// Days refers to the day the window STARTS. For the post-midnight half of an
// overnight window the effective day is therefore the previous weekday: a
// Monday 22:00–06:00 window covers Monday 22:00 through Tuesday 06:00.
func (e *Engine) matchesTimeWindow(tw TimeWindow, ts time.Time) bool {
	// Check time range first: an overnight window shifts the day it belongs to.
	if tw.Start == "" || tw.End == "" {
		// No time bound; the day check below applies to the timestamp itself.
		return e.matchesWindowDay(tw, int(ts.Weekday()))
	}

	startTime, errS := time.Parse("15:04", tw.Start)
	endTime, errE := time.Parse("15:04", tw.End)
	if errS != nil || errE != nil {
		return false
	}
	nowMinutes := ts.Hour()*60 + ts.Minute()
	startMinutes := startTime.Hour()*60 + startTime.Minute()
	endMinutes := endTime.Hour()*60 + endTime.Minute()

	// Within the window on the timestamp's own day?
	if startMinutes <= endMinutes {
		if nowMinutes < startMinutes || nowMinutes > endMinutes {
			return false
		}
		return e.matchesWindowDay(tw, int(ts.Weekday()))
	}

	// Overnight window (end < start). Two disjoint parts:
	//   [start, 24:00) on the start day, and [00:00, end] on the NEXT day.
	if nowMinutes >= startMinutes {
		// Still on the day the window started.
		return e.matchesWindowDay(tw, int(ts.Weekday()))
	}
	if nowMinutes <= endMinutes {
		// After midnight: the window belongs to the previous weekday.
		prevDay := int((ts.Weekday() + 6) % 7)
		return e.matchesWindowDay(tw, prevDay)
	}
	return false
}

// matchesWindowDay reports whether the window's Days filter admits the given
// weekday. An empty Days list admits every day.
func (e *Engine) matchesWindowDay(tw TimeWindow, wday int) bool {
	if len(tw.Days) == 0 {
		return true
	}
	for _, d := range tw.Days {
		if d == wday {
			return true
		}
	}
	return false
}

// LoadPolicy loads a policy from YAML/JSON.
// Rules are enabled if the policy is enabled, or if the policy's Enabled
// field is false (zero value) — this maintains backward compatibility where
// LoadPolicy always enabled rules.
//
// Loading the same policy twice replaces its rules instead of appending
// duplicates, so a reload cannot double-count matched rules or apply a
// rule's RiskModifier twice.
func (e *Engine) LoadPolicy(policy *Policy) error {
	enableRules := policy.Enabled
	if !enableRules {
		// Backward compat: if policy.Enabled is false (zero value),
		// still enable rules (old behavior).
		enableRules = true
	}
	for i := range policy.Rules {
		policy.Rules[i].Enabled = enableRules
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	e.policies[policy.ID] = policy
	e.upsertRules(policy.Rules)
	return nil
}

// GetPolicy retrieves a policy by ID.
//
// The returned policy is a copy: handing out the internal pointer would let a
// caller read its rules while another goroutine mutates them, which is the
// data race this engine's mutex exists to prevent.
func (e *Engine) GetPolicy(id string) (*Policy, bool) {
	e.mu.RLock()
	defer e.mu.RUnlock()
	p, ok := e.policies[id]
	if !ok || p == nil {
		return nil, false
	}
	clone := *p
	clone.Rules = append([]Rule(nil), p.Rules...)
	return &clone, true
}

// DeletePolicy removes a policy from the engine
func (e *Engine) DeletePolicy(id string) error {
	e.mu.Lock()
	defer e.mu.Unlock()

	if _, ok := e.policies[id]; !ok {
		return ErrPolicyNotFound
	}

	// Remove rules associated with this policy
	policy := e.policies[id]
	e.rules = filterRules(e.rules, policy.Rules)

	delete(e.policies, id)
	return nil
}

// ListPolicies returns all policy IDs
func (e *Engine) ListPolicies() []string {
	e.mu.RLock()
	defer e.mu.RUnlock()
	ids := make([]string, 0, len(e.policies))
	for id := range e.policies {
		ids = append(ids, id)
	}
	return ids
}

// filterRules removes rules belonging to a specific policy
func filterRules(allRules []Rule, policyRules []Rule) []Rule {
	policyRuleIDs := make(map[string]bool)
	for _, r := range policyRules {
		policyRuleIDs[r.ID] = true
	}

	result := make([]Rule, 0)
	for _, r := range allRules {
		if !policyRuleIDs[r.ID] {
			result = append(result, r)
		}
	}
	return result
}

// DisableRule disables a rule
func (e *Engine) DisableRule(ruleID string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	for i := range e.rules {
		if e.rules[i].ID == ruleID {
			e.rules[i].Enabled = false
		}
	}
}

// EnableRule enables a rule
func (e *Engine) EnableRule(ruleID string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	for i := range e.rules {
		if e.rules[i].ID == ruleID {
			e.rules[i].Enabled = true
		}
	}
}

// RuleCount returns the total number of rules.
func (e *Engine) RuleCount() int {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return len(e.rules)
}

// CommonRules returns a set of common security rules
func CommonRules() []Rule {
	return []Rule{
		{
			ID:          "block-shell",
			Name:        "Block Shell Commands",
			Description: "Block direct shell command execution",
			Condition: RuleCondition{
				ToolNames: []string{"shell", "bash", "exec", "cmd"},
			},
			Action: RuleAction{
				Allow:      false,
				DenyReason: "Shell commands are not allowed",
				LogLevel:   "warn",
			},
			Priority: 100,
			Enabled:  true,
		},
		{
			ID:          "block-file-delete",
			Name:        "Block File Deletion",
			Description: "Block file deletion operations",
			Condition: RuleCondition{
				ToolNames: []string{"file_delete", "rm", "unlink"},
			},
			Action: RuleAction{
				Allow:      false,
				DenyReason: "File deletion requires approval",
				LogLevel:   "warn",
			},
			Priority: 90,
			Enabled:  true,
		},
		{
			ID:          "high-risk-alert",
			Name:        "High Risk Alert",
			Description: "Alert on high-risk operations",
			Condition: RuleCondition{
				RiskAbove: 70,
			},
			Action: RuleAction{
				Allow:          true,
				LogLevel:       "alert",
				NotifyChannels: []string{"security"},
				RiskModifier:   10,
			},
			Priority: 80,
			Enabled:  true,
		},
	}
}

// PolicyError represents a policy-related error
type PolicyError struct {
	message string
}

func (e *PolicyError) Error() string {
	return e.message
}

// Errors
var (
	ErrPolicyNotFound = &PolicyError{"policy not found"}
)

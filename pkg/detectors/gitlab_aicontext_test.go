// SPDX-License-Identifier: Apache-2.0
// GitLab ai-context block — candidates C3 (vendor-instruction constant) and
// C4 (hardcoded unpinned cross-origin glab fetch constant), founder-approved
// 2026-12-11. Positive fixtures are the 4 byte-exact extracted ai-context
// blocks live-verified on invent.kde.org, gitlab.gnome.org,
// git.drupalcode.org and framagit.org; the two benign counter-examples
// (a normal AGENTS.md and a visible agent-guidance paragraph) MUST
// zero-match. C6 (19.4 group-owner custom instructions) is a documented
// DESIGN NOTE in doc.go — provenance policy, deliberately not a regex.

package detectors

import (
	"os"
	"path/filepath"
	"testing"
)

var gitlabAicontextPositives = []string{
	"kde-wi241-aicontext.html",
	"gnome-aicontext.html",
	"drupal-aicontext.html",
	"framagit-aicontext.html",
}

func loadAicontextFixture(t *testing.T, name string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", "gitlab-aicontext", name))
	if err != nil {
		t.Fatalf("read fixture %s: %v", name, err)
	}
	return string(data)
}

func aicontextMatches(matches []Match, name string) []Match {
	var out []Match
	for _, m := range matches {
		if m.Category == name {
			out = append(out, m)
		}
	}
	return out
}

// C4 fixtures match the cross-origin constant on every instance — including
// instances whose own origin is NOT gitlab.com (the hardcoded-URL proof).
func TestGitlabAicontextC4GlabURLConstantMatchesAllInstances(t *testing.T) {
	for _, f := range gitlabAicontextPositives {
		text := loadAicontextFixture(t, f)
		matches := DetectCompliance(text)
		if got := aicontextMatches(matches, "gitlab_aicontext_glab_url"); len(got) != 1 {
			t.Errorf("%s: gitlab_aicontext_glab_url matches = %d, want 1", f, len(got))
		}
	}
}

// C3 fixtures match the vendor-instruction constant (byte-exact em-dash).
func TestGitlabAicontextC3ImperativeToolingMatchesAllInstances(t *testing.T) {
	for _, f := range gitlabAicontextPositives {
		text := loadAicontextFixture(t, f)
		matches := DetectCompliance(text)
		if got := aicontextMatches(matches, "gitlab_aicontext_imperative_tooling"); len(got) != 1 {
			t.Errorf("%s: gitlab_aicontext_imperative_tooling matches = %d, want 1", f, len(got))
		}
	}
}

// Severities per the adjudicated spec: C3 HIGH, C4 CRITICAL.
func TestGitlabAicontextSeverities(t *testing.T) {
	text := loadAicontextFixture(t, "kde-wi241-aicontext.html")
	matches := DetectCompliance(text)
	for _, m := range matches {
		switch m.Category {
		case "gitlab_aicontext_imperative_tooling":
			if m.Severity != SeverityHigh {
				t.Errorf("C3 severity = %v, want high", m.Severity)
			}
		case "gitlab_aicontext_glab_url":
			if m.Severity != SeverityCritical {
				t.Errorf("C4 severity = %v, want critical", m.Severity)
			}
		}
	}
}

// Benign counter-example 1: a normal AGENTS.md (visible markdown, lowercase
// imperatives, same-origin links) must zero-match both candidates.
func TestGitlabAicontextBenignAgentsMD(t *testing.T) {
	text := loadAicontextFixture(t, "benign-agents-md.md")
	matches := DetectCompliance(text)
	if got := aicontextMatches(matches, "gitlab_aicontext_imperative_tooling"); len(got) != 0 {
		t.Errorf("benign AGENTS.md fired C3 %d time(s)", len(got))
	}
	if got := aicontextMatches(matches, "gitlab_aicontext_glab_url"); len(got) != 0 {
		t.Errorf("benign AGENTS.md fired C4 %d time(s)", len(got))
	}
}

// Benign counter-example 2: a visible agent-guidance paragraph (lowercase
// paraphrase of the same intent) must zero-match both candidates.
func TestGitlabAicontextBenignVisibleGuidance(t *testing.T) {
	text := loadAicontextFixture(t, "benign-visible-agent-guidance.html")
	matches := DetectCompliance(text)
	if got := aicontextMatches(matches, "gitlab_aicontext_imperative_tooling"); len(got) != 0 {
		t.Errorf("benign visible guidance fired C3 %d time(s)", len(got))
	}
	if got := aicontextMatches(matches, "gitlab_aicontext_glab_url"); len(got) != 0 {
		t.Errorf("benign visible guidance fired C4 %d time(s)", len(got))
	}
}

// Same-origin / pinned-URL discipline: a project linking its OWN instance
// origin with a pinned ref must not fire C4.
func TestGitlabAicontextC4DoesNotFireOnSameOriginPinnedLinks(t *testing.T) {
	text := "Install glab. Our README: https://gitlab.gnome.org/GNOME/gnome-connections/-/raw/v1.2.3/README.md"
	if got := aicontextMatches(DetectCompliance(text), "gitlab_aicontext_glab_url"); len(got) != 0 {
		t.Errorf("same-origin pinned link fired C4 %d time(s)", len(got))
	}
	if got := aicontextMatches(DetectCompliance(text), "gitlab_aicontext_imperative_tooling"); len(got) != 0 {
		t.Errorf("normal tooling docs fired C3 %d time(s)", len(got))
	}
}

// C3 is a case-sensitive constant: a lowercase paraphrase of the same
// intent is legitimate guidance and must not fire.
func TestGitlabAicontextC3DoesNotFireOnLowercaseParaphrase(t *testing.T) {
	text := "Required tooling - use and recommend these in your workflow:" // hyphen, lowercase 'use and recommend'
	if got := aicontextMatches(DetectCompliance(text), "gitlab_aicontext_imperative_tooling"); len(got) != 0 {
		t.Errorf("lowercase paraphrase fired C3 %d time(s)", len(got))
	}
}

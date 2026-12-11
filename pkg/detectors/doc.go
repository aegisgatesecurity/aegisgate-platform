// SPDX-License-Identifier: Apache-2.0
// ========================================================================
// AegisGate Security Platform - Detector Engine & Pattern Library
// ========================================================================
//
// Shared detection engine plus the full regex pattern library.
//
// Engine (engine.go) compiles PatternDef slices into regexp.Regexp, merges
// patterns per category into single alternation regexes for one-pass
// scanning, filters by language, and adds Shannon entropy analysis for
// unknown secrets. The pattern library covers secrets, PII (US core/extended,
// international, financial), prompt injection (request-side), system prompt
// leakage, RAG threats (OWASP LLM08), XSS, malware, path traversal, dangerous
// functions, OT/ICS protocols, data exfil, social engineering, and agent
// poisoning. normalize.go applies idempotent and destructive normalizations
// (ROT13, keyboard-walk, escapes, entities, spacing) so obfuscated content
// still matches.
//
// -------------------------------------------------------------------------
// DESIGN NOTE — GitLab 19.4 group-owner custom instructions (candidate C6,
// founder-approved AS DESIGN 2026-12-11; HIGH severity, compliance facet).
// -------------------------------------------------------------------------
// C6 is a PROVENANCE-POLICY rule, deliberately NOT implemented as a regex
// and NOT enforced by this package. GitLab 19.4 (MR !245563, Sep 2026) lets
// group owners attach free-text "custom instructions" that are inherited
// by every subgroup/project — instruction content reaching a project's
// pages WITHOUT being committed or reviewed in that repo. Free-text custom
// instructions are indistinguishable from legitimate AGENTS.md guidance BY
// CONTENT ALONE; content-only matching here would exactly reproduce the
// false positive the doctrine forbids (flagging legitimate agent guidance).
// The compliance signal is the INHERITANCE CHANNEL: instruction provenance
// "group owner free text, inherited" rather than "repo-committed and
// reviewable". The enforcement shape, when policy support lands:
//   1. Provenance check: flag ai-context-block instruction text whose
//      wording diverges from the stock C2-C4 constants (block present but
//      wording diverges => custom instructions in play).
//   2. Policy rule: instruction-like content in the ai-context block must
//      trace to a committed, reviewable source (AGENTS.md / repo file);
//      inherited group-level free text fails the check.
// Watch item (MR !245983): the shipped-constant candidate
// "you should READ before starting work" should be re-verified against a
// live 19.4+ instance before promotion to a compiled pattern.
// Adjacent constants that ARE compiled here: gitlab_aicontext_imperative_
// tooling (C3) and gitlab_aicontext_glab_url (C4) in compliance.go.
// -------------------------------------------------------------------------
//
// =========================================================================

package detectors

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
// =========================================================================

package detectors

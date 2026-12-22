# ANP Protocol Qualification — 2026-12-22

**Scope:** E4 (AICM crosswalk + ANP qualification). Qualifies every AICM claim that
presents ANP (Agent Protocol — `pkg/anp`) as a runtime-enforced protocol of the
platform. This is a docs-only correction during the platform code-freeze; the
remediation (runtime wiring) is a code change and is queued post-thaw.

## Finding (receipts)

**`pkg/anp` is an implemented, tested guard suite that is NOT wired into the
platform's runtime request path.** This is the same class as the MITRE ATLAS
dead family (2026-12-22 wiring audit) and the v0.15.0 skills.sh rule: a family
that passes every test in its own package and is never invoked by the product.

Evidence (audited 2026-12-22):

1. **Implemented:** `pkg/anp` — 2,424 LOC: guard.go (505), types.go (264), 12
   guardrails (anp_task_origin_check, anp_capability_check, anp_rate_limit,
   anp_injection_scan, anp_step_integrity, anp_output_scan, anp_artifact_pii,
   anp_message_auth, anp_toxicity_scan, anp_exfil_check, anp_dangerous_tool,
   anp_social_engineering), doc.go documents the full guardrail table.
2. **Tested:** `go test ./pkg/anp/` → `ok ... 0.231s` (guard_test.go 598 LOC,
   coverage_95_test.go, output_95_test.go, coverage_final_test.go — live
   receipt, run 2026-12-22).
3. **Unwired:** the only importer outside `pkg/anp` itself is
   `tools/port-detections/main.go` (a development tool). `cmd/aegisgate-platform/
   main.go` imports `a2a` and `acp` and registers their servers/middleware on the
   proxy mux (lines 1323-1360); it references no `anp` symbol. The comment at
   main.go:295 listing "(response, anomaly, mcpserver, a2a, acp, anp) call to
   record" is stale — aspirational, not descriptive.
4. **The v0.2 dependency is documented in code:** `pkg/aibom/types.go:319` —
   "v0.1: not enumerated; v0.2 will wire to anp.Registry."

## Qualified statement (the honest claim)

- Runtime-enforced protocols: **4 of 5** — MCP (`pkg/mcpserver`), A2A
  (`pkg/a2a`, middleware + response guard, registered in main.go), ACP
  (`pkg/acp`, imported in main.go), HTTP.
- ANP: guards **implemented and tested as a library**, runtime wiring
  **pending** — post-thaw queue item. AIBOM inventory claims for ANP remain
  valid (the AIBOM type system enumerates ANP components; that is
  documentation, not enforcement).

## AICM claim corrections (this qualification)

| Location | Was | Now |
|---|---|---|
| aicm-aegisgate-control-mapping.md — Multi-Protocol Inspection | "MCP, A2A, ACP, ANP, HTTP — all with dedicated guards" | "4 of 5 runtime-enforced (MCP, A2A, ACP, HTTP); ANP = implemented library, wiring post-thaw (see anp-qualification-2026-12-22)" |
| aicm-aegisgate-control-mapping.md — §5 Pattern 2 | "5 AI protocols with dedicated guards" | qualified as above |
| crosswalk.csv AIS-08 | relevance: full | relevance: **partial** (runtime claim covers 4 of 5 protocols) |
| crosswalk.csv IPY-02 | relevance: full | relevance: **partial** (interface availability: 4 of 5 wired) |
| crosswalk.csv I&S-03, LOG-07, DSP-03, DSP-05, STA-08 | evidence bundles ANP with runtime protocols | evidence qualified: ANP unwired at runtime; AIBOM inventory claims unaffected |

Relevance-count effect on the mapping: AIS-08 and IPY-02 move Full → Partial.
Executive summary moves 66 Full / 77 Partial / 104 N/A → **64 Full / 79 Partial**
(Total Relevant unchanged at 143). The summary table in
aicm-aegisgate-control-mapping.md is corrected accordingly. AICM v1.1 row
totals were not re-audited beyond the protocol claims in this pass.

## Remediation (queued, post-thaw)

1. Wire `pkg/anp` into the platform request path alongside a2a/acp
   (registration + middleware in cmd/aegisgate-platform/main.go).
2. Add a runtime wiring test at the platform seam the same commit (the
   v0.15.x lesson made mechanical: an unwired family must fail a build check,
   not pass its package tests) — the platform's equivalent of
   TestScanWiringRegression.
3. Fix the stale main.go:295 comment and the aibom v0.2 note when wiring lands.
4. Re-run this qualification and restore AIS-08/IPY-02 to full with the wiring
   receipt appended to the crosswalk evidence.

**Why not now:** the platform is under a code-freeze + soak window
(ends 2027-01-01; uniform-instrumentation rule). Docs corrections do not touch
the runtime; the wiring does. The freeze asymmetry is the accepted condition,
not damage.

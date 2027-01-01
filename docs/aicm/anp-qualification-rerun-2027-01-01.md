# ANP Protocol Qualification — RE-RUN 2027-01-01 (restoration)

**Scope:** closes the remediation queue of
[anp-qualification-2026-12-22.md](anp-qualification-2026-12-22.md). The
thaw-day wiring landed; this re-run verifies each item and restores
AIS-08 / IPY-02 to FULL.

## Remediation verification (fresh receipts, 2027-01-01)

1. **WIRED:** `registerANPRoutes(proxyMux, version, cfg.ANP.Enabled,
   writeJSON)` at main.go:1762 — pkg/anp's guards are in the platform
   request path alongside a2a/acp (PR #218, merge b9ab639f). Default-off
   per founder ruling 2027-01-01 until this qualification cleared; the
   gated-response contract holds (explicit disabled JSON, never a 404).
2. **WIRING TESTS AT THE SEAM (the v0.15.x lesson, made mechanical):**
   TestANPWiringDisabledDefault PASS · TestANPWiringEnabled PASS ·
   TestANPWiringMainCallRegression PASS (fresh run 2027-01-01; the
   regression catch makes un-wiring a build failure).
   `go test ./pkg/anp/` ok.
3. **STALE NOTES FIXED:** main.go:324 comment now states the wiring;
   pkg/aibom/types.go v0.2 note updated to the honest state (registry
   enumeration remains a separate v0.2 item).
4. **LIVE E2E (founder-ordered comprehensive suite, 2027-01-01):** the
   Community-tier binary answers POST /anp/tasks with the explicit gated
   JSON; enabled-config exercises the real Guard.

## Claim restoration

- Runtime-enforced protocols: **5 of 5** — MCP, A2A, ACP, ANP, HTTP.
- crosswalk.csv AIS-08: partial → **full** (runtime claim covers 5 of 5).
- crosswalk.csv IPY-02: partial → **full** (interface availability: 5 of
  5 wired).
- The control-mapping Multi-Protocol Inspection pattern: restored to the
  5-of-5 claim with the wiring receipt.
- Executive summary: 64 Full / 79 Partial / 104 N/A →
  **66 Full / 77 Partial** (Total Relevant unchanged at 143).
- The 2026-12-22 qualification remains on record as the honest history:
  the correction was made the day the gap was found, not the day before
  shipping.

**Wiring receipt:** PR #218 (merge b9ab639f, 2027-01-01) + the wiring tests
above + the comprehensive-suite e2e (Job 5, founder-ordered).

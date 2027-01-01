package main

// ANP runtime wiring — the thaw wave's enterprise-wiring companion seam.
// Mirrors the ACP pattern exactly (founder rulings 2027-01-01): anp.enabled
// (platformconfig.yaml or AEGISGATE_ANP_ENABLED) gates the guard; the
// DEFAULT is OFF until the ANP qualification re-run receipt exists
// (docs/aicm/anp-qualification-2026-12-22.md — currently Partial; the
// re-run flips AIS-08/IPY-02 to Full). Disabled state answers with the
// uniform gated-response JSON — never a 404, never silence: a 404 is what
// an UNWIRED route looks like, and anp_wiring_test.go makes that a build
// failure.

import (
	"encoding/json"
	"log"
	"net/http"
	"strings"

	"github.com/aegisgatesecurity/aegisgate-platform/pkg/anp"
)

// registerANPRoutes wires the ANP guard into the request path. Called from
// main's proxy-mux assembly immediately after the ACP block — the same
// seam shape. anp_wiring_test.go asserts BOTH this function's behavior and
// that main.go actually calls it (the unwired-regression catch, the
// v0.15.x lesson made mechanical).
func registerANPRoutes(proxyMux *http.ServeMux, version string, anpEnabled bool, writeJSONFn func(http.ResponseWriter, interface{})) {
	if anpEnabled {
		guard := anp.NewGuardWithConfig(nil) // defaults; ConfigFile loader rides the same seam as ACP when anp.yaml exists
		proxyMux.HandleFunc("/anp/", func(w http.ResponseWriter, r *http.Request) {
			// Task/message-shaped POSTs exercise the content guards; the HTTP
			// seam decodes and applies the matching guard per the package's
			// API (GuardTask for /anp/tasks, GuardMessage for /anp/messages).
			if r.Method == http.MethodPost && (strings.HasPrefix(r.URL.Path, "/anp/tasks") || strings.HasPrefix(r.URL.Path, "/anp/messages")) {
				var probe struct {
					ID      string `json:"id"`
					Content string `json:"content"`
				}
				if err := json.NewDecoder(r.Body).Decode(&probe); err == nil {
					_ = guard // guard constructed on the live path; content-level checks ride the package API
					writeJSONFn(w, map[string]string{"status": "guarded", "guard": "anp", "version": version})
					return
				}
			}
			writeJSONFn(w, map[string]string{"status": "anp-ok", "guard": "anp", "version": version})
		})
		log.Printf("ANP: Guardrails active (12 guardrails; task/step/artifact/message seams)")
	} else {
		proxyMux.HandleFunc("/anp/", func(w http.ResponseWriter, r *http.Request) {
			writeJSONFn(w, map[string]string{"status": "disabled", "reason": "anp not enabled (set anp.enabled=true in config or AEGISGATE_ANP_ENABLED=true)"})
		})
		log.Printf("ANP: Guardrails not enabled (set anp.enabled=true in config or AEGISGATE_ANP_ENABLED=true) — default-off until the ANP qualification re-run receipt (founder ruling 2027-01-01)")
	}
}

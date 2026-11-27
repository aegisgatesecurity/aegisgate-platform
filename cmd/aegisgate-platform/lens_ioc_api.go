// SPDX-License-Identifier: Apache-2.0
// Lens-facing IOC + Entitlement API (Phase 4a, 2026-11-26).
// =========================================================================
//
// Fixes the verified contract break from the Phase 3 gap analysis: Lens
// pulls GET {backend}/api/v1/ioc/latest?since=<rfc3339>, but no backend
// ever served that path (Platform serves the gossip /manifest for
// peer-to-peer sync; the community worker serves only /healthz and
// /telemetry). Lens IOC pull has been dead in production against every
// backend.
//
// Endpoints (dashboard mux, auth-required — Lens sends its bearer):
//
//	GET /api/v1/ioc/latest?since=<rfc3339>
//	  Lens-shaped response: { "iocs": [...], "updated_at": ..., "entitlement": {...}? }
//	  IOC entries: { fingerprint, rule_id, category, severity, last_seen, count, source }
//	  Filtered to AffectsLens IOCs (browser-meaningful only).
//	  "entitlement" present when this instance mints Lens entitlements
//	  (AEGISGATE_LENS_ENTITLEMENT_TENANT set) — the signed attestation
//	  rides the pull, per research/LENS-ENTITLEMENT-DESIGN-2026-11-26.md.
//
//	GET /api/v1/entitlement
//	  Standalone signed entitlement attestation (same object).
//
// The gossip endpoints (/api/v1/ioc/manifest etc.) are UNCHANGED —
// peer-to-peer wire compatibility is untouched.
// =========================================================================

package main

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/aegisgatesecurity/aegisgate-platform/pkg/auth"
	"github.com/aegisgatesecurity/aegisgate-platform/pkg/entitlement"
	"github.com/aegisgatesecurity/aegisgate-platform/pkg/ioc"
)

// lensEntitlementConfig controls minting of Lens entitlements.
type lensEntitlementConfig struct {
	TenantID string
	SeatID   string
	Tier     string
	Features []string
	TTL      time.Duration
}

// loadLensEntitlementConfig reads the minting configuration. A nil/zero
// config (no TenantID) disables minting entirely.
func loadLensEntitlementConfig() lensEntitlementConfig {
	cfg := lensEntitlementConfig{
		TenantID: strings.TrimSpace(os.Getenv("AEGISGATE_LENS_ENTITLEMENT_TENANT")),
		SeatID:   strings.TrimSpace(os.Getenv("AEGISGATE_LENS_ENTITLEMENT_SEAT")),
		Tier:     strings.TrimSpace(os.Getenv("AEGISGATE_LENS_ENTITLEMENT_TIER")),
		TTL:      168 * time.Hour, // 7 days, per the ratified design
	}
	if cfg.SeatID == "" {
		cfg.SeatID = "fleet"
	}
	if cfg.Tier == "" {
		cfg.Tier = "business"
	}
	if f := strings.TrimSpace(os.Getenv("AEGISGATE_LENS_ENTITLEMENT_FEATURES")); f != "" {
		for _, feat := range strings.Split(f, ",") {
			if feat = strings.TrimSpace(feat); feat != "" {
				cfg.Features = append(cfg.Features, feat)
			}
		}
	} else if cfg.TenantID != "" {
		// Default unlock set per the decision doc's feature matrix.
		cfg.Features = []string{"mdm", "audit_export", "policy_enforcement"}
	}
	if v := strings.TrimSpace(os.Getenv("AEGISGATE_LENS_ENTITLEMENT_TTL_HOURS")); v != "" {
		var hours int
		if _, err := fmt.Sscanf(v, "%d", &hours); err == nil && hours > 0 && hours <= 24*90 {
			cfg.TTL = time.Duration(hours) * time.Hour
		}
	}
	return cfg
}

// lensIOCEntry is the Lens-shaped IOC wire entry (fields Lens's
// ioc-pull.js merges on; fingerprint is its primary key).
type lensIOCEntry struct {
	Fingerprint string `json:"fingerprint"`
	RuleID      string `json:"rule_id,omitempty"`
	Category    string `json:"category,omitempty"`
	Severity    string `json:"severity,omitempty"`
	LastSeen    string `json:"last_seen,omitempty"`
	Count       int    `json:"count,omitempty"`
	Source      string `json:"source,omitempty"`
}

// lensIOCResponse is the GET /api/v1/ioc/latest body.
type lensIOCResponse struct {
	IOCs        []lensIOCEntry                      `json:"iocs"`
	UpdatedAt   string                              `json:"updated_at"`
	Entitlement *entitlement.EntitlementAttestation `json:"entitlement,omitempty"`
}

// wireLensIOC mounts the Lens-facing endpoints. Requires the IOC wiring
// (store + keyring); nil iocWiring mounts nothing.
func wireLensIOC(mux *http.ServeMux, authMW *auth.Middleware, iocW *iocWiring) {
	if iocW == nil || iocW.Store == nil {
		return
	}

	entCfg := loadLensEntitlementConfig()

	mint := func() *entitlement.EntitlementAttestation {
		if entCfg.TenantID == "" || iocW.KeyRing == nil {
			return nil
		}
		serial := make([]byte, 8)
		_, _ = rand.Read(serial)
		now := time.Now().UTC()
		att := &entitlement.EntitlementAttestation{
			Version:   entitlement.EntitlementVersion,
			Serial:    hex.EncodeToString(serial),
			TenantID:  entCfg.TenantID,
			SeatID:    entCfg.SeatID,
			Tier:      entCfg.Tier,
			Features:  entCfg.Features,
			IssuedAt:  now,
			ExpiresAt: now.Add(entCfg.TTL),
		}
		if err := att.SignWithKeyRing(iocW.KeyRing); err != nil {
			log.Printf("[LENS-IOC] entitlement mint failed: %v", err)
			return nil
		}
		return att
	}

	mux.HandleFunc("/api/v1/ioc/latest", authMW.RequireAuth(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}

		// since=<rfc3339> delta pull (Lens sends its last updated_at).
		var since time.Time
		if s := r.URL.Query().Get("since"); s != "" {
			parsed, err := time.Parse(time.RFC3339, s)
			if err != nil {
				w.WriteHeader(http.StatusBadRequest)
				_ = json.NewEncoder(w).Encode(map[string]string{"error": "invalid since (want RFC3339)"})
				return
			}
			since = parsed
		}

		var iocs []ioc.IOC
		if since.IsZero() {
			iocs = iocW.Store.Snapshot()
		} else {
			iocs = iocW.Store.SnapshotSince(since)
		}

		resp := lensIOCResponse{IOCs: make([]lensIOCEntry, 0, len(iocs))}
		for _, i := range iocs {
			if !i.AffectsLens {
				continue // browser-meaningless (proxy-only) IOCs stay off the Lens channel
			}
			resp.IOCs = append(resp.IOCs, lensIOCEntry{
				Fingerprint: i.Fingerprint,
				RuleID:      i.Pattern,
				Category:    i.Category,
				Severity:    string(i.Severity),
				LastSeen:    i.LastSeen.UTC().Format(time.RFC3339),
				Count:       i.Count,
				Source:      i.Source,
			})
		}
		if len(resp.IOCs) == 0 {
			resp.IOCs = []lensIOCEntry{} // JSON "[]" not null — Lens checks Array.isArray
		}
		resp.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
		resp.Entitlement = mint()

		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(resp)
	}))

	mux.HandleFunc("/api/v1/entitlement", authMW.RequireAuth(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		att := mint()
		if att == nil {
			w.WriteHeader(http.StatusNotFound)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": "entitlement minting not configured (set AEGISGATE_LENS_ENTITLEMENT_TENANT)"})
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(att)
	}))
}

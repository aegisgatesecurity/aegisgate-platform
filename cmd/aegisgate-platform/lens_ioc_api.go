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
	"github.com/aegisgatesecurity/aegisgate-platform/pkg/pqcsign"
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

// loadLensPQCSignKey loads the Phase 6 (surface 6) ML-DSA-65 sign
// key for entitlement dual-signing. AEGISGATE_LENS_PQC_SEED carries
// the recorded ceremony seed (hex, 32 bytes): the key is
// reconstructed deterministically from it (pqcsign ceremony flow),
// so the public half is stable and anchored in the Lens embedded
// keyset (src/entitlement-keyset.js) and the served keyset. Empty/
// unset seed => nil (legacy classical-only minting, back-compat).
func loadLensPQCSignKey() pqcsign.SignKey {
	h := strings.TrimSpace(os.Getenv("AEGISGATE_LENS_PQC_SEED"))
	if h == "" {
		return pqcsign.SignKey{}
	}
	seed, err := pqcsign.CeremonySeedFromHex(h)
	if err != nil {
		log.Printf("[LENS-IOC] invalid AEGISGATE_LENS_PQC_SEED (want 64 hex chars): %v", err)
		return pqcsign.SignKey{}
	}
	sk, err := pqcsign.NewSeededSignKey(pqcsign.AlgMLDSA65, seed, "")
	if err != nil {
		log.Printf("[LENS-IOC] ML-DSA-65 ceremony key reconstruct failed: %v", err)
		return pqcsign.SignKey{}
	}
	return sk
}

// lensEntitlementPQCKeySet builds the served keyset (Lens anchor
// update path, GET /api/v1/entitlement/keyset): the keyring's
// current ECDSA P-256 public key plus the ML-DSA-65 ceremony public
// key, both keyed by the keyIds used in signatures. Returns nil
// when dual-signing is not fully configured (handler then 503s).
func lensEntitlementPQCKeySet(kr *ioc.KeyRing, pq pqcsign.SignKey) *pqcsign.KeySet {
	if kr == nil || pq.KeyID == "" || pq.Alg == "" {
		return nil
	}
	keyID, priv, err := kr.CurrentKey()
	if err != nil {
		return nil
	}
	pubSEC1, err := ioc.PublicKeyToSEC1(&priv.PublicKey)
	if err != nil {
		return nil
	}
	ks := pqcsign.NewKeySet()
	if err := ks.AddKey(pqcsign.PublicKeyEntry{KeyID: keyID, Alg: pqcsign.AlgECDSAP256, Key: pubSEC1}); err != nil {
		return nil
	}
	if err := ks.AddSignKey(pq); err != nil {
		return nil
	}
	return ks
}

// wireLensIOC mounts the Lens-facing endpoints. Requires the IOC wiring
// (store + keyring); nil iocWiring mounts nothing.
func wireLensIOC(mux *http.ServeMux, authMW *auth.Middleware, iocW *iocWiring) {
	if iocW == nil || iocW.Store == nil {
		return
	}

	entCfg := loadLensEntitlementConfig()
	pqKey := loadLensPQCSignKey()
	entKS := lensEntitlementPQCKeySet(iocW.KeyRing, pqKey)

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
		// Phase 6 (surface 6): dual-sign with ML-DSA-65 alongside the
		// ECDSA keyring leg when the ceremony seed is configured;
		// otherwise legacy single-sign (compat window, back-compat).
		var err error
		if pqKey.KeyID != "" {
			err = att.SignDualWithKeyRing(iocW.KeyRing, []pqcsign.SignKey{pqKey})
		} else {
			err = att.SignWithKeyRing(iocW.KeyRing)
		}
		if err != nil {
			log.Printf("[LENS-IOC] entitlement mint failed: %v", err)
			return nil
		}
		return att
	}

	// P7 telemetry: the queryable PQ-verify-ratio counters (Lens
	// feature-detect reports), same mux as the pull that feeds them.
	mux.HandleFunc("/api/v1/pqc/stats", authMW.RequireAuth(pqcStatsHandler()))

	mux.HandleFunc("/api/v1/ioc/latest", authMW.RequireAuth(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}

		// P7 telemetry: Lens reports its WebCrypto ML-DSA feature-detect
		// result on every pull (X-Aegisgate-Lens-Mldsa: 1|0). Counted at
		// this single choke point; served at /api/v1/pqc/stats.
		recordLensMldsaReport(r.Header.Get("X-Aegisgate-Lens-Mldsa"))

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

	// Phase 6 (surface 6): the served entitlement dual-sign keyset —
	// the canonical source of truth for the Lens embedded anchor
	// (src/entitlement-keyset.js) update path. 503 when dual-signing
	// is not configured.
	mux.Handle("/api/v1/entitlement/keyset", entitlement.PQCKeySetHandler(entKS))
}

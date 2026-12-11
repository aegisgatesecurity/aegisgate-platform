package ioc

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"sort"
	"strings"
	"testing"
)

// Merged-bundle verification (founder verdict 2026-12-11): the committed
// artex-adjudicated-2026-12-11.json is the ACTIVE bundle — the 2026-12-10
// adjudicated set (341 indicators) carried over untouched, the
// threatdefence-agentic batch (1,427 indicators) carried over untouched,
// plus the newly adjudicated loop+Strix batch (66 indicators: 59 approved
// — loop 41, strix 18 — and 7 loop review-split rows; 19 loop monitor-
// severity medium rows + the 7 review rows carry the 30-day time-box)
// and the hexstrike/cyberstrikeai/pentagi batch (390 indicators added:
// 391 approved — hexstrike 329, cyberstrikeai 30, pentagi 32 — plus the
// 2 PentAGI infrastructure-domain review rows; 172 monitor-severity
// mediums + the 2 review rows carry the 30-day time-box; 3 cyberstrikeai
// rows dedupe-collide with the active bundle and were skipped).
// Every attestation must verify against its own embedded key, fingerprints
// must be the scanner-scheme hex(sha256(iocType+NUL+value)), expiry
// semantics must be carried exactly (90-day time-box expiresAt 2027-03-10
// on the legacy infrastructure IPs, 30-day time-box expiresAt 2027-01-10
// on the review-timeboxed and monitor-severity rows, empty expiresAt =
// permanent), and the deterministic approved-set digests must match: the
// legacy 341-subset digest is unchanged from the 2026-12-10 pin and the
// full-set digest is pinned here.
func TestMergedAdjudicatedBundleVerify(t *testing.T) {
	data, err := os.ReadFile("data/artex-adjudicated-2026-12-11.json")
	if err != nil {
		t.Fatalf("read merged bundle: %v", err)
	}
	var b Bundle
	if err := json.Unmarshal(data, &b); err != nil {
		t.Fatal(err)
	}
	if b.Count != 2224 {
		t.Fatalf("expected 2224 merged indicators, got %d", b.Count)
	}
	if len(b.Attestations) != b.Count {
		t.Fatalf("count %d != len(attestations) %d", b.Count, len(b.Attestations))
	}
	if b.InstanceID != "aegisgate-adjudicated-20261211-003" {
		t.Fatalf("unexpected instanceId %q", b.InstanceID)
	}
	if !strings.Contains(b.Context, "verdict 2026-12-11") || !strings.Contains(b.Context, "30-day time-box") {
		t.Fatalf("bundle context missing merge/30-day-time-box policy: %q", b.Context)
	}

	// Trust anchor: the merged bundle's publisher pin (current seed key;
	// rotated to k-b2b08e3aa90d536d before the hexstrike/cyberstrikeai/
	// pentagi merge — attestations from prior batches still verify against
	// their own embedded keys).
	const publisherPin = "BIg8SKnnt9yzZY0AknN5TAw1xyZqqs/xl06cxiZ302HZT4p6WHB9vByoY8YDMfnGS+Eju0VKVbv2IN95FqPeInU="
	if b.PublicKey.Value != publisherPin {
		t.Fatalf("bundle key %q is not the pinned publisher key", b.PublicKey.KeyID)
	}
	if err := VerifyBundleSignatureWithKey(&b, mustBase64Decode(publisherPin)); err != nil {
		t.Fatalf("trust-anchor verify: %v", err)
	}

	// Per-attestation checks and digest bookkeeping.
	fps := make([]string, 0, len(b.Attestations))
	legacyFps := make([]string, 0, 341)
	type tv struct{ typ, val string }
	set := map[tv]bool{}
	legacyCount, newCount, loopStrixCount, hexcspCount, ipCount, legacyIPCount := 0, 0, 0, 0, 0, 0
	timebox30, timebox90 := 0, 0
	for _, a := range b.Attestations {
		if err := VerifyAttestation(&a); err != nil {
			t.Fatalf("attestation %s: %v", a.Fingerprint[:8], err)
		}
		sum := sha256.Sum256([]byte(string(a.IOCType) + "\x00" + a.Value))
		if want := hex.EncodeToString(sum[:]); a.Fingerprint != want {
			t.Fatalf("fingerprint mismatch for %s %q", a.IOCType, a.Value)
		}
		fps = append(fps, a.Fingerprint)
		set[tv{string(a.IOCType), a.Value}] = true
		if a.Value == "" {
			t.Fatalf("attestation %s missing Value", a.Fingerprint[:8])
		}
		switch a.ExpiresAt {
		case "":
			// permanent
		case "2027-01-10T00:00:00Z":
			timebox30++
		case "2027-03-10T00:00:00Z":
			timebox90++
		default:
			t.Fatalf("attestation %s %q has unexpected expiresAt %q", a.IOCType, a.Value, a.ExpiresAt)
		}
		if a.InstanceID == "aegisgate-adjudicated-20261210-001" {
			legacyCount++
			legacyFps = append(legacyFps, a.Fingerprint)
			if a.IOCType == IOCTypeInfrastructureIP {
				legacyIPCount++
				if a.ExpiresAt != "2027-03-10T00:00:00Z" {
					t.Fatalf("legacy infrastructure_ip %q lost 90-day time-box: %q", a.Value, a.ExpiresAt)
				}
			}
		} else if a.InstanceID == "aegisgate-adjudicated-20261211-001" {
			newCount++
		} else if a.InstanceID == "aegisgate-adjudicated-20261211-002" {
			// loop+Strix batch (instance -002, founder ruling 2026-12-11):
			// 19 monitor-severity loop medium rows + 7 review-split rows
			// must carry the 30-day time-box; highs and the strix
			// medium/low set are permanent.
			loopStrixCount++
			switch a.ExpiresAt {
			case "2027-01-10T00:00:00Z", "":
			default:
				t.Fatalf("loop+Strix attestation %s %q has unexpected expiresAt %q", a.IOCType, a.Value, a.ExpiresAt)
			}
		} else {
			// hexstrike/cyberstrikeai/pentagi batch (instance -003, founder
			// ruling 2026-12-11): 172 monitor-severity mediums + the 2
			// PentAGI infrastructure-domain review rows carry the 30-day
			// time-box; all other approved rows are permanent.
			hexcspCount++
			switch a.ExpiresAt {
			case "2027-01-10T00:00:00Z", "":
			default:
				t.Fatalf("hexcsp attestation %s %q has unexpected expiresAt %q", a.IOCType, a.Value, a.ExpiresAt)
			}
		}
		if a.IOCType == IOCTypeInfrastructureIP {
			ipCount++
			if a.ExpiresAt == "" {
				t.Fatalf("infrastructure_ip %q has no time-box expiry", a.Value)
			}
		}
	}
	if legacyCount != 341 {
		t.Fatalf("expected 341 carried legacy attestations, got %d", legacyCount)
	}
	if newCount != 1427 {
		t.Fatalf("expected 1427 threatdefence-agentic attestations, got %d", newCount)
	}
	if loopStrixCount != 66 {
		t.Fatalf("expected 66 loop+Strix attestations, got %d", loopStrixCount)
	}
	if hexcspCount != 390 {
		t.Fatalf("expected 390 hexstrike/cyberstrikeai/pentagi attestations, got %d", hexcspCount)
	}
	if legacyIPCount != 204 {
		t.Fatalf("expected 204 legacy time-boxed infrastructure_ip entries, got %d", legacyIPCount)
	}
	if timebox90 != 204 || timebox30 != 455 {
		t.Fatalf("expected 204 x 90-day and 455 x 30-day time-boxes, got %d / %d", timebox90, timebox30)
	}

	// Rejected by the 2026-12-10 verdict must still be absent (new rows
	// are typed differently by founder intent — e.g. the string-typed
	// dnslog.cn review-timebox — and must not trip the legacy rulings).
	rejected := []tv{
		{"user_agent", "Boto3/1.43.125"}, {"user_agent", "Botocore/1.43.125"},
		{"user_agent", "azure-toolkit/1.0"},
		{"infrastructure_domain", "webhook.site"}, {"infrastructure_domain", "dnslog.cn"},
		{"infrastructure_domain", "api.db-ip.com"}, {"infrastructure_domain", "api.keenable.ai"},
		{"infrastructure_domain", "api.anthropic.com"}, {"infrastructure_domain", "api.deepseek.com"},
		{"infrastructure_domain", "open.bigmodel.cn"}, {"infrastructure_domain", "api.x.ai"},
		{"user_agent", "scopeweaver"}, {"user_agent", "ReconProbe/1.0"},
		{"user_agent", "norma/0.4"},
		{"string", "custom:isAdmin"}, {"string", ".invalid"}, {"string", "ScopeWeaver"},
	}
	for _, r := range rejected {
		if set[r] {
			t.Fatalf("rejected candidate present in merged bundle: %s %q", r.typ, r.val)
		}
	}

	// Rejected by the 2026-12-11 hexstrike/cyberstrikeai/pentagi ruling
	// must be absent: the shared-infrastructure-shaped pentagi mediums
	// (pgvector, scraper, DOCKER_* surface vars, DUCKDUCKGO_ENABLED,
	// COOKIE_SIGNING_SALT, the installer/summarizer/searcher generic
	// role tokens, /api/v1, /flows). Note: the PentAGI infrastructure
	// domains are present only as the string-typed review rows — the
	// pre-existing infrastructure_domain-typed rows from the
	// threatdefence-agentic batch are a different typed pair by founder
	// intent (cf. the dnslog.cn note above).
	rejectedHexcsp := []tv{
		{"string", "pgvector"}, {"string", "scraper"},
		{"env_var", "DOCKER_ALLOWED_IMAGES"}, {"env_var", "DOCKER_WORK_DIR"},
		{"env_var", "DUCKDUCKGO_ENABLED"}, {"env_var", "COOKIE_SIGNING_SALT"},
		{"protocol_key", "installer"}, {"protocol_key", "summarizer"},
		{"protocol_key", "searcher"}, {"uri_string", "/api/v1"}, {"uri_string", "/flows"},
	}
	for _, r := range rejectedHexcsp {
		if set[r] {
			t.Fatalf("rejected hexcsp candidate present in merged bundle: %s %q", r.typ, r.val)
		}
	}

	// Rejected by the 2026-12-11 loop+Strix ruling must be absent:
	// FOUNDRY_* (Azure AI Foundry-generic legitimate infrastructure),
	// generic-token rows, repo-internal file paths, and the medium
	// operational STRIX_* env vars outside the approved medium/low set.
	rejectedLoopStrix := []tv{
		{"env_var", "FOUNDRY_ENDPOINT"}, {"env_var", "FOUNDRY_DEPLOYMENT"}, {"env_var", "FOUNDRY_MODEL"},
		{"protocol_key", "ttl_s"}, {"env_var", "FLAVOR"}, {"env_var", "KAGENT_URL"},
		{"file_path", "app/loopkit/netguard.py"}, {"file_path", "scripts/run-task.sh"},
		{"env_var", "STRIX_TUI_ADDR"}, {"env_var", "STRIX_MCP_CONFIG"},
		{"env_var", "STRIX_APP_URL"}, {"env_var", "STRIX_DISABLE_PROXY"},
	}
	for _, r := range rejectedLoopStrix {
		if set[r] {
			t.Fatalf("rejected loop+Strix candidate present in merged bundle: %s %q", r.typ, r.val)
		}
	}

	// Deterministic full-set digest (sorted fingerprints, newline-joined).
	sort.Strings(fps)
	digest := sha256.Sum256([]byte(strings.Join(fps, "\n")))
	const wantDigest = "b88be5d32b5e7d940834e475b8727e207805dede4b5bd89ba115e07a6513552c"
	if got := hex.EncodeToString(digest[:]); got != wantDigest {
		t.Fatalf("merged-set digest %s, want %s", got, wantDigest)
	}

	// The carried legacy subset must be EXACTLY the 2026-12-10 approved
	// set: its digest is unchanged from the prior bundle's pin.
	sort.Strings(legacyFps)
	legacyDigest := sha256.Sum256([]byte(strings.Join(legacyFps, "\n")))
	const wantLegacyDigest = "696cbb5b09bba17d536e35a4d7e86d57817a3a8b36696671831ae97238fbc5b9"
	if got := hex.EncodeToString(legacyDigest[:]); got != wantLegacyDigest {
		t.Fatalf("legacy subset digest %s, want %s (2026-12-10 set mutated)", got, wantLegacyDigest)
	}
}

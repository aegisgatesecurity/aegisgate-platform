// SPDX-License-Identifier: Apache-2.0
// AegisGate Platform — Discoverer & TAXII Integration Coverage Tests
//
// Covers peer-discovery error handling (bad seeds, non-200 responses,
// malformed payloads, peer filtering) and the TAXII client's
// validation and error paths.
package ioc

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aegisgatesecurity/aegisgate/pkg/threatintel"
)

func TestDiscoverer_ValidationAndPoll(t *testing.T) {
	sy := covSync(t, 60)

	// Config validation.
	if _, err := NewDiscoverer(DiscoveryConfig{Sync: sy}); err == nil ||
		!contains(err.Error(), "Seeds is required") {
		t.Errorf("no seeds: %v", err)
	}
	if _, err := NewDiscoverer(DiscoveryConfig{Seeds: []string{"http://x"}}); err == nil {
		t.Error("nil sync: expected error")
	}

	// A server that returns a valid peer status document.
	var mu sync.Mutex
	var polls int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		polls++
		mu.Unlock()
		if r.URL.Path != "/api/v1/ioc/admin/status" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"instanceId":"peer-1","peers":["http://198.51.100.3:8080"]}`)
	}))
	defer srv.Close()

	d, err := NewDiscoverer(DiscoveryConfig{
		Seeds:      []string{srv.URL, "http://127.0.0.1:1/", "://bad-seed"},
		Sync:       sy,
		Interval:   25 * time.Hour,
		MaxPeers:   10,
		HTTPClient: srv.Client(),
	})
	if err != nil {
		t.Fatalf("NewDiscoverer: %v", err)
	}
	if err := d.Poll(context.Background()); err != nil {
		t.Fatalf("Poll: %v", err)
	}
	mu.Lock()
	got := polls
	mu.Unlock()
	if got == 0 {
		t.Error("discoverer never polled the healthy seed")
	}

	// A seed that returns non-200 and one that returns bad JSON must
	// be tolerated without failing the whole poll.
	badSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer badSrv.Close()
	jsonSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "not json")
	}))
	defer jsonSrv.Close()
	d2, err := NewDiscoverer(DiscoveryConfig{
		Seeds: []string{badSrv.URL, jsonSrv.URL},
		Sync:  sy,
	})
	if err != nil {
		t.Fatalf("NewDiscoverer(d2): %v", err)
	}
	if err := d2.Poll(context.Background()); err != nil {
		t.Errorf("Poll with failing seeds must not fail: %v", err)
	}

	// Run must stop promptly on context cancellation.
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		d2.cfg.Interval = time.Millisecond
		d2.Run(ctx)
		close(done)
	}()
	time.Sleep(10 * time.Millisecond)
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Discoverer.Run did not stop after cancel")
	}
}

func TestTAXIIIntegration_Validation(t *testing.T) {
	if _, err := NewTAXIIIntegration(TAXIIIntegrationConfig{AuthType: "none"}); err == nil ||
		!contains(err.Error(), "ServerURL is required") {
		t.Errorf("no ServerURL: %v", err)
	}
	if _, err := NewTAXIIIntegration(TAXIIIntegrationConfig{ServerURL: "http://x"}); err == nil ||
		!contains(err.Error(), "AuthType is required") {
		t.Errorf("no AuthType: %v", err)
	}

	// A valid client against an unreachable server: Discovery and
	// Pull must surface the network error.
	cli, err := NewTAXIIIntegration(TAXIIIntegrationConfig{
		ServerURL: "http://127.0.0.1:1/",
		AuthType:  "none",
		Timeout:   2 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewTAXIIIntegration: %v", err)
	}
	ctx := context.Background()
	if _, err := cli.Discovery(ctx); err == nil {
		t.Error("Discovery(unreachable): expected error")
	}
	if _, err := cli.Pull(ctx, "http://127.0.0.1:1/", "collection", time.Time{}); err == nil {
		t.Error("Pull(unreachable): expected error")
	}

	// Cancelled context must fail fast too.
	if _, err := cli.Discovery(t2Ctx()); err == nil {
		t.Error("Discovery(cancelled ctx): expected error")
	}
}

// t2Ctx returns a pre-cancelled context.
func t2Ctx() context.Context {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	return ctx
}

func TestMemStore_FlushWriteErrors(t *testing.T) {
	// Make the flush target directory read-only: the temp-file write
	// inside Flush must fail and the store must stay dirty.
	dir := t.TempDir()
	s, err := NewStore(StoreConfig{DiskPath: filepath.Join(dir, "ro", "iocs.json")})
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	if _, err := s.Observe(memIOC("abcdef01", SeverityLow)); err != nil {
		t.Fatalf("Observe: %v", err)
	}
	ro := filepath.Join(dir, "ro")
	if err := os.MkdirAll(ro, 0o750); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if err := os.Chmod(ro, 0o500); err != nil {
		t.Fatalf("chmod: %v", err)
	}
	defer os.Chmod(ro, 0o700) //nolint:errcheck
	if err := s.Flush(); err == nil {
		t.Error("Flush into read-only dir: expected error")
	}
	if !s.dirty {
		t.Error("failed flush must re-mark the store dirty")
	}
}

func TestSTIXToBundle_Branches(t *testing.T) {
	if _, err := STIXToBundle(nil, "x"); err == nil {
		t.Error("STIXToBundle(nil): expected error")
	}

	// Valid indicator -> attestation; non-indicator object -> skipped.
	ioc := IOC{
		Fingerprint: strings.Repeat("55", 32),
		Type:        IOCTypeXSSDetected,
		Severity:    SeverityHigh,
		FirstSeen:   time.Now().UTC(),
		LastSeen:    time.Now().UTC().Add(time.Hour),
		Count:       2,
		Source:      "covtest",
	}
	ind, err := IOCToSTIXIndicator(&ioc)
	if err != nil {
		t.Fatalf("IOCToSTIXIndicator: %v", err)
	}
	stixBundle := threatintel.NewBundle("covtest-bundle-id")
	if err := stixBundle.AddObject(ind); err != nil {
		t.Fatalf("AddObject: %v", err)
	}
	// A marking-definition-like object must be silently skipped.
	stixBundle.AddRawObject(json.RawMessage(`{"type":"marking-definition","id":"marking-definition--11111111-1111-4111-8111-111111111111","created":"2026-01-01T00:00:00Z","definition_type":"tlp","definition":{"tlp":"green"}}`))

	out, err := STIXToBundle(stixBundle, "covtest-importer")
	if err != nil {
		t.Fatalf("STIXToBundle: %v", err)
	}
	if len(out.Attestations) != 1 {
		t.Fatalf("expected exactly 1 converted attestation, got %d", len(out.Attestations))
	}
	if out.Attestations[0].Fingerprint != ioc.Fingerprint {
		t.Errorf("attestation fingerprint mismatch: %s", out.Attestations[0].Fingerprint)
	}
	if out.InstanceID != "covtest-importer" {
		t.Errorf("instanceID not propagated: %s", out.InstanceID)
	}

	// Default instance ID when empty.
	out2, err := STIXToBundle(stixBundle, "")
	if err != nil {
		t.Fatalf("STIXToBundle(default id): %v", err)
	}
	if out2.InstanceID != "stix-importer" {
		t.Errorf("expected default importer ID, got %s", out2.InstanceID)
	}
}

func TestTAXIIIntegration_PullValidation(t *testing.T) {
	cli, err := NewTAXIIIntegration(TAXIIIntegrationConfig{
		ServerURL: "http://127.0.0.1:1/",
		AuthType:  "none",
	})
	if err != nil {
		t.Fatalf("NewTAXIIIntegration: %v", err)
	}
	ctx := context.Background()

	if _, err := cli.Pull(ctx, "", "c", time.Time{}); err == nil ||
		!contains(err.Error(), "empty apiRoot") {
		t.Errorf("Pull(empty apiRoot): %v", err)
	}
	if _, err := cli.Pull(ctx, "http://x", "", time.Time{}); err == nil ||
		!contains(err.Error(), "empty collectionID") {
		t.Errorf("Pull(empty collectionID): %v", err)
	}
	if _, err := cli.GetCollections(ctx, ""); err == nil ||
		!contains(err.Error(), "empty apiRoot") {
		t.Errorf("GetCollections(empty apiRoot): %v", err)
	}
	if err := cli.Close(); err != nil {
		t.Errorf("Close: %v", err)
	}
}

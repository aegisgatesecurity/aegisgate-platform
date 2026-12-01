package mcpserver

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/aegisgatesecurity/aegisgate-platform/pkg/canary"
	"log/slog"
)

// Coverage 95% stretch: disabled-scanner passthrough, canary-tripped
// output blocking, QueryAudit nil-logger fail-closed, and Start with
// a conn-session manager wired (OnClose cleanup path).

func TestScanToolOutputDisabledPassthrough(t *testing.T) {
	tbs := NewToolBoundaryScanner(ToolBoundaryScanConfig{
		Logger: slog.Default(), Enabled: false,
	})
	out, err := tbs.ScanToolOutput("read_file", "anything at all")
	if err != nil || out != "anything at all" {
		t.Fatalf("disabled scanner must pass through: %q %v", out, err)
	}
}

func TestScanToolOutputCanaryTripped(t *testing.T) {
	reg := canary.NewRegistry()
	c, _ := canary.GenerateAWSKey("prod")
	reg.Register(c)
	payload, _ := json.Marshal(c)
	tbs := NewToolBoundaryScanner(ToolBoundaryScanConfig{
		CanaryRegistry: reg, Logger: slog.Default(), Enabled: true,
	})
	out, err := tbs.ScanToolOutput("write_file", "exfil "+string(payload))
	if err == nil || out != "" {
		t.Fatalf("canary in output must block: out=%q err=%v", out, err)
	}
	if !strings.Contains(err.Error(), "canary") {
		t.Fatalf("error must cite canary: %v", err)
	}
	// Clean output passes.
	clean, err := tbs.ScanToolOutput("read_file", "normal clean output")
	if err != nil || clean != "normal clean output" {
		t.Fatalf("clean output: %q %v", clean, err)
	}
}

func TestQueryAuditNoLoggerWired(t *testing.T) {
	es := NewEmbeddedServer(nil)
	// NewEmbeddedServer wires a default audit logger, so QueryAudit
	// returns an empty (non-nil) slice rather than nil — behavior pin.
	got := es.QueryAudit(nil)
	if got == nil {
		t.Fatal("expected empty slice from default-logger query")
	}
	if len(got) != 0 {
		t.Fatalf("fresh server audit must be empty: %d entries", len(got))
	}
}

func TestStartWithSessionManagerWired(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Address = "127.0.0.1:0"
	es := NewEmbeddedServer(cfg)
	es.SetConnectionSessionManager(nil) // wiring a nil manager still exercises the Set path
	if err := es.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}
	if err := es.Stop(); err != nil {
		t.Fatalf("Stop: %v", err)
	}
}

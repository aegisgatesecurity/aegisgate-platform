// SPDX-License-Identifier: Apache-2.0
// Artifact Scan HTTP API — Phase 1D wiring (2026-11-26).
// =========================================================================
//
// Exposes the consolidated scanner over the Platform HTTP API:
//
//	POST /api/v1/scan/artifact
//	     Scan in-request content (no server filesystem access).
//	     Body: {"content": "...", "path": "optional-name.txt",
//	            "min_severity": "low", "fail_on": "low"}
//	     Resp: {"findings": [...], "stats": {...}}
//
//	POST /api/v1/scan/directory   (requires AEGISGATE_SCAN_FS_ENABLED=true)
//	     Scan a server-side directory tree.
//	     Body: {"path": "/abs/dir", "format": "json|sarif|jsonl",
//	            "min_severity": "...", "max_findings_per_file": N}
//
// The directory endpoint is opt-in (disabled by default) because it
// grants the API read access to server paths; it is additionally
// restricted to AEGISGATE_SCAN_FS_ROOT (when set) and refuses symlinks
// escaping that root via the artifacts walker's own safeguards.
// =========================================================================

package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	platformartifacts "github.com/aegisgatesecurity/aegisgate-platform/pkg/artifacts"
	"github.com/aegisgatesecurity/aegisgate-platform/pkg/artifactscan"
	"github.com/aegisgatesecurity/aegisgate-platform/pkg/auth"
	"github.com/aegisgatesecurity/aegisgate-platform/pkg/config"
	"github.com/aegisgatesecurity/aegisgate-platform/pkg/output"
)

// scanFSRoot returns the configured filesystem-scan root restriction
// (empty = unrestricted when FS scanning is explicitly enabled).
func scanFSRoot() string {
	return os.Getenv("AEGISGATE_SCAN_FS_ROOT")
}

// scanFSEnabled reports whether server-side directory scanning is allowed.
func scanFSEnabled() bool {
	return strings.EqualFold(os.Getenv("AEGISGATE_SCAN_FS_ENABLED"), "true")
}

// wireScanHandlers registers the artifact scan API endpoints.
func wireScanHandlers(mux *http.ServeMux, authMW *auth.Middleware) {
	mux.HandleFunc("/api/v1/scan/artifact", authMW.RequireAuth(handleScanArtifact))
	mux.HandleFunc("/api/v1/scan/directory", authMW.RequireAuth(handleScanDirectory))
}

// scanArtifactRequest is the request body for /api/v1/scan/artifact.
type scanArtifactRequest struct {
	Content     string `json:"content"`
	Path        string `json:"path"`
	MinSeverity string `json:"min_severity"`
}

// handleScanArtifact scans content submitted in the request body.
func handleScanArtifact(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "method not allowed (use POST)"})
		return
	}

	// 16MB limit: artifact contents (RAG docs, configs) can be large,
	// but anything bigger is abusive.
	body, err := io.ReadAll(io.LimitReader(r.Body, 16*1024*1024))
	if err != nil {
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "read body: " + err.Error()})
		return
	}
	var req scanArtifactRequest
	if err := json.Unmarshal(body, &req); err != nil {
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "parse body: " + err.Error()})
		return
	}
	if strings.TrimSpace(req.Content) == "" {
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "content is required"})
		return
	}

	name := req.Path
	if name == "" {
		name = "request.txt"
	}
	// The path is only a label for reporting; strip any directory
	// components so responses can't be confused into pointing at
	// server files.
	name = filepath.Base(name)

	art := platformartifacts.ReadArtifactFromContent(name, []byte(req.Content))

	cfg := config.Default()
	if req.MinSeverity != "" {
		cfg.MinSeverity = req.MinSeverity
	}
	opts := cfg.ToScanOptions()

	engine := artifactscan.New()
	findings := engine.ScanArtifact(art, opts, nil)

	// Serialize using the JSON formatter's finding shape via a Report.
	report := &output.Report{Findings: findings}
	out, err := output.FormatJSON(report, ".", version)
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "format: " + err.Error()})
		return
	}
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(out)
}

// scanDirectoryRequest is the request body for /api/v1/scan/directory.
type scanDirectoryRequest struct {
	Path               string `json:"path"`
	Format             string `json:"format"`
	MinSeverity        string `json:"min_severity"`
	MaxFindingsPerFile int    `json:"max_findings_per_file"`
}

// handleScanDirectory scans a server-side directory tree.
func handleScanDirectory(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "method not allowed (use POST)"})
		return
	}
	if !scanFSEnabled() {
		w.WriteHeader(http.StatusForbidden)
		_ = json.NewEncoder(w).Encode(map[string]string{
			"error": "filesystem scanning is disabled on this instance (set AEGISGATE_SCAN_FS_ENABLED=true)",
		})
		return
	}

	body, err := io.ReadAll(io.LimitReader(r.Body, 64*1024))
	if err != nil {
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "read body: " + err.Error()})
		return
	}
	var req scanDirectoryRequest
	if err := json.Unmarshal(body, &req); err != nil {
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "parse body: " + err.Error()})
		return
	}
	if req.Path == "" {
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "path is required"})
		return
	}

	absRoot, err := filepath.Abs(req.Path)
	if err != nil {
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "resolve path: " + err.Error()})
		return
	}
	if root := scanFSRoot(); root != "" {
		absRoot0, rerr := filepath.Abs(root)
		if rerr != nil || !strings.HasPrefix(absRoot+string(filepath.Separator), absRoot0+string(filepath.Separator)) {
			w.WriteHeader(http.StatusForbidden)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": "path is outside AEGISGATE_SCAN_FS_ROOT"})
			return
		}
	}

	cfg := config.Default()
	if req.MinSeverity != "" {
		cfg.MinSeverity = req.MinSeverity
	}
	if req.MaxFindingsPerFile > 0 {
		cfg.MaxFindingsPerFile = req.MaxFindingsPerFile
	}

	walkResult, err := platformartifacts.Walk(cfg.ToWalkOptions(absRoot))
	if err != nil {
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "walk: " + err.Error()})
		return
	}

	engine := artifactscan.New()
	report := engine.ScanArtifacts(walkResult.Artifacts, cfg.ToScanOptions(), nil, nil)

	format := req.Format
	if format == "" {
		format = "json"
	}
	switch format {
	case "sarif":
		w.Header().Set("Content-Type", "application/sarif+json")
		out, ferr := output.FormatSARIF(report, version)
		if ferr != nil {
			w.WriteHeader(http.StatusInternalServerError)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": ferr.Error()})
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(out)
		return
	case "json", "":
		out, ferr := output.FormatJSON(report, absRoot, version)
		if ferr != nil {
			w.WriteHeader(http.StatusInternalServerError)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": ferr.Error()})
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(out)
		return
	default:
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": fmt.Sprintf("unsupported format %q (use json or sarif)", format)})
		return
	}
}

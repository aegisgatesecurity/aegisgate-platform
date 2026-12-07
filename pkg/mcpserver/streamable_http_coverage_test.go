// SPDX-License-Identifier: Apache-2.0
// Streamable HTTP transport coverage: full request lifecycle over real HTTP
// (httptest drives the transport's own mux), session lifecycle, batch,
// SSE streaming + Last-Event-ID replay, and the small server accessors.

package mcpserver

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	mcp "github.com/aegisgatesecurity/aegisguard/pkg/agent-protocol/mcp"

	"github.com/aegisgatesecurity/aegisgate-platform/pkg/rbac"

	"github.com/aegisgatesecurity/aegisguard/pkg/audit"
)

// echoHandler answers every request with a fixed result; notifications
// (no ID) return nil.
func echoHandler(conn *mcp.Connection, req *mcp.JSONRPCRequest) *mcp.JSONRPCResponse {
	if req.ID == nil {
		return nil
	}
	return &mcp.JSONRPCResponse{
		JSONRPC: mcp.JSONRPCVersion,
		ID:      req.ID,
		Result:  map[string]interface{}{"echo": req.Method},
	}
}

func newTestTransport(t *testing.T) (*StreamableHTTPTransport, *httptest.Server) {
	t.Helper()
	tr := NewStreamableHTTPTransport("127.0.0.1:0", echoHandler)
	srv := httptest.NewServer(tr.httpSrv.Handler)
	t.Cleanup(srv.Close)
	return tr, srv
}

func post(t *testing.T, srv *httptest.Server, headers map[string]string, body string) (*http.Response, string) {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, srv.URL+"/mcp", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = resp.Body.Close() })
	b, _ := io.ReadAll(resp.Body)
	return resp, string(b)
}

func TestStreamableHTTP_InitializeAndSession(t *testing.T) {
	_, srv := newTestTransport(t)

	resp, body := post(t, srv, nil, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("initialize: status %d body %s", resp.StatusCode, body)
	}
	sid := resp.Header.Get("Mcp-Session-Id")
	if sid == "" {
		t.Fatal("initialize: missing Mcp-Session-Id header")
	}
	if resp.Header.Get("MCP-Protocol-Version") == "" {
		t.Error("initialize: missing MCP-Protocol-Version")
	}
	var r mcp.JSONRPCResponse
	if err := json.Unmarshal([]byte(body), &r); err != nil || r.Result == nil {
		t.Fatalf("initialize body: %s (%v)", body, err)
	}

	// Valid session: 200.
	resp, body = post(t, srv, map[string]string{"Mcp-Session-Id": sid}, `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`)
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, "tools/list") {
		t.Errorf("with session: %d %s", resp.StatusCode, body)
	}
	// Unknown session: 404.
	resp, body = post(t, srv, map[string]string{"Mcp-Session-Id": "nope"}, `{"jsonrpc":"2.0","id":3,"method":"tools/list"}`)
	if resp.StatusCode != http.StatusNotFound {
		t.Errorf("unknown session: %d %s", resp.StatusCode, body)
	}
	// Notification (handler returns nil): 202, empty body.
	resp, body = post(t, srv, map[string]string{"Mcp-Session-Id": sid}, `{"jsonrpc":"2.0","method":"notifications/initialized"}`)
	if resp.StatusCode != http.StatusAccepted || body != "" {
		t.Errorf("notification: %d %q", resp.StatusCode, body)
	}
	// Malformed body: 400 parse error.
	resp, body = post(t, srv, nil, `{not-json`)
	if resp.StatusCode != http.StatusBadRequest || !strings.Contains(body, "parse error") {
		t.Errorf("malformed: %d %s", resp.StatusCode, body)
	}
	// Method not allowed.
	req, _ := http.NewRequest(http.MethodPut, srv.URL+"/mcp", nil)
	putResp, err := srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer putResp.Body.Close()
	if putResp.StatusCode != http.StatusMethodNotAllowed {
		t.Errorf("PUT: %d, want 405", putResp.StatusCode)
	}
}

func resp2SessionID(t *testing.T, srv *httptest.Server) string {
	t.Helper()
	resp, _ := post(t, srv, nil, `{"jsonrpc":"2.0","id":99,"method":"initialize"}`)
	sid := resp.Header.Get("Mcp-Session-Id")
	if sid == "" {
		t.Fatal("helper initialize: no session id")
	}
	return sid
}

func TestStreamableHTTP_Delete(t *testing.T) {
	tr, srv := newTestTransport(t)
	sess := tr.createSession()

	req, _ := http.NewRequest(http.MethodDelete, srv.URL+"/mcp", nil)
	req.Header.Set("Mcp-Session-Id", sess.id)
	resp, err := srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		t.Errorf("DELETE: %d, want 204", resp.StatusCode)
	}
	if tr.getSession(sess.id) != nil {
		t.Error("session survived DELETE")
	}
	// Missing header: 400.
	req2, _ := http.NewRequest(http.MethodDelete, srv.URL+"/mcp", nil)
	resp2, err := srv.Client().Do(req2)
	if err != nil {
		t.Fatal(err)
	}
	resp2.Body.Close()
	if resp2.StatusCode != http.StatusBadRequest {
		t.Errorf("DELETE no header: %d, want 400", resp2.StatusCode)
	}
}

func TestStreamableHTTP_Batch(t *testing.T) {
	_, srv := newTestTransport(t)

	// Mixed batch: an initialize (creates session) + a request with an
	// unknown session id (per-item error). Both produce responses.
	batch := `[{"jsonrpc":"2.0","id":1,"method":"initialize"},{"jsonrpc":"2.0","id":2,"method":"tools/list","sid":"nope"}]`
	resp, body := post(t, srv, nil, batch)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("batch: %d %s", resp.StatusCode, body)
	}
	if !strings.HasPrefix(strings.TrimSpace(body), "[") {
		t.Errorf("batch response not an array: %s", body[:min(60, len(body))])
	}
	// Batch of notifications only, with a live session: handler returns
	// nil for each, no responses -> 202.
	_, initBody := post(t, srv, nil, `{"jsonrpc":"2.0","id":9,"method":"initialize"}`)
	_ = initBody
	sid := resp2SessionID(t, srv)
	resp, body = post(t, srv, map[string]string{"Mcp-Session-Id": sid}, `[{"jsonrpc":"2.0","method":"notifications/a"}]`)
	if resp.StatusCode != http.StatusAccepted {
		t.Errorf("notification batch: %d %s", resp.StatusCode, body)
	}
	// Malformed batch: 400.
	resp, body = post(t, srv, nil, `[{"nope":true}`)
	if resp.StatusCode != http.StatusBadRequest || !strings.Contains(body, "batch parse error") {
		t.Errorf("malformed batch: %d %s", resp.StatusCode, body)
	}
}

func TestStreamableHTTP_SSEStreamAndReplay(t *testing.T) {
	tr, srv := newTestTransport(t)
	sess := tr.createSession()

	// Bound the SSE stream with a deadline well under `go test`'s default
	// timeout so a stalled stream under CI runner load fails fast with a
	// clear error instead of hanging until the 10m package timeout.
	// 60s ceiling: generous for -race (5-20x slowdown) and runner load,
	// still fails fast vs go test's 10m default. 10s tripped under -race.
	const streamTimeout = 60 * time.Second

	ctx, cancel := context.WithTimeout(context.Background(), streamTimeout)
	defer cancel()
	req, _ := http.NewRequest(http.MethodGet, srv.URL+"/mcp", nil)
	req.Header.Set("Mcp-Session-Id", sess.id)
	req = req.WithContext(ctx)
	resp, err := srv.Client().Do(req)
	if err != nil {
		if ctx.Err() != nil {
			t.Fatalf("SSE stream did not open within %v (deadline exceeded under load): %v", streamTimeout, err)
		}
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("SSE open: %d", resp.StatusCode)
	}
	if ct := resp.Header.Get("Content-Type"); !strings.HasPrefix(ct, "text/event-stream") {
		t.Errorf("SSE content-type: %s", ct)
	}

	reader := bufio.NewReader(resp.Body)
	readLine := func(what string) string {
		t.Helper()
		line, err := reader.ReadString('\n')
		if err != nil {
			if ctx.Err() != nil {
				t.Fatalf("%s: SSE stream stalled; no frame within %v (deadline exceeded under load): %v", what, streamTimeout, err)
			}
			t.Fatalf("%s: read error: %v", what, err)
		}
		return line
	}
	line := readLine("SSE first line")
	if !strings.HasPrefix(line, ": stream-open") {
		t.Fatalf("SSE first line: %q", line)
	}
	_, _ = reader.ReadString('\n') // blank separator after stream-open

	// Broadcast a notification: must arrive with an id: frame.
	tr.BroadcastNotification("resources/list_changed", map[string]string{"x": "y"})
	line = readLine("broadcast frame")
	if !strings.HasPrefix(line, "id: ") {
		t.Fatalf("broadcast frame: %q", line)
	}
	dataLine, _ := reader.ReadString('\n')
	if !strings.Contains(dataLine, "resources/list_changed") {
		t.Fatalf("broadcast data: %q", dataLine)
	}
	_, _ = reader.ReadString('\n') // blank separator

	// Buffered event exists for replay.
	events := sess.replayEvents(0)
	if len(events) != 1 {
		t.Fatalf("buffered events: %d, want 1", len(events))
	}
	cancel() // end the SSE stream
	time.Sleep(50 * time.Millisecond)

	// Reconnect with Last-Event-ID replay, bounded by its own deadline.
	ctx2, cancel2 := context.WithTimeout(context.Background(), streamTimeout)
	defer cancel2()
	req2, _ := http.NewRequest(http.MethodGet, srv.URL+"/mcp", nil)
	req2.Header.Set("Mcp-Session-Id", sess.id)
	req2.Header.Set("Last-Event-ID", "0")
	req2 = req2.WithContext(ctx2)
	resp2, err := srv.Client().Do(req2)
	if err != nil {
		if ctx2.Err() != nil {
			t.Fatalf("SSE replay did not open within %v (deadline exceeded under load): %v", streamTimeout, err)
		}
		t.Fatal(err)
	}
	defer resp2.Body.Close()
	r2 := bufio.NewReader(resp2.Body)
	seen := ""
	for i := 0; i < 4; i++ {
		l, err := r2.ReadString('\n')
		if err != nil {
			if ctx2.Err() != nil {
				t.Fatalf("SSE replay stalled; no frame within %v (deadline exceeded under load): %v", streamTimeout, err)
			}
			break
		}
		seen += l
	}
	if !strings.Contains(seen, "resources/list_changed") {
		t.Errorf("replay did not deliver buffered event: %q", seen)
	}
	cancel2()

	// Session-scoped send: no conns -> no-op, no panic.
	tr.SendToSession(sess.id, "resources/updated", map[string]string{"uri": "x"})
	tr.SendToSession("", "resources/updated", nil)
}

func TestStreamableHTTP_SSEBadRequests(t *testing.T) {
	_, srv := newTestTransport(t)
	// No session header: 400.
	req, _ := http.NewRequest(http.MethodGet, srv.URL+"/mcp", nil)
	resp, err := srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("SSE no header: %d", resp.StatusCode)
	}
	// Unknown session: 404.
	req2, _ := http.NewRequest(http.MethodGet, srv.URL+"/mcp", nil)
	req2.Header.Set("Mcp-Session-Id", "ghost")
	resp2, err := srv.Client().Do(req2)
	if err != nil {
		t.Fatal(err)
	}
	resp2.Body.Close()
	if resp2.StatusCode != http.StatusNotFound {
		t.Errorf("SSE unknown session: %d", resp2.StatusCode)
	}
}

func TestStreamableHTTP_SessionExpiryAndHelpers(t *testing.T) {
	tr, _ := newTestTransport(t)
	sess := tr.createSession()

	if id, err := generateSessionID(); err != nil || len(id) != 32 {
		t.Errorf("generateSessionID: %q %v", id, err)
	}

	// Expiry: age the session past the lifetime.
	tr.mu.Lock()
	sess.lastSeen = time.Now().Add(-sessionLifetime - time.Minute)
	tr.mu.Unlock()
	if tr.getSession(sess.id) != nil {
		t.Error("expired session not reaped")
	}
	if tr.getSession("") != nil {
		t.Error("empty session id: want nil")
	}

	// touchSession on an absent id is a no-op.
	tr.touchSession("missing")

	// Event buffer cap: buffering past maxEventBuffer evicts oldest.
	s := tr.createSession()
	for i := 1; i <= maxEventBuffer+5; i++ {
		s.bufferEvent(int64(i), []byte("e"))
	}
	s.bufMu.Lock()
	n := len(s.eventBuf)
	s.bufMu.Unlock()
	if n != maxEventBuffer {
		t.Errorf("event buffer: %d, want %d", n, maxEventBuffer)
	}
	if len(s.replayEvents(maxEventBuffer+5)) != 0 {
		t.Error("replay past newest: want 0")
	}
	if len(s.replayEvents(100)) != 5 {
		t.Errorf("replay(100): %d, want 5", len(s.replayEvents(100)))
	}

	// acceptsSSE parsing.
	r, _ := http.NewRequest(http.MethodPost, "/mcp", nil)
	if acceptsSSE(r) {
		t.Error("no Accept header: want false")
	}
	r.Header.Set("Accept", "application/json, text/event-stream;q=0.9")
	if !acceptsSSE(r) {
		t.Error("Accept with event-stream: want true")
	}
	r.Header.Set("Accept", "application/json")
	if acceptsSSE(r) {
		t.Error("Accept json only: want false")
	}
}

func TestStreamableHTTP_PostAcceptingSSE(t *testing.T) {
	_, srv := newTestTransport(t)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	sid := resp2SessionID(t, srv)
	req, _ := http.NewRequest(http.MethodPost, srv.URL+"/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":7,"method":"tools/list"}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "text/event-stream")
	req.Header.Set("Mcp-Session-Id", sid)
	req = req.WithContext(ctx)
	resp, err := srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if ct := resp.Header.Get("Content-Type"); !strings.HasPrefix(ct, "text/event-stream") {
		t.Fatalf("SSE POST content-type: %s", ct)
	}
	b, _ := io.ReadAll(resp.Body)
	if !strings.Contains(string(b), "tools/list") || !strings.Contains(string(b), "id: ") {
		t.Errorf("SSE POST body missing event frame: %s", string(b))
	}
}

func TestEmbeddedServer_Accessors(t *testing.T) {
	es := NewEmbeddedServer(DefaultConfig())
	t.Cleanup(func() { es.Stop() })

	rbacMgr, err := rbac.NewManager(rbac.DefaultConfig())
	if err != nil {
		t.Fatalf("rbac manager: %v", err)
	}
	es.SetConnectionSessionManager(NewConnectionSessionManager(rbacMgr))
	es.NotifyToolsListChanged()
	es.NotifyResourcesListChanged()
	es.NotifyPromptsListChanged()
	es.NotifyResourceUpdated("aegisgate://x")
	es.SetNotifyCallback(func(method string, params interface{}) {})
	es.SetSessionNotifyCallback(func(sessionID, method string, params interface{}) {})

	if es.PolicyEngine() == nil {
		t.Error("PolicyEngine nil")
	}
	_ = es.QueryAudit(&audit.QueryFilter{}) // exercised; fresh logger may pre-populate entries

	// Streamable HTTP transport startup + graceful stop on a free port.
	es.config.Address = fmt.Sprintf("127.0.0.1:%d", freePort(t))
	tr, err := es.StartStreamableHTTP()
	if err != nil {
		t.Fatalf("StartStreamableHTTP: %v", err)
	}
	time.Sleep(100 * time.Millisecond)
	if len(tr.sessions) != 0 {
		t.Errorf("sessions before clients: %d", len(tr.sessions))
	}
}

func freePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port
}

func TestWriteFrame_FailingWriter(t *testing.T) {
	conn := &sseConn{w: failingWriter{}, canFlush: false}
	// Must not panic on write errors.
	writeFrame([]*sseConn{conn}, "data: x\n\n")
}

type failingWriter struct{}

func (failingWriter) Header() http.Header         { return http.Header{} }
func (failingWriter) Write(p []byte) (int, error) { return 0, fmt.Errorf("boom") }
func (failingWriter) WriteHeader(int)             {}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}

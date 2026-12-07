// SPDX-License-Identifier: Apache-2.0
// =========================================================================
// AegisGate Platform - Streamable HTTP Transport (MCP Spec 2025-06-18)
// =========================================================================
//
// Replaces the deprecated HTTP+SSE transport. Clients POST JSON-RPC
// requests to /mcp. The server responds with:
//   - HTTP 200 + application/json (simple request/response)
//   - HTTP 200 + text/event-stream (SSE, when client requests via Accept)
//   - HTTP 202 (notifications, no response body)
//   - HTTP 400 (parse errors)
//   - HTTP 405 (non-POST/GET/DELETE methods)
//
// GET opens a long-lived SSE stream for server-initiated notifications.
// DELETE terminates a session.
//
// Ported from aegisgate-mcp standalone streamable_http.go, adapted to
// use the upstream mcp package types.
// =========================================================================

package mcpserver

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	mcp "github.com/aegisgatesecurity/aegisguard/pkg/agent-protocol/mcp"
)

const sessionLifetime = 30 * time.Minute
const maxEventBuffer = 100

// StreamableHTTPTransport implements MCP 2025-06-18 Streamable HTTP transport.
type StreamableHTTPTransport struct {
	handler  mcp.HandlerFunc
	addr     string
	httpSrv  *http.Server
	mu       sync.RWMutex
	sessions map[string]*httpSession
	sseConns map[string][]*sseConn
}

type sseConn struct {
	mu       sync.Mutex
	w        http.ResponseWriter
	flusher  http.Flusher
	canFlush bool
	closed   bool // set by the handler before returning: no writes after teardown
}

// close marks the connection dead and must be called (under conn.mu) by the
// owning handler before it returns. The net/http server recycles the
// ResponseWriter's bufio as soon as the handler exits — any broadcast still
// writing at that point races with finishRequest (found by -race during the
// coverage pass, 2026-11-28). Marking first, under the same lock the writer
// holds, means no write can start after teardown.
func (c *sseConn) close() {
	c.mu.Lock()
	c.closed = true
	c.mu.Unlock()
}

type httpSession struct {
	id        string
	createdAt time.Time
	lastSeen  time.Time
	conn      *mcp.Connection
	eventID   int64
	eventBuf  []bufferedEvent
	bufMu     sync.Mutex
}

type bufferedEvent struct {
	id   int64
	data []byte
}

func (s *httpSession) nextEventID() int64 {
	return atomic.AddInt64(&s.eventID, 1)
}

func (s *httpSession) bufferEvent(id int64, data []byte) {
	s.bufMu.Lock()
	defer s.bufMu.Unlock()
	s.eventBuf = append(s.eventBuf, bufferedEvent{id: id, data: data})
	if len(s.eventBuf) > maxEventBuffer {
		s.eventBuf = s.eventBuf[len(s.eventBuf)-maxEventBuffer:]
	}
}

func (s *httpSession) replayEvents(lastID int64) []bufferedEvent {
	s.bufMu.Lock()
	defer s.bufMu.Unlock()
	var events []bufferedEvent
	for _, e := range s.eventBuf {
		if e.id > lastID {
			events = append(events, e)
		}
	}
	return events
}

// NewStreamableHTTPTransport creates a new Streamable HTTP transport.
func NewStreamableHTTPTransport(addr string, handler mcp.HandlerFunc) *StreamableHTTPTransport {
	t := &StreamableHTTPTransport{
		handler:  handler,
		addr:     addr,
		sessions: make(map[string]*httpSession),
		sseConns: make(map[string][]*sseConn),
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/mcp", t.handleMCP)
	mux.HandleFunc("/mcp/", t.handleMCP)
	t.httpSrv = &http.Server{
		Addr:              addr,
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      0,
		IdleTimeout:       5 * time.Minute,
	}
	return t
}

func generateSessionID() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

func (t *StreamableHTTPTransport) createSession() *httpSession {
	id, err := generateSessionID()
	if err != nil {
		slog.Error("failed to generate session ID", "error", err)
		id = hex.EncodeToString([]byte(fmt.Sprintf("%d", time.Now().UnixNano())))
	}
	now := time.Now()
	conn := &mcp.Connection{
		ID:        "http-" + id,
		CreatedAt: now,
		LastSeen:  now,
		Session:   &mcp.Session{ID: id},
	}
	sess := &httpSession{
		id:        id,
		createdAt: now,
		lastSeen:  now,
		conn:      conn,
	}
	t.mu.Lock()
	t.sessions[id] = sess
	t.mu.Unlock()
	slog.Info("streamable HTTP session created", "session_id", id)
	return sess
}

func (t *StreamableHTTPTransport) getSession(id string) *httpSession {
	if id == "" {
		return nil
	}
	t.mu.RLock()
	sess, ok := t.sessions[id]
	t.mu.RUnlock()
	if !ok {
		return nil
	}
	if time.Since(sess.lastSeen) > sessionLifetime {
		t.mu.Lock()
		delete(t.sessions, id)
		t.mu.Unlock()
		return nil
	}
	return sess
}

func (t *StreamableHTTPTransport) touchSession(id string) {
	t.mu.Lock()
	if sess, ok := t.sessions[id]; ok {
		sess.lastSeen = time.Now()
		sess.conn.LastSeen = sess.lastSeen
	}
	t.mu.Unlock()
}

func (t *StreamableHTTPTransport) deleteSession(id string) {
	t.mu.Lock()
	delete(t.sessions, id)
	t.mu.Unlock()
}

// Start begins listening for Streamable HTTP requests.
func (t *StreamableHTTPTransport) Start(ctx context.Context) error {
	ln, err := net.Listen("tcp", t.addr)
	if err != nil {
		return fmt.Errorf("streamable HTTP listen %s: %w", t.addr, err)
	}
	slog.Info("streamable HTTP transport listening", "address", ln.Addr().String(), "endpoint", "/mcp")

	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = t.httpSrv.Shutdown(shutdownCtx)
	}()

	go func() {
		if err := t.httpSrv.Serve(ln); err != nil && err != http.ErrServerClosed {
			slog.Error("streamable HTTP transport error", "error", err)
		}
	}()

	return nil
}

// BroadcastNotification sends a JSON-RPC notification to all active SSE
// connections. This is the NotificationCallback wired to the handler.
func (t *StreamableHTTPTransport) BroadcastNotification(method string, params interface{}) {
	notification := mcp.JSONRPCNotification{
		JSONRPC: mcp.JSONRPCVersion,
		Method:  method,
		Params:  params,
	}
	data, err := json.Marshal(notification)
	if err != nil {
		slog.Error("failed to marshal notification", "error", err)
		return
	}

	// Snapshot the subscribers and their sessions while holding the lock,
	// then release it before touching any network writer. Two reasons:
	//   1. t.getSession() also takes t.mu — calling it while this function
	//      holds t.mu.RLock() risks a deadlock as soon as a writer is queued.
	//   2. Writing to a slow SSE client must never block session creation
	//      or teardown.
	type subscriber struct {
		sessionID string
		sess      *httpSession
		conns     []*sseConn
	}

	t.mu.RLock()
	subs := make([]subscriber, 0, len(t.sseConns))
	for sessionID, conns := range t.sseConns {
		if len(conns) == 0 {
			continue
		}
		subs = append(subs, subscriber{
			sessionID: sessionID,
			sess:      t.sessions[sessionID],
			conns:     append([]*sseConn(nil), conns...),
		})
	}
	t.mu.RUnlock()

	for _, sub := range subs {
		// Only events belonging to a live session get an event ID and are
		// buffered for Last-Event-ID replay. A connection whose session has
		// already been reaped still receives the notification, but with no
		// ID, so a client cannot replay from a bogus "0".
		frame := fmt.Sprintf("data: %s\n\n", data)
		if sub.sess != nil {
			eventID := sub.sess.nextEventID()
			sub.sess.bufferEvent(eventID, data)
			frame = fmt.Sprintf("id: %d\ndata: %s\n\n", eventID, data)
		}

		writeFrame(sub.conns, frame)
	}
}

// SendToSession delivers a JSON-RPC notification to ONE session's SSE
// connections. Session-scoped notifications (resources/updated,
// list_changed for a tenant) must not reach other clients.
func (t *StreamableHTTPTransport) SendToSession(sessionID, method string, params interface{}) {
	if sessionID == "" {
		return
	}
	notification := mcp.JSONRPCNotification{
		JSONRPC: mcp.JSONRPCVersion,
		Method:  method,
		Params:  params,
	}
	data, err := json.Marshal(notification)
	if err != nil {
		slog.Error("failed to marshal session notification", "error", err)
		return
	}

	t.mu.RLock()
	conns := append([]*sseConn(nil), t.sseConns[sessionID]...)
	sess := t.sessions[sessionID]
	t.mu.RUnlock()

	if len(conns) == 0 {
		return
	}

	frame := fmt.Sprintf("data: %s\n\n", data)
	if sess != nil {
		eventID := sess.nextEventID()
		sess.bufferEvent(eventID, data)
		frame = fmt.Sprintf("id: %d\ndata: %s\n\n", eventID, data)
	}
	writeFrame(conns, frame)
}

// writeFrame writes one SSE frame to every connection in the slice.
// No transport lock is held here: a slow client must not stall sessions.
func writeFrame(conns []*sseConn, frame string) {
	for _, conn := range conns {
		conn.mu.Lock()
		if !conn.closed {
			if _, err := fmt.Fprint(conn.w, frame); err == nil && conn.canFlush {
				conn.flusher.Flush()
			}
		}
		conn.mu.Unlock()
	}
}

func (t *StreamableHTTPTransport) handleMCP(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		t.handleSSEStream(w, r)
	case http.MethodDelete:
		t.handleDelete(w, r)
	case http.MethodPost:
		t.handlePost(w, r)
	default:
		w.Header().Set("Allow", "GET, POST, DELETE")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (t *StreamableHTTPTransport) handleDelete(w http.ResponseWriter, r *http.Request) {
	sessionID := r.Header.Get("Mcp-Session-Id")
	if sessionID == "" {
		http.Error(w, "missing Mcp-Session-Id header", http.StatusBadRequest)
		return
	}
	t.deleteSession(sessionID)
	w.WriteHeader(http.StatusNoContent)
}

func (t *StreamableHTTPTransport) handlePost(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		http.Error(w, "failed to read body", http.StatusBadRequest)
		return
	}
	r.Body.Close()

	// Batch request support
	if len(body) > 0 && body[0] == '[' {
		t.handleBatch(w, r, body)
		return
	}

	var req mcp.JSONRPCRequest
	if err := json.Unmarshal(body, &req); err != nil {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("MCP-Protocol-Version", mcp.ProtocolVersion)
		w.WriteHeader(http.StatusBadRequest)
		json.NewEncoder(w).Encode(mcp.JSONRPCResponse{
			JSONRPC: mcp.JSONRPCVersion,
			Error:   &mcp.JSONRPCError{Code: mcp.ErrorParseError, Message: "parse error: " + err.Error()},
		})
		return
	}

	clientSessionID := r.Header.Get("Mcp-Session-Id")
	isInit := req.Method == "initialize"

	var conn *mcp.Connection
	var httpSessionID string

	if isInit {
		sess := t.createSession()
		conn = sess.conn
		httpSessionID = sess.id
	} else {
		sess := t.getSession(clientSessionID)
		if sess == nil {
			w.Header().Set("MCP-Protocol-Version", mcp.ProtocolVersion)
			http.Error(w, "session not found or expired", http.StatusNotFound)
			return
		}
		conn = sess.conn
		httpSessionID = clientSessionID
		t.touchSession(clientSessionID)
	}

	w.Header().Set("MCP-Protocol-Version", mcp.ProtocolVersion)

	if isInit {
		w.Header().Set("Mcp-Session-Id", httpSessionID)
	}

	wantSSE := acceptsSSE(r)
	resp := t.handler(conn, &req)

	if wantSSE {
		t.writeSSEResponse(w, resp, httpSessionID, r)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	if resp == nil {
		w.WriteHeader(http.StatusAccepted)
		return
	}
	w.WriteHeader(http.StatusOK)
	json.NewEncoder(w).Encode(resp)
}

func (t *StreamableHTTPTransport) handleBatch(w http.ResponseWriter, r *http.Request, body []byte) {
	var batch []mcp.JSONRPCRequest
	if err := json.Unmarshal(body, &batch); err != nil {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("MCP-Protocol-Version", mcp.ProtocolVersion)
		w.WriteHeader(http.StatusBadRequest)
		json.NewEncoder(w).Encode(mcp.JSONRPCResponse{
			JSONRPC: mcp.JSONRPCVersion,
			Error:   &mcp.JSONRPCError{Code: mcp.ErrorParseError, Message: "batch parse error: " + err.Error()},
		})
		return
	}

	responses := make([]*mcp.JSONRPCResponse, 0, len(batch))
	for i := range batch {
		batchReq := &batch[i]
		isInit := batchReq.Method == "initialize"
		clientSID := r.Header.Get("Mcp-Session-Id")

		var bconn *mcp.Connection
		if isInit {
			sess := t.createSession()
			bconn = sess.conn
		} else {
			sess := t.getSession(clientSID)
			if sess == nil {
				responses = append(responses, &mcp.JSONRPCResponse{
					JSONRPC: mcp.JSONRPCVersion,
					ID:      batchReq.ID,
					Error:   &mcp.JSONRPCError{Code: mcp.ErrorInvalidRequest, Message: "session not found or expired"},
				})
				continue
			}
			bconn = sess.conn
			t.touchSession(clientSID)
		}
		resp := t.handler(bconn, batchReq)
		if resp != nil {
			responses = append(responses, resp)
		}
	}

	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("MCP-Protocol-Version", mcp.ProtocolVersion)
	if len(responses) == 0 {
		w.WriteHeader(http.StatusAccepted)
		return
	}
	w.WriteHeader(http.StatusOK)
	json.NewEncoder(w).Encode(responses)
}

func (t *StreamableHTTPTransport) handleSSEStream(w http.ResponseWriter, r *http.Request) {
	sessionID := r.Header.Get("Mcp-Session-Id")
	if sessionID == "" {
		http.Error(w, "missing Mcp-Session-Id header", http.StatusBadRequest)
		return
	}
	sess := t.getSession(sessionID)
	if sess == nil {
		http.Error(w, "session not found or expired", http.StatusNotFound)
		return
	}
	t.touchSession(sessionID)

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("MCP-Protocol-Version", mcp.ProtocolVersion)
	w.WriteHeader(http.StatusOK)

	flusher, canFlush := w.(http.Flusher)
	// Register the connection BEFORE flushing the opening frame, and flush
	// while holding conn.mu. Registration-before-flush closes a liveness hole:
	// previously the frame was flushed first and registration happened after,
	// so a broadcast landing in that gap found zero subscribers and was
	// silently dropped — the client then waits forever for a frame that will
	// never come (reproduced deterministically; seen on CI as a stall at any
	// deadline ceiling). TCP ordering guarantees that once the client has
	// received ": stream-open", this conn is already in t.sseConns, so every
	// subsequent broadcast is delivered. Flushing under conn.mu serializes
	// with writeFrame, which uses the same lock (http.ResponseWriter is not
	// safe for concurrent use).
	_, _ = w.Write([]byte(": stream-open\n\n"))

	// Last-Event-ID replay (buffered; flushed below, after registration)
	if lastIDStr := r.Header.Get("Last-Event-ID"); lastIDStr != "" {
		var lastID int64
		if _, err := fmt.Sscanf(lastIDStr, "%d", &lastID); err == nil {
			events := sess.replayEvents(lastID)
			for _, e := range events {
				_, _ = fmt.Fprintf(w, "id: %d\ndata: %s\n\n", e.id, e.data)
			}
		}
	}

	conn := t.registerSSEConn(sessionID, w, flusher, canFlush)
	defer conn.close() // before handler return: no writes after teardown
	defer t.unregisterSSEConn(sessionID, conn)

	conn.mu.Lock()
	if canFlush {
		flusher.Flush()
	}
	conn.mu.Unlock()

	<-r.Context().Done()
}

func (t *StreamableHTTPTransport) writeSSEResponse(w http.ResponseWriter, resp *mcp.JSONRPCResponse, sessionID string, r *http.Request) {
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.WriteHeader(http.StatusOK)

	flusher, canFlush := w.(http.Flusher)

	if resp == nil {
		_, _ = w.Write([]byte(": ack\n\n"))
	} else {
		data, err := json.Marshal(resp)
		if err != nil {
			return
		}
		sess := t.getSession(sessionID)
		if sess != nil {
			eventID := sess.nextEventID()
			sess.bufferEvent(eventID, data)
			_, _ = fmt.Fprintf(w, "id: %d\ndata: %s\n\n", eventID, data)
		} else {
			_, _ = fmt.Fprintf(w, "data: %s\n\n", data)
		}
	}

	// Register BEFORE flushing (see handleSSEStream): once the client has
	// received the response frame, this conn is guaranteed to be a
	// subscriber, so no broadcast can be silently dropped in the gap.
	conn := t.registerSSEConn(sessionID, w, flusher, canFlush)
	defer conn.close() // before handler return: no writes after teardown
	defer t.unregisterSSEConn(sessionID, conn)

	conn.mu.Lock()
	if canFlush {
		flusher.Flush()
	}
	conn.mu.Unlock()

	<-r.Context().Done()
}

func (t *StreamableHTTPTransport) registerSSEConn(sessionID string, w http.ResponseWriter, flusher http.Flusher, canFlush bool) *sseConn {
	t.mu.Lock()
	defer t.mu.Unlock()
	conn := &sseConn{w: w, flusher: flusher, canFlush: canFlush}
	t.sseConns[sessionID] = append(t.sseConns[sessionID], conn)
	return conn
}

func (t *StreamableHTTPTransport) unregisterSSEConn(sessionID string, conn *sseConn) {
	t.mu.Lock()
	defer t.mu.Unlock()
	conns := t.sseConns[sessionID]
	for i, c := range conns {
		if c == conn {
			t.sseConns[sessionID] = append(conns[:i], conns[i+1:]...)
			if len(t.sseConns[sessionID]) == 0 {
				delete(t.sseConns, sessionID)
			}
			return
		}
	}
}

func acceptsSSE(r *http.Request) bool {
	accept := r.Header.Get("Accept")
	if accept == "" {
		return false
	}
	for _, part := range strings.Split(accept, ",") {
		mediaType := strings.TrimSpace(strings.Split(part, ";")[0])
		if mediaType == "text/event-stream" {
			return true
		}
	}
	return false
}

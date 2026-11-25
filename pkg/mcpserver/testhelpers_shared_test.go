// SPDX-License-Identifier: Apache-2.0
// =========================================================================
// MCPServer Package - Shared test helpers (race and non-race builds)
// =========================================================================
//
// These helpers previously lived in tools_guardrail_coverage_test.go, which
// carries a `//go:build !race` tag. Any other test file that used them (for
// example blocker_regression_test.go) therefore failed to COMPILE under
// `go test -race`, silently reducing race-detector coverage. They are pure
// constructors with no shared state, so they are safe (and useful) in both
// build modes.
// =========================================================================

package mcpserver

import (
	"errors"
	"net"
	"time"

	"github.com/aegisgatesecurity/aegisguard/pkg/agent-protocol/mcp"
)

// =========================================================================
// Mock net.Addr for connection testing
// =========================================================================

type mockAddr struct{ addr string }

func (m *mockAddr) String() string                     { return m.addr }
func (m *mockAddr) Network() string                    { return "tcp" }
func (m *mockAddr) LocalAddr() net.Addr                { return m }
func (m *mockAddr) RemoteAddr() net.Addr               { return m }
func (m *mockAddr) Read(b []byte) (n int, err error)   { return 0, errors.New("mock read") }
func (m *mockAddr) Write(b []byte) (n int, err error)  { return len(b), nil }
func (m *mockAddr) Close() error                       { return nil }
func (m *mockAddr) SetDeadline(t time.Time) error      { return nil }
func (m *mockAddr) SetReadDeadline(t time.Time) error  { return nil }
func (m *mockAddr) SetWriteDeadline(t time.Time) error { return nil }

// =========================================================================
// makeRealHandler creates a real MCP RequestHandler to avoid nil handler panics
// =========================================================================

func makeRealHandler() *mcp.RequestHandler {
	server := NewEmbeddedServer(&Config{Address: "localhost:0"})
	return server.Handler()
}

// =========================================================================
// makeTestConn creates a mock MCP connection
// =========================================================================

func makeTestConn(sessionID, agentID string) *mcp.Connection {
	return &mcp.Connection{
		Session: &mcp.Session{ID: sessionID, AgentID: agentID},
		Conn:    &mockAddr{addr: "192.168.1.100:12345"},
	}
}

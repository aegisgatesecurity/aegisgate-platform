// SPDX-License-Identifier: Apache-2.0
// Phase 2 Step 1: Full MCP protocol support tests — resources, prompts,
// elicitation, notifications. Verifies that the embedded MCP server now
// handles the complete MCP 2025-06-18 protocol surface, not just tools/call.

package mcpserver

import (
	"context"
	"encoding/json"
	"testing"

	mcp "github.com/aegisgatesecurity/aegisguard/pkg/agent-protocol/mcp"
)

// TestResourceRegistration verifies that resources can be registered and
// listed through the EmbeddedServer.
func TestResourceRegistration(t *testing.T) {
	es := NewEmbeddedServer(nil)

	handler := func(ctx context.Context, uri string) (*mcp.ResourceContent, error) {
		return &mcp.ResourceContent{
			URI:  uri,
			Text: "resource content for " + uri,
		}, nil
	}

	if err := es.RegisterResource("file:///test", "Test Resource", "A test resource", "text/plain", handler); err != nil {
		t.Fatalf("RegisterResource failed: %v", err)
	}

	if es.ResourceCount() != 1 {
		t.Errorf("expected 1 resource, got %d", es.ResourceCount())
	}

	// Register another
	if err := es.RegisterResource("file:///config", "Config", "Configuration file", "application/json", handler); err != nil {
		t.Fatalf("second RegisterResource failed: %v", err)
	}

	if es.ResourceCount() != 2 {
		t.Errorf("expected 2 resources, got %d", es.ResourceCount())
	}

	// Duplicate should fail
	if err := es.RegisterResource("file:///test", "Duplicate", "", "", handler); err == nil {
		t.Error("expected error for duplicate resource registration")
	}
}

// TestResourceRead verifies that resources/read returns content from
// the registered handler.
func TestResourceRead(t *testing.T) {
	es := NewEmbeddedServer(nil)

	expectedText := "Hello, MCP World!"
	handler := func(ctx context.Context, uri string) (*mcp.ResourceContent, error) {
		return &mcp.ResourceContent{
			URI:  uri,
			Text: expectedText,
		}, nil
	}

	if err := es.RegisterResource("file:///hello", "Hello", "Greeting resource", "text/plain", handler); err != nil {
		t.Fatalf("RegisterResource failed: %v", err)
	}

	// Simulate a resources/read request
	params, _ := json.Marshal(map[string]string{"uri": "file:///hello"})
	req := &mcp.JSONRPCRequest{
		JSONRPC: mcp.JSONRPCVersion,
		Method:  "resources/read",
		Params:  params,
		ID:      1,
	}

	resp := es.handler.HandleRequest(nil, req)
	if resp.Error != nil {
		t.Fatalf("resources/read returned error: %s", resp.Error.Message)
	}

	// Parse the result as ReadResourceResult
	data, _ := json.Marshal(resp.Result)
	var result mcp.ReadResourceResult
	if err := json.Unmarshal(data, &result); err != nil {
		t.Fatalf("failed to parse ReadResourceResult: %v", err)
	}

	if len(result.Contents) != 1 {
		t.Fatalf("expected 1 content item, got %d", len(result.Contents))
	}

	if result.Contents[0].Text != expectedText {
		t.Errorf("expected text %q, got %q", expectedText, result.Contents[0].Text)
	}
}

// TestResourceReadNotFound verifies that reading a non-existent resource
// returns an error.
func TestResourceReadNotFound(t *testing.T) {
	es := NewEmbeddedServer(nil)

	params, _ := json.Marshal(map[string]string{"uri": "file:///nonexistent"})
	req := &mcp.JSONRPCRequest{
		JSONRPC: mcp.JSONRPCVersion,
		Method:  "resources/read",
		Params:  params,
		ID:      1,
	}

	resp := es.handler.HandleRequest(nil, req)
	if resp.Error == nil {
		t.Fatal("expected error for non-existent resource")
	}
}

// TestResourceList verifies that resources/list returns registered resources.
func TestResourceList(t *testing.T) {
	es := NewEmbeddedServer(nil)

	handler := func(ctx context.Context, uri string) (*mcp.ResourceContent, error) {
		return &mcp.ResourceContent{URI: uri, Text: "content"}, nil
	}

	es.RegisterResource("file:///a", "A", "Resource A", "text/plain", handler)
	es.RegisterResource("file:///b", "B", "Resource B", "application/json", handler)

	req := &mcp.JSONRPCRequest{
		JSONRPC: mcp.JSONRPCVersion,
		Method:  "resources/list",
		ID:      1,
	}

	resp := es.handler.HandleRequest(nil, req)
	if resp.Error != nil {
		t.Fatalf("resources/list returned error: %s", resp.Error.Message)
	}

	data, _ := json.Marshal(resp.Result)
	var result mcp.ListResourcesResult
	if err := json.Unmarshal(data, &result); err != nil {
		t.Fatalf("failed to parse ListResourcesResult: %v", err)
	}

	if len(result.Resources) != 2 {
		t.Errorf("expected 2 resources, got %d", len(result.Resources))
	}
}

// TestResourceSubscribe verifies that resources/subscribe works.
func TestResourceSubscribe(t *testing.T) {
	es := NewEmbeddedServer(nil)

	handler := func(ctx context.Context, uri string) (*mcp.ResourceContent, error) {
		return &mcp.ResourceContent{URI: uri, Text: "content"}, nil
	}
	es.RegisterResource("file:///sub", "Sub", "Subscribable", "text/plain", handler)

	params, _ := json.Marshal(map[string]string{"uri": "file:///sub"})
	req := &mcp.JSONRPCRequest{
		JSONRPC: mcp.JSONRPCVersion,
		Method:  "resources/subscribe",
		Params:  params,
		ID:      1,
	}

	resp := es.handler.HandleRequest(nil, req)
	if resp.Error != nil {
		t.Fatalf("resources/subscribe returned error: %s", resp.Error.Message)
	}

	// Verify the response indicates success
	data, _ := json.Marshal(resp.Result)
	var result map[string]interface{}
	if err := json.Unmarshal(data, &result); err != nil {
		t.Fatalf("failed to parse subscribe result: %v", err)
	}
	if subscribed, _ := result["subscribed"].(bool); !subscribed {
		t.Error("expected subscribed=true in response")
	}
}

// TestPromptRegistration verifies that prompts can be registered.
func TestPromptRegistration(t *testing.T) {
	es := NewEmbeddedServer(nil)

	handler := func(ctx context.Context, args map[string]string) (*mcp.GetPromptResult, error) {
		return &mcp.GetPromptResult{
			Description: "Generated prompt",
			Messages: []mcp.PromptMessage{
				{Role: "user", Content: "Hello with arg: " + args["name"]},
			},
		}, nil
	}

	args := []mcp.PromptArgument{
		{Name: "name", Description: "Name to include", Required: true},
	}

	if err := es.RegisterPrompt("greeting", "Greeting prompt", args, handler); err != nil {
		t.Fatalf("RegisterPrompt failed: %v", err)
	}

	if es.PromptCount() != 1 {
		t.Errorf("expected 1 prompt, got %d", es.PromptCount())
	}

	// Duplicate should fail
	if err := es.RegisterPrompt("greeting", "dup", nil, handler); err == nil {
		t.Error("expected error for duplicate prompt registration")
	}
}

// TestPromptGet verifies that prompts/get returns generated content.
func TestPromptGet(t *testing.T) {
	es := NewEmbeddedServer(nil)

	handler := func(ctx context.Context, args map[string]string) (*mcp.GetPromptResult, error) {
		return &mcp.GetPromptResult{
			Description: "A code review prompt",
			Messages: []mcp.PromptMessage{
				{Role: "system", Content: "You are a code reviewer."},
				{Role: "user", Content: "Review this code: " + args["code"]},
			},
		}, nil
	}

	es.RegisterPrompt("code_review", "Code Review", []mcp.PromptArgument{
		{Name: "code", Required: true},
	}, handler)

	params, _ := json.Marshal(map[string]interface{}{
		"name":      "code_review",
		"arguments": map[string]string{"code": "func main() {}"},
	})
	req := &mcp.JSONRPCRequest{
		JSONRPC: mcp.JSONRPCVersion,
		Method:  "prompts/get",
		Params:  params,
		ID:      1,
	}

	resp := es.handler.HandleRequest(nil, req)
	if resp.Error != nil {
		t.Fatalf("prompts/get returned error: %s", resp.Error.Message)
	}

	data, _ := json.Marshal(resp.Result)
	var result mcp.GetPromptResult
	if err := json.Unmarshal(data, &result); err != nil {
		t.Fatalf("failed to parse GetPromptResult: %v", err)
	}

	if len(result.Messages) != 2 {
		t.Fatalf("expected 2 messages, got %d", len(result.Messages))
	}
}

// TestPromptList verifies that prompts/list returns registered prompts.
func TestPromptList(t *testing.T) {
	es := NewEmbeddedServer(nil)

	handler := func(ctx context.Context, args map[string]string) (*mcp.GetPromptResult, error) {
		return &mcp.GetPromptResult{Messages: []mcp.PromptMessage{{Role: "user", Content: "test"}}}, nil
	}

	es.RegisterPrompt("p1", "Prompt 1", nil, handler)
	es.RegisterPrompt("p2", "Prompt 2", nil, handler)

	req := &mcp.JSONRPCRequest{
		JSONRPC: mcp.JSONRPCVersion,
		Method:  "prompts/list",
		ID:      1,
	}

	resp := es.handler.HandleRequest(nil, req)
	if resp.Error != nil {
		t.Fatalf("prompts/list returned error: %s", resp.Error.Message)
	}

	data, _ := json.Marshal(resp.Result)
	var result mcp.ListPromptsResult
	if err := json.Unmarshal(data, &result); err != nil {
		t.Fatalf("failed to parse ListPromptsResult: %v", err)
	}

	if len(result.Prompts) != 2 {
		t.Errorf("expected 2 prompts, got %d", len(result.Prompts))
	}
}

// TestResourceTemplateRegistration verifies resource templates can be registered.
func TestResourceTemplateRegistration(t *testing.T) {
	es := NewEmbeddedServer(nil)

	if err := es.RegisterResourceTemplate("file:///{path}", "File", "File resource", "text/plain"); err != nil {
		t.Fatalf("RegisterResourceTemplate failed: %v", err)
	}

	// List templates
	templates := es.handler.ResourceReg.ListTemplates()
	if len(templates) != 1 {
		t.Errorf("expected 1 template, got %d", len(templates))
	}

	if templates[0].URITemplate != "file:///{path}" {
		t.Errorf("expected template URI 'file:///{path}', got %q", templates[0].URITemplate)
	}
}

// TestNotifyCallback verifies that the notification callback is invoked.
func TestNotifyCallback(t *testing.T) {
	es := NewEmbeddedServer(nil)

	var notifMethod string
	var notifCalled bool
	es.SetNotifyCallback(func(method string, params interface{}) {
		notifMethod = method
		notifCalled = true
	})

	es.NotifyToolsListChanged()

	if !notifCalled {
		t.Error("notification callback was not called")
	}
	if notifMethod != "notifications/tools/list_changed" {
		t.Errorf("expected method 'notifications/tools/list_changed', got %q", notifMethod)
	}
}

// TestElicitationNoCallback verifies that ElicitInput returns an error
// when no callback is wired.
func TestElicitationNoCallback(t *testing.T) {
	es := NewEmbeddedServer(nil)

	_, err := es.ElicitInput("Enter your name", nil)
	if err == nil {
		t.Error("expected error when no elicitation callback is set")
	}
}

// TestElicitationWithCallback verifies that ElicitInput calls the callback.
func TestElicitationWithCallback(t *testing.T) {
	es := NewEmbeddedServer(nil)

	es.SetElicitationCallback(func(params *mcp.ElicitationParams) (*mcp.ElicitationResult, error) {
		return &mcp.ElicitationResult{
			Action:  "accept",
			Content: map[string]interface{}{"name": "Alice"},
		}, nil
	})

	result, err := es.ElicitInput("Enter your name", map[string]interface{}{
		"type": "object",
		"properties": map[string]interface{}{
			"name": map[string]interface{}{"type": "string"},
		},
	})
	if err != nil {
		t.Fatalf("ElicitInput failed: %v", err)
	}

	if result.Action != "accept" {
		t.Errorf("expected action 'accept', got %q", result.Action)
	}

	name, ok := result.Content["name"].(string)
	if !ok || name != "Alice" {
		t.Errorf("expected name 'Alice', got %v", result.Content["name"])
	}
}

// TestExtractResourceResponseText verifies that text extraction works
// for resources/read responses.
func TestExtractResourceResponseText(t *testing.T) {
	resp := &mcp.JSONRPCResponse{
		JSONRPC: mcp.JSONRPCVersion,
		ID:      1,
		Result: mcp.ReadResourceResult{
			Contents: []mcp.ResourceContent{
				{URI: "file:///a", Text: "First resource"},
				{URI: "file:///b", Text: "Second resource"},
			},
		},
	}

	text := extractResourceResponseText(resp)
	if text == "" {
		t.Error("expected non-empty text from resource response")
	}
	// Should contain both texts
	if !contains(text, "First resource") || !contains(text, "Second resource") {
		t.Errorf("expected both resource texts, got %q", text)
	}
}

// TestExtractPromptResponseText verifies text extraction for prompts/get.
func TestExtractPromptResponseText(t *testing.T) {
	resp := &mcp.JSONRPCResponse{
		JSONRPC: mcp.JSONRPCVersion,
		ID:      1,
		Result: mcp.GetPromptResult{
			Messages: []mcp.PromptMessage{
				{Role: "user", Content: "Review this code"},
				{Role: "system", Content: map[string]interface{}{"type": "text", "text": "System instruction"}},
			},
		},
	}

	text := extractPromptResponseText(resp)
	if text == "" {
		t.Error("expected non-empty text from prompt response")
	}
	if !contains(text, "Review this code") {
		t.Errorf("expected prompt text 'Review this code', got %q", text)
	}
	if !contains(text, "System instruction") {
		t.Errorf("expected prompt text 'System instruction', got %q", text)
	}
}

// TestMcpBlockedResourceResult verifies the blocked resource result.
func TestMcpBlockedResourceResult(t *testing.T) {
	resp := mcpBlockedResourceResult(1, "secret detected")
	if resp.Error == nil {
		t.Fatal("expected error in blocked resource result")
	}
	if resp.Error.Code != mcp.ErrorInvalidParams {
		t.Errorf("expected error code %d, got %d", mcp.ErrorInvalidParams, resp.Error.Code)
	}
}

// TestMcpBlockedPromptResult verifies the blocked prompt result.
func TestMcpBlockedPromptResult(t *testing.T) {
	resp := mcpBlockedPromptResult(1, "PII detected")
	if resp.Error == nil {
		t.Fatal("expected error in blocked prompt result")
	}
}

// contains is a simple string contains helper.
func stringContains(s, substr string) bool {
	for i := 0; i <= len(s)-len(substr); i++ {
		if s[i:i+len(substr)] == substr {
			return true
		}
	}
	return false
}

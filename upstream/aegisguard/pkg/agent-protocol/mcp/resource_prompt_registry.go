// SPDX-License-Identifier: Apache-2.0
// =========================================================================
// AegisGate Security
// =========================================================================
//
// MCP Resource and Prompt Registries — MCP Spec 2025-06-18
//
// These registries manage server-side resources (data clients can read via
// resources/read) and prompts (templates clients can invoke via prompts/get).
// Ported from aegisgate-mcp standalone server to close the protocol gap
// in Platform's embedded MCP server.
// =========================================================================

package mcp

import (
	"context"
	"fmt"
	"sync"
)

// ============================================================
// Resource Registry (MCP Spec 2025-06-18)
// ============================================================

// ResourceRegistry manages MCP resources and their handlers.
type ResourceRegistry struct {
	mu        sync.RWMutex
	resources map[string]*registeredResource
	templates []ResourceTemplate
}

type registeredResource struct {
	Resource Resource
	Handler  ResourceHandlerFunc
}

// NewResourceRegistry creates a new resource registry.
func NewResourceRegistry() *ResourceRegistry {
	return &ResourceRegistry{
		resources: make(map[string]*registeredResource),
	}
}

// Register adds a resource with its handler function.
func (r *ResourceRegistry) Register(uri, name, description, mimeType string, handler ResourceHandlerFunc) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if uri == "" {
		return fmt.Errorf("resource URI is required")
	}
	if _, exists := r.resources[uri]; exists {
		return fmt.Errorf("resource already registered: %s", uri)
	}
	if handler == nil {
		return fmt.Errorf("resource handler is required: %s", uri)
	}
	r.resources[uri] = &registeredResource{
		Resource: Resource{URI: uri, Name: name, Description: description, MimeType: mimeType},
		Handler:  handler,
	}
	return nil
}

// List returns all registered resources.
func (r *ResourceRegistry) List() []Resource {
	r.mu.RLock()
	defer r.mu.RUnlock()
	resources := make([]Resource, 0, len(r.resources))
	for _, rr := range r.resources {
		resources = append(resources, rr.Resource)
	}
	return resources
}

// Read reads a resource by URI.
func (r *ResourceRegistry) Read(ctx context.Context, uri string) (*ResourceContent, error) {
	r.mu.RLock()
	rr, ok := r.resources[uri]
	r.mu.RUnlock()
	if !ok {
		return nil, fmt.Errorf("resource not found: %s", uri)
	}
	content, err := rr.Handler(ctx, uri)
	if err != nil {
		return nil, err
	}
	if content == nil {
		return nil, fmt.Errorf("resource handler returned no content: %s", uri)
	}
	return content, nil
}

// Exists reports whether a resource is registered for the given URI.
// Unlike Read, it never invokes the handler — callers that only need to
// validate a URI (e.g. resources/subscribe) must not trigger side effects.
func (r *ResourceRegistry) Exists(uri string) bool {
	r.mu.RLock()
	defer r.mu.RUnlock()
	_, ok := r.resources[uri]
	return ok
}

// Count returns the number of registered resources.
func (r *ResourceRegistry) Count() int {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return len(r.resources)
}

// RegisterTemplate adds a URI template for parameterized resources.
func (r *ResourceRegistry) RegisterTemplate(uriTemplate, name, description, mimeType string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if uriTemplate == "" {
		return fmt.Errorf("uriTemplate is required")
	}
	r.templates = append(r.templates, ResourceTemplate{
		URITemplate: uriTemplate,
		Name:        name,
		Description: description,
		MimeType:    mimeType,
	})
	return nil
}

// ListTemplates returns all registered resource templates.
func (r *ResourceRegistry) ListTemplates() []ResourceTemplate {
	r.mu.RLock()
	defer r.mu.RUnlock()
	templates := make([]ResourceTemplate, len(r.templates))
	copy(templates, r.templates)
	return templates
}

// ============================================================
// Prompt Registry (MCP Spec 2025-06-18)
// ============================================================

// PromptRegistry manages MCP prompts and their handler functions.
type PromptRegistry struct {
	mu      sync.RWMutex
	prompts map[string]*registeredPrompt
}

type registeredPrompt struct {
	Prompt  Prompt
	Handler PromptHandlerFunc
}

// NewPromptRegistry creates a new prompt registry.
func NewPromptRegistry() *PromptRegistry {
	return &PromptRegistry{
		prompts: make(map[string]*registeredPrompt),
	}
}

// Register adds a prompt with its handler function.
func (r *PromptRegistry) Register(name, description string, args []PromptArgument, handler PromptHandlerFunc) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if name == "" {
		return fmt.Errorf("prompt name is required")
	}
	if _, exists := r.prompts[name]; exists {
		return fmt.Errorf("prompt already registered: %s", name)
	}
	if handler == nil {
		return fmt.Errorf("prompt handler is required: %s", name)
	}
	r.prompts[name] = &registeredPrompt{
		Prompt:  Prompt{Name: name, Description: description, Arguments: args},
		Handler: handler,
	}
	return nil
}

// List returns all registered prompts.
func (r *PromptRegistry) List() []Prompt {
	r.mu.RLock()
	defer r.mu.RUnlock()
	prompts := make([]Prompt, 0, len(r.prompts))
	for _, rp := range r.prompts {
		prompts = append(prompts, rp.Prompt)
	}
	return prompts
}

// Get generates a prompt by name with the given arguments.
func (r *PromptRegistry) Get(ctx context.Context, name string, args map[string]string) (*GetPromptResult, error) {
	r.mu.RLock()
	rp, ok := r.prompts[name]
	r.mu.RUnlock()
	if !ok {
		return nil, fmt.Errorf("prompt not found: %s", name)
	}
	return rp.Handler(ctx, args)
}

// Count returns the number of registered prompts.
func (r *PromptRegistry) Count() int {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return len(r.prompts)
}

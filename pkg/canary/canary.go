// SPDX-License-Identifier: Apache-2.0
// =========================================================================
// AegisGate Platform - Canary/Tripwire Token System
// =========================================================================
//
// Canary tokens are realistic fake secrets planted in a customer environment.
// If any canary appears in a tool call argument, tool output, egress payload,
// or AI response, it triggers a near-zero-false-positive alarm — the secret
// was accessed and is being exfiltrated.
//
// The system has three components:
//   1. Generation  — create realistic fake secrets with embedded canary IDs
//   2. Registry    — track planted canaries (ID, type, location, timestamp)
//   3. Detection   — scan content for any registered canary token
//
// Detection is deterministic: either the canary string is present or it isn't.
// There is no ML, no scoring, no ambiguity. A canary match = block + alert.
//
// =========================================================================

package canary

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"sync"
	"time"
)

// CanaryType identifies what kind of fake secret the canary mimics.
type CanaryType string

const (
	CanaryTypeAWSKey       CanaryType = "aws_access_key"
	CanaryTypeAWSSecret    CanaryType = "aws_secret_key"
	CanaryTypeGitHubToken  CanaryType = "github_token"
	CanaryTypeEnvVar       CanaryType = "env_var"
	CanaryTypeKubeconfig   CanaryType = "kubeconfig"
	CanaryTypePrivateKey   CanaryType = "private_key"
	CanaryTypeJWT          CanaryType = "jwt"
	CanaryTypeGenericToken CanaryType = "generic_token"
)

// Canary represents a planted tripwire token.
type Canary struct {
	ID        string     // unique canary identifier (hex)
	Type      CanaryType // what kind of secret it mimics
	Token     string     // the detectable canary string to search for
	FullValue string     // the complete fake secret (for planting)
	Label     string     // human-readable label (e.g., "prod-aws-key")
	Location  string     // where it was planted (e.g., "~/.aws/credentials")
	CreatedAt time.Time  // when the canary was generated
	PlantedAt *time.Time // when it was planted in the environment (nil = not yet planted)
}

// CanaryAlert is raised when a canary token is detected in content.
type CanaryAlert struct {
	CanaryID  string     // which canary was triggered
	Type      CanaryType // what kind of secret
	Source    string     // where the detection occurred (tool name, response, egress)
	Content   string     // redacted snippet showing context (canary token redacted)
	Timestamp time.Time  // when the alert was raised
}

// Registry tracks all planted canaries and provides O(1) detection by token.
type Registry struct {
	mu         sync.RWMutex
	canaries   map[string]*Canary // canary ID -> Canary
	tokenIndex map[string]string  // canary token -> canary ID (for fast detection)
}

// NewRegistry creates an empty canary registry.
func NewRegistry() *Registry {
	return &Registry{
		canaries:   make(map[string]*Canary),
		tokenIndex: make(map[string]string),
	}
}

// Register adds a canary to the registry. The canary's Token field is what
// detection searches for; it must be non-empty and unique.
func (r *Registry) Register(c *Canary) error {
	if c == nil {
		return fmt.Errorf("canary is nil")
	}
	if c.ID == "" {
		return fmt.Errorf("canary ID is empty")
	}
	if c.Token == "" {
		return fmt.Errorf("canary token is empty")
	}

	r.mu.Lock()
	defer r.mu.Unlock()

	if _, exists := r.tokenIndex[c.Token]; exists {
		return fmt.Errorf("canary token already registered (duplicate)")
	}
	r.canaries[c.ID] = c
	r.tokenIndex[c.Token] = c.ID
	return nil
}

// Get retrieves a canary by ID.
func (r *Registry) Get(id string) (*Canary, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	c, ok := r.canaries[id]
	return c, ok
}

// List returns all registered canaries.
func (r *Registry) List() []*Canary {
	r.mu.RLock()
	defer r.mu.RUnlock()
	result := make([]*Canary, 0, len(r.canaries))
	for _, c := range r.canaries {
		result = append(result, c)
	}
	return result
}

// Count returns the number of registered canaries.
func (r *Registry) Count() int {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return len(r.canaries)
}

// Remove deletes a canary from the registry.
func (r *Registry) Remove(id string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	c, ok := r.canaries[id]
	if !ok {
		return false
	}
	delete(r.tokenIndex, c.Token)
	delete(r.canaries, id)
	return true
}

// MarkPlanted records when and where a canary was planted in the environment.
func (r *Registry) MarkPlanted(id string, location string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	c, ok := r.canaries[id]
	if !ok {
		return fmt.Errorf("canary %s not found", id)
	}
	c.PlantedAt = &time.Time{}
	*c.PlantedAt = time.Now()
	c.Location = location
	return nil
}

// generateID creates a random 16-byte hex canary ID.
func generateID() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("failed to generate canary ID: %w", err)
	}
	return hex.EncodeToString(b), nil
}

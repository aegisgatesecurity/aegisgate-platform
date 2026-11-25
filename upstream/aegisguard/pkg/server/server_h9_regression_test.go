// SPDX-License-Identifier: Apache-2.0
package server

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestServerPolicyRules_OptIn (H9 regression) — NewServer must NOT load
// policyengine.CommonRules() by default. CommonRules() default-denies tools
// literally named shell/bash/exec/cmd/rm/unlink/file_delete, which are common
// third-party MCP tool names; loading them implicitly would silently break
// legitimate tooling. Rules load only when config.Policy.EnableCommonRules is
// explicitly true.
func TestServerPolicyRules_OptIn(t *testing.T) {
	config := createTestConfig()

	// Default: no common rules loaded.
	s, err := NewServer(config)
	require.NoError(t, err)
	require.NotNil(t, s)
	assert.Equal(t, 0, s.policyEngine.RuleCount(),
		"H9 REGRESSION: server loaded common rules by default")

	// Opt-in: common rules loaded exactly once.
	config = createTestConfig()
	config.Policy.EnableCommonRules = true
	s2, err := NewServer(config)
	require.NoError(t, err)
	require.NotNil(t, s2)
	assert.Greater(t, s2.policyEngine.RuleCount(), 0,
		"H9 REGRESSION: EnableCommonRules did not load any rules")
}

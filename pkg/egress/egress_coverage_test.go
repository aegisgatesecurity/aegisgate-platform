// SPDX-License-Identifier: Apache-2.0
// Egress residual coverage: RemoveDeny, nil-policy constructor, isAllHex.

package egress

import "testing"

func TestPolicy_RemoveDeny(t *testing.T) {
	p := DefaultPolicy()
	p.AddDeny("Evil.Example.com")
	p.RemoveDeny("evil.example.com") // normalized match
	p.mu.Lock()
	stillDenied := p.denyList["evil.example.com"]
	p.mu.Unlock()
	if stillDenied {
		t.Error("RemoveDeny did not remove the host")
	}
	// Removing a never-added host is a no-op.
	p.RemoveDeny("absent.example")
}

func TestNewEgressChecker_NilPolicy(t *testing.T) {
	e := NewEgressChecker(nil)
	if e.policy == nil {
		t.Fatal("nil policy not defaulted")
	}
	// Default policy must still function.
	res := e.CheckDestination("https://api.openai.com/v1")
	if e.policy == nil || res.Destination == "" {
		t.Error("checker with default policy misbehaving")
	}
}

func TestIsAllHex(t *testing.T) {
	for _, s := range []string{"0", "deadbeef", "0123456789abcdefABCDEF"} {
		if !isAllHex(s) {
			t.Errorf("isAllHex(%q) = false", s)
		}
	}
	for _, s := range []string{"", "xyz", "12g4", "0x10"} {
		if isAllHex(s) {
			t.Errorf("isAllHex(%q) = true", s)
		}
	}
}

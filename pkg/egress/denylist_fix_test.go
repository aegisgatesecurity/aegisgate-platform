package egress

import "testing"

// P0 regression pins (audit 2026-11-29): deny-list suffix semantics and
// the non-HTTP scheme gate.

func TestDenyListBlocksSubdomain(t *testing.T) {
	pol := DefaultPolicy()
	pol.mu.Lock()
	pol.denyList = map[string]bool{"evil.com": true}
	pol.mu.Unlock()
	e := NewEgressChecker(pol)

	res := e.CheckDestination("https://cdn.evil.com/exfil")
	if !res.Blocked {
		t.Fatalf("subdomain cdn.evil.com must be blocked by deny entry evil.com, got allowed")
	}
	res = e.CheckDestination("https://deep.cdn.evil.com/x")
	if !res.Blocked {
		t.Fatalf("multi-level subdomain must be blocked, got allowed")
	}
	// Suffix STRING but not suffix DOMAIN must NOT match.
	res = e.CheckDestination("https://notevil.com/")
	if res.Blocked {
		t.Fatalf("notevil.com must not match deny entry evil.com")
	}
}

func TestSchemeGateBlocksNonHTTP(t *testing.T) {
	e := NewEgressChecker(nil)
	for _, u := range []string{"file:///etc/passwd", "gopher://evil.com/x", "data:text/plain,x", "unix:///var/run/s.sock"} {
		res := e.CheckDestination(u)
		if !res.Blocked {
			t.Errorf("%s must be blocked by the scheme gate", u)
		}
	}
	// HTTP(S) still reaches the normal host checks (allowed here).
	res := e.CheckDestination("https://example.com/")
	if res.Blocked {
		t.Errorf("https to normal host unexpectedly blocked: %s", res.Reason)
	}
}

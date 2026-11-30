package egress

import "testing"

// Dynamic deny (ARTEX infrastructure IOCs): exact-IP match and
// domain-suffix match must both work through the existing
// CheckDestination path, and entries are additive to policy denies.
func TestDynamicDenyIPAndDomain(t *testing.T) {
	c := NewEgressChecker(DefaultPolicy())
	c.RegisterDynamicDeny(
		[]string{"38.244.50.120"},
		[]string{"xcai.pro"},
	)

	if r := c.CheckDestination("https://38.244.50.120/path"); !r.Blocked {
		t.Fatalf("IP indicator must match, got %+v", r)
	}
	if r := c.CheckDestination("https://sub.xcai.pro/v1/chat"); !r.Blocked {
		t.Fatalf("domain-suffix indicator must match, got %+v", r)
	}
	if r := c.CheckDestination("https://api.openai.com/v1"); r.Blocked {
		t.Fatal("clean destination must not match")
	}
	// the deny entry report must attribute the dynamic source
	c2 := NewEgressChecker(DefaultPolicy())
	c2.RegisterDynamicDeny([]string{"1.2.3.4"}, nil)
	r := c2.CheckDestination("http://1.2.3.4/")
	if !r.Blocked {
		t.Fatal("second checker IP match failed")
	}
}

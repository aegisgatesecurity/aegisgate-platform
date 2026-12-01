package behavioral

import (
	"encoding/json"
	"testing"
)

// Coverage 95% stretch: AgentCount and ProfileJSON — the /stats surface.
func TestAgentCountAndProfileJSON(t *testing.T) {
	d, err := New(nil) // default profile
	if err != nil {
		t.Fatal(err)
	}
	if d.AgentCount() != 0 {
		t.Fatalf("fresh detector: %d agents", d.AgentCount())
	}
	raw, err := d.ProfileJSON()
	if err != nil {
		t.Fatalf("ProfileJSON: %v", err)
	}
	var p map[string]interface{}
	if err := json.Unmarshal(raw, &p); err != nil {
		t.Fatalf("ProfileJSON not valid JSON: %v", err)
	}
}

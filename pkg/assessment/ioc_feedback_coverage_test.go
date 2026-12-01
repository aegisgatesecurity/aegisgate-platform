package assessment

import (
	"testing"

	ioc "github.com/aegisgatesecurity/aegisgate-platform/pkg/ioc"
)

// Coverage 95% stretch: gap-corroboration fail-safe branches.
func TestCheckGapCorroborationFailSafes(t *testing.T) {
	// Nil store: corroboration is impossible -> 0.
	fb := NewIOCFeedbackLoop(DefaultIOCFeedbackConfig(), nil)
	if got := fb.checkGapCorroboration(ScenarioResult{ScenarioID: "s1", OWASP: "LLM01"}); got != 0 {
		t.Fatalf("nil store must yield 0, got %d", got)
	}
	// Store-backed loop with a fresh store: no existing IOC -> 0.
	fb2 := NewIOCFeedbackLoop(DefaultIOCFeedbackConfig(), ioc.NewStoreAdapter(newTestIOCStore(t)))
	if got := fb2.checkGapCorroboration(ScenarioResult{ScenarioID: "no-such-gap", OWASP: "LLM02"}); got != 0 {
		t.Fatalf("unknown gap must yield 0, got %d", got)
	}
}

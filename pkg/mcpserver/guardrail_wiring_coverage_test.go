package mcpserver

import "testing"

// Coverage 95% stretch: SetGuardrails wiring paths — the handler-chain
// construction with and without guardrails, and the nil early-return.
func TestSetGuardrailsWiring(t *testing.T) {
	// Both nil: early return, no panic, handler untouched.
	es := NewEmbeddedServer(nil)
	before := es.handler
	es.SetGuardrails(nil, nil, nil)
	if es.handler != before {
		t.Fatal("nil guardrails must not rewire the handler")
	}

	// Guardrails only: chain built, handler set, respCfg defaults.
	es2 := NewEmbeddedServer(nil)
	gm := NewGuardrailMiddleware(GuardrailConfig{}, "test-server")
	es2.SetGuardrails(gm, nil, nil)
	if es2.handler == nil {
		t.Fatal("guardrail wiring must install a handler chain")
	}

	// Full wiring: guardrails + explicit response config.
	es3 := NewEmbeddedServer(nil)
	es3.SetGuardrails(gm, nil, DefaultEmbeddedResponseConfig())
	if es3.handler == nil {
		t.Fatal("full wiring must install a handler chain")
	}
}

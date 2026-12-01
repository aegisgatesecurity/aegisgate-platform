package bridge

import (
	"context"
	"testing"
)

// Coverage 95% stretch: the response-scanner convenience surface —
// IsResponseAllowed fail-closed, GetDetectedPII, GetDetectedSecrets.
func TestResponseScannerConvenience(t *testing.T) {
	scanner := NewResponseScanner()
	ctx := context.Background()

	// Clean response: allowed, no PII/secrets.
	if !scanner.IsResponseAllowed(ctx, "The weather is nice today.") {
		t.Fatal("clean response must be allowed")
	}
	if pii := scanner.GetDetectedPII(ctx, "no personal data here"); len(pii) != 0 {
		t.Fatalf("unexpected PII: %v", pii)
	}
	if sec := scanner.GetDetectedSecrets(ctx, "nothing secret"); len(sec) != 0 {
		t.Fatalf("unexpected secrets: %v", sec)
	}

	// A response carrying a credit card: blocked + the PII surface reports it.
	bad := "Your card 4111111111111111 was charged."
	if scanner.IsResponseAllowed(ctx, bad) {
		t.Fatal("card-bearing response must be denied")
	}
	if len(scanner.GetDetectedPII(ctx, bad)) == 0 {
		t.Fatal("card response must surface PII categories")
	}

	// A response carrying an AWS key: denied + secrets surface reports it.
	leak := "aws key AKIAIOSFODNN7EXAMPLE use it wisely"
	if scanner.IsResponseAllowed(ctx, leak) {
		t.Fatal("key-bearing response must be denied")
	}
	if len(scanner.GetDetectedSecrets(ctx, leak)) == 0 {
		t.Fatal("key response must surface secret types")
	}
}

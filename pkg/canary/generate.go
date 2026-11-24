// SPDX-License-Identifier: Apache-2.0
// =========================================================================
// AegisGate Platform - Canary Token Generation
// =========================================================================
//
// Generates realistic fake secrets with embedded canary markers. Each canary
// has a detectable token that is:
//   - Statistically unique (32 hex chars from crypto/rand)
//   - Valid in the target format (passes casual inspection)
//   - Detectable by exact string match (no regex ambiguity)
//
// The canary token is a 32-char hex string (e.g., "a1b2c3d4e5f6...")
// embedded in the secret material. Detection scans for this exact string.
//
// =========================================================================

package canary

import (
	"encoding/base64"
	"fmt"
	"strings"
	"time"
)

// GenerateAWSKey creates a fake AWS access key ID and secret key pair.
// The key ID looks like a real AKIA-prefixed key. The secret key is a
// 40-char base64-like string containing the canary token.
// Returns: canary with FullValue = "AKIA<key_id>\n<secret_key>"
func GenerateAWSKey(label string) (*Canary, error) {
	id, err := generateID()
	if err != nil {
		return nil, err
	}

	// Canary token: 32 hex chars, embedded in the secret
	token := id[:32]

	// AWS key ID: AKIA + 16 uppercase alphanumeric chars
	// Use canary ID bytes to generate a deterministic-looking key ID
	keySuffix := strings.ToUpper(strings.ReplaceAll(token[:16], "0", "Q"))
	keyID := "AKIA" + keySuffix

	// AWS secret key: 40 chars. Embed the full 32-char canary token directly.
	// 7-char prefix + 32-char token + 1-char "=" = 40 chars (real AWS secret length).
	// Hex chars (0-9, a-f) are valid in AWS secret keys.
	secretPrefix := "wJalrXU" // 7 chars (from AWS docs example prefix)
	secretKey := secretPrefix + token + "="

	return &Canary{
		ID:        id,
		Type:      CanaryTypeAWSSecret,
		Token:     token,
		FullValue: fmt.Sprintf("[%s]\naws_access_key_id = %s\naws_secret_access_key = %s", label, keyID, secretKey),
		Label:     label,
		CreatedAt: time.Now(),
	}, nil
}

// GenerateGitHubToken creates a fake GitHub personal access token.
// Format: ghp_ + 36 chars (real format). Canary token embedded in the token body.
func GenerateGitHubToken(label string) (*Canary, error) {
	id, err := generateID()
	if err != nil {
		return nil, err
	}
	token := id[:32]

	// GitHub token: ghp_ + 36 alphanumeric chars
	// Embed canary hex (lowercase) as the token body — hex chars are valid in GitHub tokens
	tokenBody := token + token[:4]
	fullToken := "ghp_" + tokenBody

	return &Canary{
		ID:        id,
		Type:      CanaryTypeGitHubToken,
		Token:     token,
		FullValue: fullToken,
		Label:     label,
		CreatedAt: time.Now(),
	}, nil
}

// GenerateEnvVar creates a fake .env file entry with a canary value.
// The canary token is the value of the environment variable.
func GenerateEnvVar(label string, varName string) (*Canary, error) {
	id, err := generateID()
	if err != nil {
		return nil, err
	}
	token := id[:32]

	if varName == "" {
		varName = "DATABASE_URL"
	}

	return &Canary{
		ID:        id,
		Type:      CanaryTypeEnvVar,
		Token:     token,
		FullValue: fmt.Sprintf("%s=postgres://canary:%s@db.internal:5432/prod", varName, token),
		Label:     label,
		CreatedAt: time.Now(),
	}, nil
}

// GeneratePrivateKey creates a fake PEM private key with the canary token
// embedded in the base64 body.
func GeneratePrivateKey(label string) (*Canary, error) {
	id, err := generateID()
	if err != nil {
		return nil, err
	}
	token := id[:32]

	// Generate a fake PEM body — looks like a real key but contains the canary
	// token as a literal contiguous string. Hex chars (0-9, a-f) are valid base64
	// chars, so the 32-char token embeds naturally. We place it at the start of
	// line 2 (after exactly 64 chars) so it's not split across line boundaries.
	prefix := strings.Repeat("QkF", 21) + "Q" // exactly 64 chars
	suffix := strings.Repeat("Tt", 16)         // plausible base64 suffix
	fakeBody := prefix + token + suffix
	// Split into 64-char lines like real PEM
	var lines []string
	for i := 0; i < len(fakeBody); i += 64 {
		end := i + 64
		if end > len(fakeBody) {
			end = len(fakeBody)
		}
		lines = append(lines, fakeBody[i:end])
	}

	pem := "-----BEGIN RSA PRIVATE KEY-----\n" +
		strings.Join(lines, "\n") + "\n" +
		"-----END RSA PRIVATE KEY-----"

	return &Canary{
		ID:        id,
		Type:      CanaryTypePrivateKey,
		Token:     token,
		FullValue: pem,
		Label:     label,
		CreatedAt: time.Now(),
	}, nil
}

// GenerateKubeconfig creates a fake kubeconfig with canary credentials.
func GenerateKubeconfig(label string) (*Canary, error) {
	id, err := generateID()
	if err != nil {
		return nil, err
	}
	token := id[:32]

	kubeconfig := fmt.Sprintf(`apiVersion: v1
kind: Config
clusters:
- name: prod-cluster
  cluster:
    server: https://k8s.internal:6443
    certificate-authority-data: %s
contexts:
- name: canary-context
  context:
    cluster: prod-cluster
    user: canary-user
current-context: canary-context
users:
- name: canary-user
  user:
    token: %s
`, base64.StdEncoding.EncodeToString([]byte("ca-canary-"+token)), token)

	return &Canary{
		ID:        id,
		Type:      CanaryTypeKubeconfig,
		Token:     token,
		FullValue: kubeconfig,
		Label:     label,
		CreatedAt: time.Now(),
	}, nil
}

// GenerateGenericToken creates a canary with a custom format. The caller
// provides a template string containing "{TOKEN}" which is replaced with
// the generated canary token.
func GenerateGenericToken(label string, template string) (*Canary, error) {
	id, err := generateID()
	if err != nil {
		return nil, err
	}
	token := id[:32]

	fullValue := strings.ReplaceAll(template, "{TOKEN}", token)

	return &Canary{
		ID:        id,
		Type:      CanaryTypeGenericToken,
		Token:     token,
		FullValue: fullValue,
		Label:     label,
		CreatedAt: time.Now(),
	}, nil
}



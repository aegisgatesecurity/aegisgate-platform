// SPDX-License-Identifier: Apache-2.0
// AegisGate Platform — Posture Assessment Module
// Phase 3: Ed25519-Signed Evidence
//
// signed_report.go wraps an assessment report (PDF or JSON) in an
// Ed25519-signed envelope that provides cryptographic proof of:
//
//   - When the assessment was run (timestamp in the payload)
//   - What the results were (the report bytes are the payload)
//   - Who signed it (the public key is embedded in the envelope)
//   - That the report has not been tampered with (Ed25519 signature)
//
// This creates regulator-acceptable, tamper-evident evidence that can be
// presented in audits, SBIR proposals, and compliance reviews.
//
// The signing key is generated on first use and persisted to disk. The
// public key is embedded in every signed report so verification doesn't
// require a key server — the recipient can verify the signature using
// only the report itself.
//
// Design:
//
//   - Ed25519 is used because it is fast, deterministic, and supported
//     by the Go standard library (crypto/ed25519). No external deps.
//   - The signed envelope is a JSON structure containing the report
//     bytes (base64), the signature (base64), the public key (base64),
//     and metadata (algorithm, timestamp, assessment ID).
//   - Verification is a single function call: VerifySignedReport(envelope).
//   - The key pair is stored in a PEM-like format on disk for persistence.

package assessment

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/aegisgatesecurity/aegisgate-platform/pkg/pqcsign"
)

// =========================================================================
// Signed Report Types
// =========================================================================

// ReportFormat is the format of the signed report payload.
type ReportFormat string

const (
	ReportFormatPDF  ReportFormat = "pdf"
	ReportFormatJSON ReportFormat = "json"
	ReportFormatCSV  ReportFormat = "csv"
)

// SignedAssessmentReport is a tamper-evident, Ed25519-signed assessment report.
// It contains the report bytes, the Ed25519 signature, the public key needed
// to verify the signature, and metadata about the assessment.
//
// The envelope is JSON-serializable for storage and transmission.
type SignedAssessmentReport struct {
	// AssessmentID is the ID of the assessment run.
	AssessmentID string `json:"assessment_id"`

	// Format is the format of the report payload (pdf, json, csv).
	Format ReportFormat `json:"format"`

	// ReportBase64 is the base64-encoded report bytes.
	ReportBase64 string `json:"report"`

	// SignatureBase64 is the base64-encoded Ed25519 signature of the
	// report bytes.
	SignatureBase64 string `json:"signature"`

	// PublicKeyBase64 is the base64-encoded Ed25519 public key.
	PublicKeyBase64 string `json:"public_key"`

	// Algorithm is the signature algorithm used ("Ed25519").
	Algorithm string `json:"algorithm"`

	// SignedAt is when the report was signed.
	SignedAt time.Time `json:"signed_at"`

	// KeyFingerprint is the SHA-256 fingerprint of the public key
	// (first 16 hex chars) for identification.
	KeyFingerprint string `json:"key_fingerprint"`

	// PQCEnvelope is the Phase 2 (PQC surface 2) dual-signature
	// envelope over the report bytes. When present, the legacy
	// Ed25519 fields above stay populated so downlevel verifiers
	// keep verifying during the transition window, and the
	// policy-aware path (VerifyWithPolicy) treats the envelope as
	// authoritative: strict, fail-closed across the whole
	// signature list (classical Ed25519 leg + ML-DSA-65 leg, both
	// keyset-anchored).
	PQCEnvelope *pqcsign.Envelope `json:"pqc_envelope,omitempty"`

	// MLDSAPublicKeyBase64 is the base64 ML-DSA public key of the
	// PQ signing leg (raw encoding, as stored in pqcsign keyset
	// entries). Populated only when the report is dual-signed.
	// It preserves the existing self-contained trust model of the
	// signed report (the verifier can anchor the ML-DSA leg from
	// the envelope itself when no external keyset is supplied).
	MLDSAPublicKeyBase64 string `json:"mldsa_public_key,omitempty"`

	// MLDSAKeyID is the pqcsign keyId of the PQ signing leg.
	MLDSAKeyID string `json:"mldsa_key_id,omitempty"`

	// Metadata is additional key-value metadata.
	Metadata map[string]string `json:"metadata,omitempty"`
}

// SignReportConfig configures the signing process.
type SignReportConfig struct {
	// KeyPath is the path to the Ed25519 private key file. If the file
	// doesn't exist, a new key pair is generated and saved. If empty,
	// an ephemeral key pair is generated (not persisted).
	KeyPath string

	// PQCSignKey is the post-quantum signing key (ML-DSA-65 via the
	// pqcsign ceremony tooling; see LoadOrGenerateMLDSAKey). When
	// set, the report is dual-signed: the legacy Ed25519 fields are
	// populated as before AND a PQCEnvelope carries the Ed25519 +
	// ML-DSA signature list over the report bytes. Phase 2
	// (surface 2).
	PQCSignKey *pqcsign.SignKey

	// Metadata is additional metadata to include in the signed report.
	Metadata map[string]string
}

// =========================================================================
// Key Management
// =========================================================================

// LoadOrGenerateKey loads an Ed25519 private key from disk, or generates
// a new key pair and saves it if the file doesn't exist.
//
// The key is stored as raw 64-byte Ed25519 private key (seed + public key).
// If KeyPath is empty, an ephemeral key is generated and not persisted.
func LoadOrGenerateKey(keyPath string) (ed25519.PrivateKey, ed25519.PublicKey, error) {
	if keyPath == "" {
		pubKey, privKey, err := ed25519.GenerateKey(rand.Reader)
		return privKey, pubKey, err
	}

	// Try to load existing key.
	if data, err := os.ReadFile(keyPath); err == nil { // #nosec G304 -- keyPath from config, not user input
		if len(data) == ed25519.PrivateKeySize {
			privKey := ed25519.PrivateKey(data)
			pubKey := privKey.Public().(ed25519.PublicKey)
			return privKey, pubKey, nil
		}
		// Invalid key file — overwrite with new key.
	}

	// Generate new key.
	pubKey, privKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf("generate Ed25519 key: %w", err)
	}

	// Ensure parent directory exists.
	if dir := filepath.Dir(keyPath); dir != "" {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return nil, nil, fmt.Errorf("create key directory: %w", err)
		}
	}

	// Save private key (0600 permissions — owner read/write only).
	if err := os.WriteFile(keyPath, privKey, 0o600); err != nil {
		return nil, nil, fmt.Errorf("save Ed25519 key: %w", err)
	}

	return privKey, pubKey, nil
}

// KeyFingerprint returns the first 16 hex characters of the SHA-256
// fingerprint of an Ed25519 public key. Used for key identification
// in the signed report.
func KeyFingerprint(pubKey ed25519.PublicKey) string {
	sum := sha256.Sum256(pubKey)
	return fmt.Sprintf("%x", sum[:8])
}

// =========================================================================
// Signing
// =========================================================================

// SignReport signs an assessment report with an Ed25519 key.
//
// The reportBytes can be PDF, JSON, or CSV — the format is specified in
// the config and embedded in the signed envelope for the verifier.
//
// If cfg.KeyPath is set, the key is loaded from or persisted to disk.
// If cfg.KeyPath is empty, an ephemeral key is used.
func SignReport(result *AssessmentResult, reportBytes []byte, format ReportFormat, cfg SignReportConfig) (*SignedAssessmentReport, error) {
	if len(reportBytes) == 0 {
		return nil, errors.New("sign: report bytes are empty")
	}

	privKey, pubKey, err := LoadOrGenerateKey(cfg.KeyPath)
	if err != nil {
		return nil, fmt.Errorf("sign: key setup: %w", err)
	}

	signature := ed25519.Sign(privKey, reportBytes)

	envelope := &SignedAssessmentReport{
		AssessmentID:    result.ID,
		Format:          format,
		ReportBase64:    base64.StdEncoding.EncodeToString(reportBytes),
		SignatureBase64: base64.StdEncoding.EncodeToString(signature),
		PublicKeyBase64: base64.StdEncoding.EncodeToString(pubKey),
		Algorithm:       "Ed25519",
		SignedAt:        time.Now().UTC(),
		KeyFingerprint:  KeyFingerprint(pubKey),
		Metadata:        cfg.Metadata,
	}

	// Phase 2 (PQC surface 2): dual-sign when a PQ key is
	// configured. The legacy fields stay populated so downlevel
	// verifiers keep verifying; the envelope carries the strict
	// Ed25519 + ML-DSA signature list over the report bytes.
	if cfg.PQCSignKey != nil {
		edKey, err := pqcsign.NewSignKey(pqcsign.AlgEd25519, KeyFingerprint(pubKey), privKey)
		if err != nil {
			return nil, fmt.Errorf("sign: Ed25519 envelope leg: %w", err)
		}
		env, err := pqcsign.Sign(reportBytes, envelope.SignedAt, nil, edKey, *cfg.PQCSignKey)
		if err != nil {
			return nil, fmt.Errorf("sign: PQC envelope: %w", err)
		}
		envelope.PQCEnvelope = env
		mldsaPub, err := cfg.PQCSignKey.PublicKeyBytes()
		if err != nil {
			return nil, fmt.Errorf("sign: ML-DSA public key: %w", err)
		}
		envelope.MLDSAPublicKeyBase64 = base64.StdEncoding.EncodeToString(mldsaPub)
		envelope.MLDSAKeyID = cfg.PQCSignKey.KeyID
	}

	return envelope, nil
}

// SignPDFReport generates a PDF report and signs it in one call.
func SignPDFReport(result *AssessmentResult, cfg SignReportConfig) (*SignedAssessmentReport, error) {
	pdfBytes, err := result.ToPDF()
	if err != nil {
		return nil, fmt.Errorf("sign PDF: generate PDF: %w", err)
	}
	return SignReport(result, pdfBytes, ReportFormatPDF, cfg)
}

// SignJSONReport generates a JSON report and signs it in one call.
func SignJSONReport(result *AssessmentResult, cfg SignReportConfig) (*SignedAssessmentReport, error) {
	jsonBytes, err := result.ToJSON()
	if err != nil {
		return nil, fmt.Errorf("sign JSON: generate JSON: %w", err)
	}
	return SignReport(result, jsonBytes, ReportFormatJSON, cfg)
}

// =========================================================================
// PQC dual-sign (Phase 2, surface 2)
// =========================================================================

// classicalIssuanceCutoffISO is the assessment-report classical
// issuance cutoff (G2, issuance-date-keyed). Same rationale and
// date as the evidence surface (see pkg/evidence/pqc.go): Phase 2
// ships verify-first in December 2026, new issuance dual-signs
// immediately, and the cutoff — anchored to the switchover plus
// two quarterly releases (the design doc's "sunset classical
// acceptance ~2 releases later") — is the last date a classical-
// only artifact may have been ISSUED and still verify. 2027-06-30
// matches the design doc's MCP sunset precedent so one customer-
// visible migration date covers the internal surfaces.
const classicalIssuanceCutoffISO = "2027-06-30T23:59:59Z"

// ClassicalIssuanceCutoff returns the assessment-surface classical
// issuance cutoff.
func ClassicalIssuanceCutoff() time.Time {
	t, err := time.Parse(time.RFC3339, classicalIssuanceCutoffISO)
	if err != nil {
		return time.Time{} // fail-closed zero value
	}
	return t
}

// DefaultSunsetPolicy returns the assessment-surface sunset policy
// anchored to ClassicalIssuanceCutoff.
func DefaultSunsetPolicy() *pqcsign.SunsetPolicy {
	return &pqcsign.SunsetPolicy{ClassicalCutoff: ClassicalIssuanceCutoff()}
}

// LoadOrGenerateMLDSAKey loads the persisted ML-DSA signing key
// from disk, or performs an automated first-boot ceremony (pqcsign
// GenerateSignKey) and persists the 32-byte ceremony seed when the
// file does not exist. This extends the existing Ed25519 key flow
// (LoadOrGenerateKey): same directory, same hex-file/0600 pattern,
// same "derive a stable keyId from the key material" rule — no new
// key store.
//
// Persistence format: hex-encoded 32-byte ML-DSA seed (the
// crypto/mldsa seed-reconstruction input), which is the private key
// in minimal recoverable form. Malformed or wrong-length existing
// files are an error — never silently overwritten.
func LoadOrGenerateMLDSAKey(seedPath string) (pqcsign.SignKey, error) {
	if seedPath == "" {
		// Ephemeral ceremony, not persisted (mirrors KeyPath == "").
		return pqcsign.GenerateSignKey(pqcsign.AlgMLDSA65, "")
	}
	if data, err := os.ReadFile(seedPath); err == nil { // #nosec G304 -- config-supplied path, not user input
		seed, err := pqcsign.CeremonySeedFromHex(string(data))
		if err != nil {
			return pqcsign.SignKey{}, fmt.Errorf("malformed ML-DSA seed file %s: %w", seedPath, err)
		}
		return pqcsign.NewSeededSignKey(pqcsign.AlgMLDSA65, seed, "")
	}
	seed, err := pqcsign.NewCeremonySeed()
	if err != nil {
		return pqcsign.SignKey{}, fmt.Errorf("generate ML-DSA ceremony seed: %w", err)
	}
	if dir := filepath.Dir(seedPath); dir != "" {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return pqcsign.SignKey{}, fmt.Errorf("create ML-DSA key directory: %w", err)
		}
	}
	if err := os.WriteFile(seedPath, []byte(seed.Hex), 0o600); err != nil {
		return pqcsign.SignKey{}, fmt.Errorf("save ML-DSA seed: %w", err)
	}
	return pqcsign.NewSeededSignKey(pqcsign.AlgMLDSA65, seed, "")
}

// VerifyWithPolicy is the Phase 2 window verifier for signed
// assessment reports. It accepts BOTH field formats during the
// transition window:
//
//   - PQCEnvelope present: the envelope is authoritative and is
//     verified via pqcsign.Verify — strict, fail-closed across the
//     whole signature list. ks anchors the legs; when ks is nil the
//     embedded-keyset fallback (ML-DSA leg from
//     MLDSAPublicKeyBase64, Ed25519 leg from PublicKeyBase64) is
//     allowed ONLY during the classical transition window (B4,
//     P7: the fallback is issuance-date-gated — a report issued
//     after the classical cutoff must verify against an EXTERNAL,
//     caller-supplied keyset, closing the Lens-class
//     self-asserted-key hole for all post-window artifacts).
//   - PQCEnvelope nil (legacy field artifact): the legacy Ed25519
//     signature is verified exactly as Verify does, then the G2
//     issuance-date-keyed cutoff is applied to SignedAt (zero
//     SignedAt is rejected, fail-closed).
//
// pol == nil falls back to DefaultSunsetPolicy; now is injected
// for testability.
func (s *SignedAssessmentReport) VerifyWithPolicy(ks *pqcsign.KeySet, pol *pqcsign.SunsetPolicy, now time.Time) (*pqcsign.VerifyResult, error) {
	if s == nil {
		return nil, errors.New("verify: nil envelope")
	}
	if pol == nil {
		pol = DefaultSunsetPolicy()
	}
	if s.PQCEnvelope != nil {
		reportBytes, err := s.ReportBytes()
		if err != nil {
			return nil, fmt.Errorf("verify: decode report: %w", err)
		}
		if ks == nil {
			// B4 (P7): embedded-keyset fallback only during the window.
			// The fallback anchors the legs from the envelope's own
			// embedded public keys — self-asserted trust, the same
			// class as the Lens entitlement bug fixed in 2e63f92. A
			// report ISSUED after the classical cutoff must instead
			// verify against a caller-supplied keyset (the platform's
			// served/embedded anchor); SignedAt zero is fail-closed.
			if s.SignedAt.IsZero() || !pol.ClassicalAcceptable(s.SignedAt) {
				return nil, fmt.Errorf("verify: dual-signed report issued %s is past the classical cutoff %s and carries no external keyset — the embedded-key fallback is a window-only trust model; verify with a keyset-anchored caller",
					s.SignedAt.UTC().Format(time.RFC3339), pol.ClassicalCutoff.UTC().Format(time.RFC3339))
			}
			ks, err = s.embeddedKeySet()
			if err != nil {
				return nil, err
			}
		}
		return pqcsign.Verify(s.PQCEnvelope, reportBytes, ks, pol, now)
	}
	if err := s.Verify(); err != nil {
		return nil, err
	}
	if s.SignedAt.IsZero() {
		return nil, errors.New("verify: legacy report has no issuance date (SignedAt zero); cannot evaluate classical cutoff")
	}
	if !pol.ClassicalAcceptable(s.SignedAt) {
		return nil, fmt.Errorf("verify: classical-only report issued %s after classical cutoff %s (PQC signature required)",
			s.SignedAt.UTC().Format(time.RFC3339), pol.ClassicalCutoff.UTC().Format(time.RFC3339))
	}
	return &pqcsign.VerifyResult{ClassicalVerified: true}, nil
}

// embeddedKeySet anchors the dual-sign legs from the envelope's
// embedded public keys (self-contained verification).
func (s *SignedAssessmentReport) embeddedKeySet() (*pqcsign.KeySet, error) {
	mldsaPub, err := base64.StdEncoding.DecodeString(s.MLDSAPublicKeyBase64)
	if err != nil {
		return nil, fmt.Errorf("verify: decode ML-DSA public key: %w", err)
	}
	if len(mldsaPub) == 0 {
		return nil, errors.New("verify: dual-signed report has no embedded ML-DSA public key")
	}
	edPub, err := base64.StdEncoding.DecodeString(s.PublicKeyBase64)
	if err != nil {
		return nil, fmt.Errorf("verify: decode Ed25519 public key: %w", err)
	}
	ks := pqcsign.NewKeySet()
	if err := ks.AddKey(pqcsign.PublicKeyEntry{
		KeyID:     s.MLDSAKeyID,
		Alg:       pqcsign.AlgMLDSA65,
		Key:       mldsaPub,
		CreatedAt: s.SignedAt.UTC(),
	}); err != nil {
		return nil, err
	}
	if err := ks.AddKey(pqcsign.PublicKeyEntry{
		KeyID:     s.KeyFingerprint,
		Alg:       pqcsign.AlgEd25519,
		Key:       edPub,
		CreatedAt: s.SignedAt.UTC(),
	}); err != nil {
		return nil, err
	}
	return ks, nil
}

// =========================================================================
// Verification
// =========================================================================

// Verify validates the Ed25519 signature on a signed assessment report.
// Returns nil if the signature is valid, or an error describing why
// verification failed.
//
// This function only uses the public key embedded in the envelope —
// no external key server or key store is needed. This makes the signed
// report self-contained: anyone with the envelope can verify it.
func (s *SignedAssessmentReport) Verify() error {
	if s == nil {
		return errors.New("verify: nil envelope")
	}

	if s.Algorithm != "Ed25519" {
		return fmt.Errorf("verify: unsupported algorithm %s (expected Ed25519)", s.Algorithm)
	}

	reportBytes, err := base64.StdEncoding.DecodeString(s.ReportBase64)
	if err != nil {
		return fmt.Errorf("verify: decode report: %w", err)
	}

	signature, err := base64.StdEncoding.DecodeString(s.SignatureBase64)
	if err != nil {
		return fmt.Errorf("verify: decode signature: %w", err)
	}

	pubKey, err := base64.StdEncoding.DecodeString(s.PublicKeyBase64)
	if err != nil {
		return fmt.Errorf("verify: decode public key: %w", err)
	}

	if len(pubKey) != ed25519.PublicKeySize {
		return fmt.Errorf("verify: invalid public key size %d (expected %d)",
			len(pubKey), ed25519.PublicKeySize)
	}

	if len(signature) != ed25519.SignatureSize {
		return fmt.Errorf("verify: invalid signature size %d (expected %d)",
			len(signature), ed25519.SignatureSize)
	}

	if !ed25519.Verify(ed25519.PublicKey(pubKey), reportBytes, signature) {
		return errors.New("verify: signature invalid — report has been tampered with or signed with a different key")
	}

	return nil
}

// ReportBytes returns the decoded report bytes from the signed envelope.
func (s *SignedAssessmentReport) ReportBytes() ([]byte, error) {
	return base64.StdEncoding.DecodeString(s.ReportBase64)
}

// ToJSON serializes the signed report envelope to JSON.
func (s *SignedAssessmentReport) ToJSON() ([]byte, error) {
	return json.MarshalIndent(s, "", "  ")
}

// SignedReportFromJSON deserializes a signed report envelope from JSON.
func SignedReportFromJSON(data []byte) (*SignedAssessmentReport, error) {
	var env SignedAssessmentReport
	if err := json.Unmarshal(data, &env); err != nil {
		return nil, fmt.Errorf("deserialize signed report: %w", err)
	}
	return &env, nil
}

// =========================================================================
// Helpers
// =========================================================================

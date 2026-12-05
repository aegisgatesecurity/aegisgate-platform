package audit

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"math/big"
	"testing"
	"time"
)

// Coverage-cycle 95% stretch: pins for the RFC 3161 ASN.1 extraction
// helpers (extractTSTInfo, extractTSACertificate, parseTokenMessageImprint)
// and the community SIEM dispatcher surface.

// TestExtractTSTInfoGarbage: invalid DER and wrong OIDs must fail closed.
func TestExtractTSTInfoErrors(t *testing.T) {
	if _, err := extractTSTInfo([]byte("not der")); err == nil {
		t.Fatal("garbage DER must fail")
	}
	// A ContentInfo with an unexpected contentType (neither TSTInfo nor
	// id-data) must be rejected.
	wrong := contentInfo{ContentType: asn1.ObjectIdentifier{1, 2, 999, 999}}
	der, err := asn1.Marshal(wrong)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := extractTSTInfo(der); err == nil {
		t.Fatal("unexpected contentType must fail")
	}
	// TSTInfo OID with non-TSTInfo content must fail at the inner parse.
	badInner := contentInfo{ContentType: oidTSTInfo}
	der2, _ := asn1.Marshal(badInner)
	if _, err := extractTSTInfo(der2); err == nil {
		t.Fatal("non-TSTInfo content must fail")
	}
}

// TestExtractTSACertificate: raw certificate DER, SET-wrapped DER,
// and garbage — all three paths.
func TestExtractTSACertificate(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "test-tsa"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}

	// Path 1: raw certificate DER parses; CommonName surfaces.
	cert, name := extractTSACertificate([]asn1.RawContent{der})
	if cert == nil || name != "test-tsa" {
		t.Fatalf("raw DER path: cert=%v name=%q", cert, name)
	}

	// Path 2: SEQUENCE-wrapped certificate (the unwrap branch).
	setBytes, err := asn1.Marshal(struct{ Cert asn1.RawContent }{Cert: der})
	if err != nil {
		t.Fatal(err)
	}
	cert2, name2 := extractTSACertificate([]asn1.RawContent{setBytes})
	if cert2 == nil || name2 != "test-tsa" {
		t.Fatalf("SET-wrapped path: cert=%v name=%q", cert2, name2)
	}

	// Path 3: garbage skipped, then a valid cert found.
	_, name3 := extractTSACertificate([]asn1.RawContent{[]byte("garbage"), der})
	if name3 != "test-tsa" {
		t.Fatalf("garbage-then-valid path: name=%q", name3)
	}

	// Path 4: all garbage -> nil.
	if cert4, _ := extractTSACertificate([]asn1.RawContent{[]byte("garbage")}); cert4 != nil {
		t.Fatal("all-garbage must return nil")
	}
}

// TestParseTokenMessageImprintErrors: garbage and wrong content types
// must fail closed.
func TestParseTokenMessageImprintErrors(t *testing.T) {
	if _, err := parseTokenMessageImprint([]byte("garbage")); err == nil {
		t.Fatal("garbage token must fail")
	}
	notSigned := contentInfo{ContentType: asn1.ObjectIdentifier{9, 9, 9}}
	der, _ := asn1.Marshal(notSigned)
	if _, err := parseTokenMessageImprint(der); err == nil {
		t.Fatal("non-SignedData contentType must fail")
	}
	empty := contentInfo{ContentType: oidSignedData}
	der2, _ := asn1.Marshal(empty)
	if _, err := parseTokenMessageImprint(der2); err == nil {
		t.Fatal("SignedData with no encap content must fail")
	}
}

// TestCommunitySIEMDispatcher: Run/Stop/Stats are the community no-op
// surface and must behave as such.
func TestCommunitySIEMDispatcher(t *testing.T) {
	// Zero-value construction: the community dispatcher surface is a
	// plain struct (NewSIEMDispatcher is license-gated; not needed to pin
	// the no-op methods).
	d := &SIEMDispatcher{}
	d.Run(nil)     // no-op, must not panic (ctx ignored)
	d.Stop()       // no-op
	s := d.Stats() // zero-valued
	if s.EventsPolled != 0 || s.EventsForwarded != 0 || s.EventsDropped != 0 || s.Errors != 0 {
		t.Fatalf("community stats must be zero-valued: %+v", s)
	}
}

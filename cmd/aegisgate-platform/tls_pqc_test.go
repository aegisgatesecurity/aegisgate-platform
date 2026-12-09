// SPDX-License-Identifier: Apache-2.0
// PQC Phase B regression guard (per the Phase A inventory report):
// asserts that the production TLS listener helper (createTLSListener —
// the path behind the 8443/8080 surfaces verified live in Phase A)
// negotiates the post-quantum hybrid X25519MLKEM768 key exchange with the
// platform's default TLS config, and that the documented min_version: "1.2"
// escape hatch still serves legacy TLS 1.2 clients.

package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/aegisgatesecurity/aegisgate-platform/pkg/platformconfig"
	"github.com/aegisgatesecurity/aegisgate-platform/pkg/profiles"
)

// writeTestCerts generates a throwaway ECDSA P-256 self-signed server
// cert/key pair in PEM form at <dir>/server.crt and <dir>/server.key.
func writeTestCerts(t *testing.T, dir string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "pqc-test.local"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"pqc-test.local", "localhost"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	if err := os.WriteFile(filepath.Join(dir, "server.crt"), certPEM, 0o600); err != nil {
		t.Fatalf("write cert: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "server.key"), keyPEM, 0o600); err != nil {
		t.Fatalf("write key: %v", err)
	}
}

// probeTLSListener handshakes against the production listener with the
// given client config and returns the negotiated version and KEX group.
func probeTLSListener(t *testing.T, ln net.Listener, clientCfg *tls.Config) (uint16, tls.CurveID) {
	t.Helper()
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			if tlsConn, ok := conn.(*tls.Conn); ok {
				_ = tlsConn.Handshake()
			}
			_ = conn.Close()
		}
	}()
	conn, err := tls.Dial("tcp", ln.Addr().String(), clientCfg)
	if err != nil {
		t.Fatalf("TLS handshake against production listener failed: %v", err)
	}
	defer conn.Close()
	cs := conn.ConnectionState()
	return cs.Version, cs.CurveID
}

// PQC-1: default production config (platformconfig default min_version is
// now "1.3") spins a listener that negotiates X25519MLKEM768 with an
// MLKEM768-only TLS 1.3 client.
func TestCreateTLSListenerNegotiatesX25519MLKEM768ByDefault(t *testing.T) {
	if got := platformconfig.DefaultConfig().TLS.MinVersion; got != "1.3" {
		t.Fatalf("platformconfig default TLS min_version = %q, want \"1.3\"", got)
	}

	dir := t.TempDir()
	writeTestCerts(t, dir)

	ln, err := createTLSListener("127.0.0.1:0", &platformconfig.TLSConfig{
		Enabled:    true,
		CertDir:    dir,
		MinVersion: platformconfig.DefaultConfig().TLS.MinVersion, // production default knob
	}, nil)
	if err != nil {
		t.Fatalf("createTLSListener: %v", err)
	}
	defer ln.Close()

	version, group := probeTLSListener(t, ln, &tls.Config{
		// Phase A probe pattern: offer ONLY the hybrid group.
		CurvePreferences:   []tls.CurveID{tls.X25519MLKEM768},
		MinVersion:         tls.VersionTLS13,
		MaxVersion:         tls.VersionTLS13,
		InsecureSkipVerify: true, //nolint:gosec // test-only, throwaway self-signed cert
	})
	if version != tls.VersionTLS13 {
		t.Fatalf("negotiated version = %#x, want TLS 1.3", version)
	}
	if group != tls.X25519MLKEM768 {
		t.Fatalf("negotiated group = %v, want X25519MLKEM768 (post-quantum hybrid)", group)
	}
}

// Interop: the min_version: "1.2" escape hatch still serves legacy TLS 1.2
// clients (documented product tradeoff — the knob is kept, not removed).
func TestCreateTLSListenerEscapeHatchServesTLS12(t *testing.T) {
	dir := t.TempDir()
	writeTestCerts(t, dir)

	ln, err := createTLSListener("127.0.0.1:0", &platformconfig.TLSConfig{
		Enabled:    true,
		CertDir:    dir,
		MinVersion: "1.2", // explicit legacy opt-in
	}, nil)
	if err != nil {
		t.Fatalf("createTLSListener: %v", err)
	}
	defer ln.Close()

	version, _ := probeTLSListener(t, ln, &tls.Config{
		MinVersion:         tls.VersionTLS12,
		MaxVersion:         tls.VersionTLS12, // legacy client: cannot do TLS 1.3
		InsecureSkipVerify: true,             //nolint:gosec // test-only, throwaway self-signed cert
	})
	if version != tls.VersionTLS12 {
		t.Fatalf("escape hatch negotiated %#x, want TLS 1.2 for legacy client", version)
	}
}

// Profiles: quickstart and small-team must ship min_version 1.3 (PQC Phase B).
func TestProfilesShipTLS13ByDefault(t *testing.T) {
	for _, id := range []string{"quickstart", "small-team", "production"} {
		cfg, err := profiles.ConfigFor(id)
		if err != nil {
			t.Fatalf("apply profile %s: %v", id, err)
		}
		if cfg.TLS.MinVersion != "1.3" {
			t.Errorf("profile %s TLS.MinVersion = %q, want \"1.3\"", id, cfg.TLS.MinVersion)
		}
	}
}

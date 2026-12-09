// SPDX-License-Identifier: Apache-2.0
// PQC Phase B regression guard for the gRPC ServeTLS path (per the Phase A
// inventory residual R3): the production gRPC TLS listener must default to
// TLS 1.3 and negotiate the post-quantum hybrid X25519MLKEM768 key exchange
// with an MLKEM768-only client; the min_version "1.2" escape hatch must still
// serve legacy TLS 1.2 clients; unsupported knob values must fail fast.

package grpc

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"log/slog"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// writePQCTestCerts generates a throwaway ECDSA P-256 self-signed server
// cert/key pair in PEM form at <dir>/server.crt and <dir>/server.key.
func writePQCTestCerts(t *testing.T, dir string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "grpc-pqc-test.local"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"grpc-pqc-test.local", "localhost"},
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

// freeLoopbackPort grabs an OS-assigned free loopback port (listen :0, read
// the address, close). The production ServeTLSWithOptions binds the address
// itself, so the test picks a free port up front.
func freeLoopbackPort(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("reserve port: %v", err)
	}
	defer ln.Close()
	return ln.Addr().String()
}

// probeServeTLSWithOptions runs the production ServeTLSWithOptions listener
// with the given knob on a free loopback port, handshakes with the given
// client config, and returns the negotiated protocol version and KEX group.
func probeServeTLSWithOptions(t *testing.T, minVersion string, clientCfg *tls.Config) (uint16, tls.CurveID) {
	t.Helper()

	dir := t.TempDir()
	writePQCTestCerts(t, dir)
	addr := freeLoopbackPort(t)

	// A bare grpc.Server is fine — the probe stops at the TLS handshake on
	// the wrapped listener and never reaches the gRPC layer.
	server, err := NewGRPCServer(Dependencies{}, slog.New(slog.NewTextHandler(os.Stderr, nil)))
	if err != nil {
		t.Fatalf("NewGRPCServer: %v", err)
	}
	errCh := make(chan error, 1)
	go func() {
		errCh <- ServeTLSWithOptions(server, addr, filepath.Join(dir, "server.crt"), filepath.Join(dir, "server.key"), minVersion)
	}()

	var conn *tls.Conn
	deadline := time.Now().Add(5 * time.Second)
	for {
		select {
		case err := <-errCh:
			t.Fatalf("ServeTLSWithOptions exited early: %v", err)
		default:
		}
		c, derr := tls.Dial("tcp", addr, clientCfg)
		if derr == nil {
			conn = c
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("TLS handshake against production gRPC listener failed: %v", derr)
		}
		time.Sleep(50 * time.Millisecond)
	}
	defer conn.Close()
	cs := conn.ConnectionState()
	return cs.Version, cs.CurveID
}

// PQC-1 (residual R3): the default gRPC TLS listener (min_version unset)
// negotiates X25519MLKEM768 with an MLKEM768-only TLS 1.3 client.
func TestServeTLSNegotiatesX25519MLKEM768ByDefault(t *testing.T) {
	version, group := probeServeTLSWithOptions(t, "", &tls.Config{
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

// Interop: the min_version "1.2" escape hatch still serves legacy TLS 1.2
// clients (documented product tradeoff — the knob is kept, not removed).
func TestServeTLSEscapeHatchServesTLS12(t *testing.T) {
	version, _ := probeServeTLSWithOptions(t, "1.2", &tls.Config{
		MinVersion:         tls.VersionTLS12,
		MaxVersion:         tls.VersionTLS12, // legacy client: cannot do TLS 1.3
		InsecureSkipVerify: true,             //nolint:gosec // test-only, throwaway self-signed cert
	})
	if version != tls.VersionTLS12 {
		t.Fatalf("escape hatch negotiated %#x, want TLS 1.2 for legacy client", version)
	}
}

// No silent downgrades: unsupported knob values fail fast instead of
// silently falling back to some default.
func TestServeTLSRejectsUnknownMinVersion(t *testing.T) {
	server, err := NewGRPCServer(Dependencies{}, slog.New(slog.NewTextHandler(os.Stderr, nil)))
	if err != nil {
		t.Fatalf("NewGRPCServer: %v", err)
	}
	dir := t.TempDir()
	writePQCTestCerts(t, dir)
	if err := ServeTLSWithOptions(server, "127.0.0.1:0", filepath.Join(dir, "server.crt"), filepath.Join(dir, "server.key"), "1.0"); err == nil {
		t.Fatalf("ServeTLSWithOptions accepted unsupported min_version \"1.0\"")
	}
}

// Knob resolution: "" and "1.3" → TLS 1.3 default; "1.2" → explicit legacy
// opt-in; anything else → error.
func TestResolveGRPCMinVersion(t *testing.T) {
	for _, tc := range []struct {
		knob string
		want uint16
	}{
		{"", tls.VersionTLS13},
		{"1.3", tls.VersionTLS13},
		{"1.2", tls.VersionTLS12},
	} {
		got, err := resolveGRPCMinVersion(tc.knob)
		if err != nil || got != tc.want {
			t.Errorf("resolveGRPCMinVersion(%q) = %#x, %v; want %#x, nil", tc.knob, got, err, tc.want)
		}
	}
	if _, err := resolveGRPCMinVersion("tls10"); err == nil {
		t.Errorf("resolveGRPCMinVersion(\"tls10\") = nil error, want error")
	}
}

// SPDX-License-Identifier: Apache-2.0
// =========================================================================
// Scanner Package — PQC Phase C TLS floor tests (AegisGuard MCP client leg)
// =========================================================================
// Default minimum TLS version for the outbound MCP TLS leg is TLS 1.3 so the
// hybrid X25519MLKEM768 key exchange negotiates by default. TLS 1.2 is
// reachable only via the explicit TLSMinVersion "1.2" escape hatch.
// =========================================================================

package scanner

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"strings"
	"testing"
	"time"
)

// genMCPTLSCert generates a self-signed server certificate for the local
// test listener. The client sets TLSInsecureSkipVerify, so the cert only
// needs to be structurally valid for the handshake, not trusted.
func genMCPTLSCert(t *testing.T) tls.Certificate {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa keygen: %v", err)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		t.Fatalf("serial: %v", err)
	}
	template := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "localhost"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"localhost"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	certDER, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatalf("X509KeyPair: %v", err)
	}
	return pair
}

// startMCTLSListener starts a TLS listener with the given min/max versions
// that accepts connections and immediately holds them open.
func startMCTLSListener(t *testing.T, minVer, maxVer uint16) (addr string, stop func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	tlsLn := tls.NewListener(ln, &tls.Config{
		Certificates: []tls.Certificate{genMCPTLSCert(t)},
		MinVersion:   minVer,
		MaxVersion:   maxVer,
	})
	go func() {
		for {
			conn, err := tlsLn.Accept()
			if err != nil {
				return
			}
			// Hold the conn open; dialMCP success is all we assert.
			go func(c net.Conn) {
				_ = c.SetReadDeadline(time.Now().Add(10 * time.Second))
				buf := make([]byte, 64)
				_, _ = c.Read(buf)
				_ = c.Close()
			}(conn)
		}
	}()
	return tlsLn.Addr().String(), func() { _ = tlsLn.Close() }
}

// TestResolveTLSMinVersion pins the knob mapping: unset and "1.3" resolve to
// the TLS 1.3 floor, "1.2" is the documented legacy escape hatch, and any
// other value fails fast (no silent downgrades or upgrades).
func TestResolveTLSMinVersion(t *testing.T) {
	tests := []struct {
		in      string
		want    uint16
		wantErr bool
	}{
		{"", tls.VersionTLS13, false},
		{"1.3", tls.VersionTLS13, false},
		{"1.2", tls.VersionTLS12, false},
		{"1.1", 0, true},
		{"tls13", 0, true},
		{"TLS1.2", 0, true},
	}
	for _, tc := range tests {
		got, err := resolveTLSMinVersion(tc.in)
		if tc.wantErr {
			if err == nil {
				t.Errorf("resolveTLSMinVersion(%q): expected error, got %d", tc.in, got)
			}
			continue
		}
		if err != nil {
			t.Errorf("resolveTLSMinVersion(%q): unexpected error: %v", tc.in, err)
			continue
		}
		if got != tc.want {
			t.Errorf("resolveTLSMinVersion(%q) = %d, want %d", tc.in, got, tc.want)
		}
	}
}

// TestDialMCP_RejectsTLS12OnlyServerByDefault is the decisive negative: with
// the default (unset) TLSMinVersion the client floor is TLS 1.3, so a TLS
// 1.2-only upstream handshake must FAIL — and the failure must be version
// negotiation, not certificate verification.
func TestDialMCP_RejectsTLS12OnlyServerByDefault(t *testing.T) {
	addr, stop := startMCTLSListener(t, tls.VersionTLS12, tls.VersionTLS12) // 1.2-ONLY
	defer stop()
	s := NewAegisGuardMCPScanner(&AegisGuardMCPConfig{
		Address:               addr,
		UseTLS:                true,
		TLSInsecureSkipVerify: true,
		Timeout:               5 * time.Second,
	})
	conn, err := s.dialMCP()
	if err == nil {
		if conn != nil {
			_ = conn.Close()
		}
		t.Fatal("default TLS 1.3 floor accepted a TLS 1.2-only MCP upstream — floor regressed")
	}
	low := strings.ToLower(err.Error())
	if strings.Contains(low, "certificate") || strings.Contains(low, "x509") {
		t.Fatalf("handshake failed on certificates, not on the version floor — inconclusive: %v", err)
	}
}

// TestDialMCP_TLS12EscapeHatchSucceeds proves the config-gated escape hatch:
// the same TLS 1.2-only upstream connects when TLSMinVersion is "1.2".
func TestDialMCP_TLS12EscapeHatchSucceeds(t *testing.T) {
	addr, stop := startMCTLSListener(t, tls.VersionTLS12, tls.VersionTLS12)
	defer stop()
	s := NewAegisGuardMCPScanner(&AegisGuardMCPConfig{
		Address:               addr,
		UseTLS:                true,
		TLSInsecureSkipVerify: true,
		TLSMinVersion:         "1.2", // documented legacy escape hatch
		Timeout:               5 * time.Second,
	})
	conn, err := s.dialMCP()
	if err != nil {
		t.Fatalf("TLS 1.2 escape hatch dial failed: %v", err)
	}
	_ = conn.Close()
}

// TestDialMCP_TLS13DefaultSucceeds proves the default floor interoperates
// with a TLS 1.3-capable upstream.
func TestDialMCP_TLS13DefaultSucceeds(t *testing.T) {
	addr, stop := startMCTLSListener(t, tls.VersionTLS12, tls.VersionTLS13) // negotiates 1.3
	defer stop()
	s := NewAegisGuardMCPScanner(&AegisGuardMCPConfig{
		Address:               addr,
		UseTLS:                true,
		TLSInsecureSkipVerify: true,
		Timeout:               5 * time.Second,
	})
	conn, err := s.dialMCP()
	if err != nil {
		t.Fatalf("default (TLS 1.3 floor) dial failed: %v", err)
	}
	_ = conn.Close()
}

// TestDialMCP_RejectsInvalidTLSMinVersion asserts dialMCP fails fast on an
// invalid knob value before any network attempt.
func TestDialMCP_RejectsInvalidTLSMinVersion(t *testing.T) {
	s := NewAegisGuardMCPScanner(&AegisGuardMCPConfig{
		Address:               "127.0.0.1:1", // nothing listening — must not be reached
		UseTLS:                true,
		TLSInsecureSkipVerify: true,
		TLSMinVersion:         "1.1",
	})
	_, err := s.dialMCP()
	if err == nil {
		t.Fatal("dialMCP with invalid TLSMinVersion: expected error, got nil")
	}
	if !strings.Contains(err.Error(), "unsupported TLS min_version") {
		t.Errorf("dialMCP error should name the bad knob, got: %v", err)
	}
}

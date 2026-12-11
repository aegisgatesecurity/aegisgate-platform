// SPDX-License-Identifier: Apache-2.0
//go:build !race

// =========================================================================
// Email Package — PQC Phase C TLS floor handshake tests
// =========================================================================
// Decisive version-floor proof against a TLS 1.2-ONLY SMTPS listener:
// the default client (TLS 1.3 floor) must fail the handshake, while the
// explicit TLSMinVersion "1.2" escape hatch must complete the full SMTP
// dialogue over the same listener.
// =========================================================================

package email

import (
	"bufio"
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

// startTLS12OnlySMTPServer starts a minimal SMTPS listener that negotiates
// TLS 1.2 only (Min=Max=TLS1.2) using the package's self-signed test cert.
// It speaks just enough SMTP for send() to complete.
func startTLS12OnlySMTPServer(t *testing.T) (addr string, pool *x509.CertPool, stop func()) {
	t.Helper()
	cert, pool := genCACapableCert(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	tlsLn := tls.NewListener(ln, &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS12,
		MaxVersion:   tls.VersionTLS12, // 1.2-ONLY: rejects any TLS 1.3 client
	})
	go func() {
		for {
			conn, err := tlsLn.Accept()
			if err != nil {
				return
			}
			go handleMinimalSMTP(conn)
		}
	}()
	_, port, _ := net.SplitHostPort(tlsLn.Addr().String())
	return "127.0.0.1:" + port, pool, func() { _ = tlsLn.Close() }
}

// genCACapableCert returns a self-signed certificate whose key usages allow
// it to act as its own authority, so a client with it in RootCAs can verify
// it (unlike generateSelfSignedCert, which lacks KeyUsageCertSign).
func genCACapableCert(t *testing.T) (tls.Certificate, *x509.CertPool) {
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
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "localhost"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IsCA:                  true,
		BasicConstraintsValid: true,
		DNSNames:              []string{"localhost"},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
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
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(certPEM)
	return pair, pool
}

// handleMinimalSMTP speaks the minimal SMTP server side needed by send():
// greeting, 250s, 354 for DATA, final 250, 221 for QUIT.
func handleMinimalSMTP(conn net.Conn) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	c := bufio.NewReader(conn)
	_, _ = conn.Write([]byte("220 tls12only.test ESMTP\r\n"))
	inData := false
	for {
		line, err := c.ReadString('\n')
		if err != nil {
			return
		}
		verb := strings.ToUpper(strings.TrimSpace(line))
		switch {
		case inData:
			if strings.HasPrefix(verb, ".") {
				inData = false
				_, _ = conn.Write([]byte("250 OK queued\r\n"))
			}
		case strings.HasPrefix(verb, "DATA"):
			inData = true
			_, _ = conn.Write([]byte("354 go ahead\r\n"))
		case strings.HasPrefix(verb, "QUIT"):
			_, _ = conn.Write([]byte("221 bye\r\n"))
			return
		default:
			_, _ = conn.Write([]byte("250 OK\r\n"))
		}
	}
}

// TestSend_ImplicitTLS_RejectsTLS12OnlyServerByDefault is the decisive
// negative: with the default (unset) TLSMinVersion the client floor is
// TLS 1.3, so a TLS 1.2-only server handshake must FAIL — and the failure
// must be version negotiation, not certificate verification.
func TestSend_ImplicitTLS_RejectsTLS12OnlyServerByDefault(t *testing.T) {
	addr, _, stop := startTLS12OnlySMTPServer(t)
	defer stop()
	host, port, _ := net.SplitHostPort(addr)
	cfg := Config{
		Host:   host,
		Port:   mustAtoi(t, port),
		From:   "noreply@test.com",
		UseTLS: false, // implicit-TLS leg carries the floor
	}
	c := NewEmailClient(cfg)
	err := c.send("dest@test.com", []byte("test body"))
	if err == nil {
		t.Fatal("default TLS 1.3 floor accepted a TLS 1.2-only server — floor regressed")
	}
	low := strings.ToLower(err.Error())
	if strings.Contains(low, "certificate") || strings.Contains(low, "x509") {
		t.Fatalf("handshake failed on certificates, not on the version floor — inconclusive: %v", err)
	}
	if !strings.Contains(low, "protocol version") {
		t.Logf("note: handshake failure text: %v", err)
	}
}

// TestSend_ImplicitTLS_TLS12EscapeHatchSucceeds proves the config-gated
// escape hatch: the same TLS 1.2-only server completes the FULL SMTP
// dialogue when TLSMinVersion is explicitly "1.2".
func TestSend_ImplicitTLS_TLS12EscapeHatchSucceeds(t *testing.T) {
	addr, pool, stop := startTLS12OnlySMTPServer(t)
	defer stop()
	host, port, _ := net.SplitHostPort(addr)
	cfg := Config{
		Host:          host,
		Port:          mustAtoi(t, port),
		From:          "noreply@test.com",
		UseTLS:        false,
		TLSMinVersion: "1.2", // documented legacy escape hatch
		TLSConfig:     &tls.Config{RootCAs: pool, ServerName: "localhost"},
	}
	c := NewEmailClient(cfg)
	if err := c.send("dest@test.com", []byte("test body")); err != nil {
		t.Fatalf("TLS 1.2 escape hatch send failed: %v", err)
	}
}

// TestSend_ImplicitTLS_TLS13DefaultSucceeds proves the default floor still
// interoperates with a normal TLS 1.3-capable server.
func TestSend_ImplicitTLS_TLS13DefaultSucceeds(t *testing.T) {
	cert, pool := genCACapableCert(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	tlsLn := tls.NewListener(ln, &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS12,
		// no MaxVersion pin: server negotiates TLS 1.3 with the default client
	})
	go func() {
		for {
			conn, err := tlsLn.Accept()
			if err != nil {
				return
			}
			go handleMinimalSMTP(conn)
		}
	}()
	_, port, _ := net.SplitHostPort(tlsLn.Addr().String())
	cfg := Config{
		Host:      "localhost",
		Port:      mustAtoi(t, port),
		From:      "noreply@test.com",
		UseTLS:    false,
		TLSConfig: &tls.Config{RootCAs: pool, ServerName: "localhost"},
	}
	c := NewEmailClient(cfg)
	if err := c.send("dest@test.com", []byte("test body")); err != nil {
		t.Fatalf("default (TLS 1.3 floor) send failed: %v", err)
	}
}

func mustAtoi(t *testing.T, s string) int {
	t.Helper()
	n := 0
	for _, ch := range s {
		if ch < '0' || ch > '9' {
			t.Fatalf("bad port %q", s)
		}
		n = n*10 + int(ch-'0')
	}
	return n
}

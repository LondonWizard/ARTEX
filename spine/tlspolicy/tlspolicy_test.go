package tlspolicy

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
	"strings"
	"testing"
	"time"
)

// testPKI builds a private CA and a leaf certificate for CN=appliance.example with
// a single DNS SAN and NO IP SAN — exactly the shape that breaks when the handshake
// runs against an IP instead of the name.
type testPKI struct {
	caPEM      []byte
	serverCert tls.Certificate
}

func newTestPKI(t *testing.T) testPKI {
	t.Helper()

	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "ARTEX Spine Test CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}

	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "appliance.example"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"appliance.example"}, // DNS SAN only, no IPAddresses
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}

	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})

	keyDER, err := x509.MarshalECPrivateKey(leafKey)
	if err != nil {
		t.Fatal(err)
	}
	leafCertPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER})
	leafKeyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	srvCert, err := tls.X509KeyPair(leafCertPEM, leafKeyPEM)
	if err != nil {
		t.Fatal(err)
	}
	return testPKI{caPEM: caPEM, serverCert: srvCert}
}

// serve starts a TLS listener on 127.0.0.1 and returns its address. It accepts one
// connection, completes the handshake, and closes.
func (p testPKI) serve(t *testing.T) string {
	t.Helper()
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{p.serverCert},
		MinVersion:   tls.VersionTLS12,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			if tc, ok := c.(*tls.Conn); ok {
				_ = tc.Handshake()
			}
			c.Close()
		}
	}()
	return ln.Addr().String()
}

// dial dials addr with the given policy and serverName, returning the handshake
// error (nil on success) and the SkipMarker.
func dial(t *testing.T, addr string, pol Policy, serverName string) (error, SkipMarker) {
	t.Helper()
	cfg, marker, err := pol.Config(serverName)
	if err != nil {
		t.Fatalf("Config: %v", err)
	}
	d := &net.Dialer{Timeout: 5 * time.Second}
	conn, err := tls.DialWithDialer(d, "tcp", addr, cfg)
	if err == nil {
		conn.Close()
	}
	return err, marker
}

// TestD2_NameCarriesThrough is the D2 acceptance test: a cert with DNS:appliance.example
// and no IP SAN. Dialling the IP address 127.0.0.1 but with ServerName set to the NAME
// verifies successfully; using the literal ADDRESS as the name fails with the IP-SAN error.
// Verification is on in both cases (CA pinned so trust is not the variable).
func TestD2_NameCarriesThrough(t *testing.T) {
	pki := newTestPKI(t)
	addr := pki.serve(t)
	host, _, _ := net.SplitHostPort(addr) // "127.0.0.1"

	pinned := Policy{Mode: Pinned, CAPEM: pki.caPEM}

	// By name: socket opens to 127.0.0.1, but ServerName is the covered name.
	if err, _ := dial(t, addr, pinned, "appliance.example"); err != nil {
		t.Fatalf("connect by name must succeed with verification on, got: %v", err)
	}

	// By address: ServerName is the literal IP, which the cert does not cover.
	err, _ := dial(t, addr, pinned, host)
	if err == nil {
		t.Fatal("connect by address must fail (cert has no IP SAN), but succeeded")
	}
	if !strings.Contains(err.Error(), "IP SAN") {
		t.Fatalf("expected the IP-SAN verification error, got: %v", err)
	}
}

// TestD3_Strict: strict mode against a private CA (not in the system store) must
// produce a verification error.
func TestD3_Strict(t *testing.T) {
	pki := newTestPKI(t)
	addr := pki.serve(t)
	err, marker := dial(t, addr, Policy{Mode: Strict}, "appliance.example")
	if err == nil {
		t.Fatal("strict against a private CA must fail verification")
	}
	if marker.Active {
		t.Fatal("strict must not produce a skip marker")
	}
}

// TestD3_Pinned: pinned mode with the right bundle must succeed.
func TestD3_Pinned(t *testing.T) {
	pki := newTestPKI(t)
	addr := pki.serve(t)
	err, marker := dial(t, addr, Policy{Mode: Pinned, CAPEM: pki.caPEM}, "appliance.example")
	if err != nil {
		t.Fatalf("pinned with the right bundle must succeed, got: %v", err)
	}
	if marker.Active {
		t.Fatal("pinned must not produce a skip marker")
	}
}

// TestD3_Skip: skip mode connects without verification AND produces a loud marker
// that a finding must carry.
func TestD3_Skip(t *testing.T) {
	pki := newTestPKI(t)
	addr := pki.serve(t)
	err, marker := dial(t, addr, Policy{Mode: Skip}, "appliance.example")
	if err != nil {
		t.Fatalf("skip must connect without verification, got: %v", err)
	}
	if !marker.Active {
		t.Fatal("skip must produce an active SkipMarker (the loud annotation)")
	}
	if marker.Reason != "tls_verification_skipped" || marker.ServerName != "appliance.example" {
		t.Fatalf("skip marker not populated: %+v", marker)
	}
}

func TestD3_ParseModeAndErrors(t *testing.T) {
	if m, _ := ParseMode(""); m != Strict {
		t.Fatalf("empty must default to strict, got %q", m)
	}
	if _, err := ParseMode("bogus"); err == nil {
		t.Fatal("unknown mode must error")
	}
	if _, _, err := (Policy{Mode: Pinned}).Config("x"); err == nil {
		t.Fatal("pinned without a bundle must error")
	}
}

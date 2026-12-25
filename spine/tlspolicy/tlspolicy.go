// Package tlspolicy implements D2 (carry the requested name through to the TLS
// handshake) and D3 (a per-target TLS policy of strict | pinned | skip).
//
// D2, the defect: route_discovery resolved a hostname to an address and discarded
// the name, so the dial had no ServerName and both SNI and certificate verification
// ran against the address. A certificate with a DNS SAN and no IP SAN then fails
// with "cannot validate certificate for <ip> because it doesn't contain any IP
// SANs". The name is what the certificate covers; the address is merely where the
// packet goes. We keep the name and set it as ServerName even when dialling an IP.
//
// D3, the policy:
//
//	strict  normal verification against the system trust store. Default.
//	pinned  verification against a supplied CA bundle instead of the system store.
//	skip    no verification — and LOUD: a target that presents an unverifiable
//	        certificate is itself a reportable observation, so Config() returns a
//	        SkipMarker that a finding produced under skip must carry. A silent skip
//	        turns a security observation into a blind spot.
package tlspolicy

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"os"
)

// Mode is the verification mode for one target.
type Mode string

const (
	Strict Mode = "strict" // system trust store, full verification (default)
	Pinned Mode = "pinned" // verify against a supplied CA bundle
	Skip   Mode = "skip"   // no verification; produces a loud SkipMarker
)

// Policy is a per-target TLS policy.
type Policy struct {
	Mode Mode
	// CAFile is a PEM bundle for Pinned mode. Ignored in other modes.
	CAFile string
	// CAPEM, if set, is used instead of reading CAFile (for tests and in-memory
	// bundles). Takes precedence over CAFile.
	CAPEM []byte
}

// SkipMarker records that a connection was made without certificate verification.
// It is attached to any finding derived from a skip-mode connection so the blind
// spot is never silent. The zero value (Active == false) means verification was on.
type SkipMarker struct {
	Active     bool   // true iff the connection skipped verification
	ServerName string // the name that would have been verified
	Reason     string // always "tls_verification_skipped" when Active
}

// Config builds a *tls.Config for dialling `serverName` at a target, applying the
// policy. serverName is the requested hostname and is always set as ServerName —
// this is D2 — even when the socket will be opened to an IP address. It returns the
// config and, for skip mode, an active SkipMarker.
//
// The returned config performs no I/O; it only configures how the standard library
// will verify (or not) during a later handshake. This keeps the policy unit-testable.
func (p Policy) Config(serverName string) (*tls.Config, SkipMarker, error) {
	mode := p.Mode
	if mode == "" {
		mode = Strict
	}
	cfg := &tls.Config{
		ServerName: serverName, // D2: the name travels to the handshake.
		MinVersion: tls.VersionTLS12,
	}
	switch mode {
	case Strict:
		// Leave RootCAs nil -> system trust store; InsecureSkipVerify false.
		return cfg, SkipMarker{}, nil

	case Pinned:
		pem := p.CAPEM
		if len(pem) == 0 {
			if p.CAFile == "" {
				return nil, SkipMarker{}, fmt.Errorf("tlspolicy: pinned mode needs CAFile or CAPEM")
			}
			b, err := os.ReadFile(p.CAFile)
			if err != nil {
				return nil, SkipMarker{}, fmt.Errorf("tlspolicy: read ca_file: %w", err)
			}
			pem = b
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, SkipMarker{}, fmt.Errorf("tlspolicy: no certificates parsed from pinned bundle")
		}
		cfg.RootCAs = pool
		return cfg, SkipMarker{}, nil

	case Skip:
		cfg.InsecureSkipVerify = true
		marker := SkipMarker{
			Active:     true,
			ServerName: serverName,
			Reason:     "tls_verification_skipped",
		}
		return cfg, marker, nil

	default:
		return nil, SkipMarker{}, fmt.Errorf("tlspolicy: unknown mode %q", p.Mode)
	}
}

// ParseMode validates and normalises a configured mode string, defaulting empty to
// strict. An unknown value is an error rather than a silent fallback.
func ParseMode(s string) (Mode, error) {
	switch Mode(s) {
	case "":
		return Strict, nil
	case Strict, Pinned, Skip:
		return Mode(s), nil
	default:
		return "", fmt.Errorf("tlspolicy: unknown mode %q (want strict|pinned|skip)", s)
	}
}

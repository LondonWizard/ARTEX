// Package dial implements D10: the single choke point through which every outbound
// connection must pass. It applies, in order and atomically:
//
//  1. contact authorisation (D1, scopegate),
//  2. name-to-address binding (D2, the ServerName travels with the request),
//  3. TLS policy (D3, tlspolicy),
//  4. authentication-budget admission (D4, authbudget).
//
// It returns a structured decision: allow, or a refusal with a machine-readable
// reason (out_of_scope, budget_exhausted, tls_policy_denied). On allow it also
// returns a configured constructor (Connect); it performs no I/O itself. The point
// of one choke point is that a new caller cannot forget to consult the gate, because
// there is no other way to open a socket: no package outside this one dials directly,
// which a static test enforces.
package dial

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"time"

	"github.com/bcyw/artex/spine/authbudget"
	"github.com/bcyw/artex/spine/scopegate"
	"github.com/bcyw/artex/spine/tlspolicy"
)

// Refusal reasons.
const (
	ReasonOutOfScope      = "out_of_scope"
	ReasonBudgetExhausted = "budget_exhausted"
	ReasonTLSPolicyDenied = "tls_policy_denied"
)

// Request is one connection intent. Name is the requested hostname (may be ""); Addr
// is the resolved or literal address the packet would go to; Port is the TCP port;
// Account narrows the budget scope when known; Policy is the per-target TLS policy.
type Request struct {
	Name    string
	Addr    netip.Addr
	Port    int
	Account string
	Policy  tlspolicy.Policy
}

// Outcome is the structured decision.
type Outcome struct {
	Allowed bool
	Reason  string // one of the Reason* constants on refusal; "" on allow

	// Populated only on allow:
	Address    string               // "ip:port" the socket opens to
	ServerName string               // the name the TLS handshake verifies (D2)
	TLSConfig  *tls.Config          // configured per the policy (D3)
	SkipMarker tlspolicy.SkipMarker // active iff the policy was skip
	// Connect is the configured constructor. It is the ONLY way this library opens a
	// socket. On refusal it is nil, so a refused dial cannot produce a TCP connection.
	Connect func(ctx context.Context) (net.Conn, error)

	// RetryAt, on a budget refusal, is when the target may be contacted again.
	RetryAt time.Time
}

// Choke is the dial choke point. It holds the contact allow-list and the auth budget.
type Choke struct {
	allow  *scopegate.AllowList
	budget *authbudget.Budget
	// dialer is injectable so tests can observe connections; defaults to net.Dialer.
	dialer func(ctx context.Context, network, address string) (net.Conn, error)
}

// Option configures a Choke.
type Option func(*Choke)

// WithNetDialer injects the underlying TCP dialer (for tests).
func WithNetDialer(d func(ctx context.Context, network, address string) (net.Conn, error)) Option {
	return func(c *Choke) { c.dialer = d }
}

// New builds a Choke from a contact allow-list and an auth budget.
func New(allow *scopegate.AllowList, budget *authbudget.Budget, opts ...Option) *Choke {
	c := &Choke{allow: allow, budget: budget}
	nd := &net.Dialer{Timeout: 10 * time.Second}
	c.dialer = nd.DialContext
	for _, o := range opts {
		o(c)
	}
	return c
}

// Admit applies the four gates in order and returns the decision. It performs no I/O.
// requiresAuth tells the choke point whether this connection will spend an
// authentication attempt; only then is the D4 budget consulted (a plain discovery
// probe does not burn the auth budget).
func (c *Choke) Admit(req Request, requiresAuth bool) Outcome {
	// 1. Contact authorisation (D1).
	d := c.allow.Permit(scopegate.ContactRequest{Name: req.Name, Addr: req.Addr})
	if !d.Allowed {
		return Outcome{Allowed: false, Reason: ReasonOutOfScope}
	}

	// 2. Name-to-address binding (D2): the ServerName is the requested name when
	// present, so a DNS-SAN certificate verifies even though the socket opens to an IP.
	serverName := req.Name
	if serverName == "" {
		serverName = req.Addr.String()
	}
	address := net.JoinHostPort(req.Addr.String(), strconv.Itoa(req.Port))

	// 3. TLS policy (D3).
	tlsCfg, marker, err := req.Policy.Config(serverName)
	if err != nil {
		return Outcome{Allowed: false, Reason: ReasonTLSPolicyDenied}
	}

	// 4. Authentication-budget admission (D4), only if this connection authenticates.
	if requiresAuth {
		host := req.Name
		if host == "" {
			host = req.Addr.String()
		}
		bd := c.budget.Admit(authbudget.Key{Host: host, Account: req.Account})
		if !bd.Allowed {
			return Outcome{Allowed: false, Reason: ReasonBudgetExhausted, RetryAt: bd.RetryAt}
		}
	}

	// Allowed: hand back a configured constructor. No I/O happens until Connect is called.
	out := Outcome{
		Allowed:    true,
		Address:    address,
		ServerName: serverName,
		TLSConfig:  tlsCfg,
		SkipMarker: marker,
	}
	out.Connect = func(ctx context.Context) (net.Conn, error) {
		raw, err := c.dialer(ctx, "tcp", address)
		if err != nil {
			return nil, fmt.Errorf("dial %s: %w", address, err)
		}
		tconn := tls.Client(raw, tlsCfg)
		if err := tconn.HandshakeContext(ctx); err != nil {
			raw.Close()
			return nil, fmt.Errorf("tls handshake %s (sni %s): %w", address, serverName, err)
		}
		return tconn, nil
	}
	return out
}

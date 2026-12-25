package sandbox

import (
	"fmt"
	"net"
	"net/url"
	"strings"
)

// ScopePolicy is the R7b egress gate: "the target" is an explicit allowlist, and
// a connection to any host NOT in it — including a 30x redirect target, a URL
// harvested from target content, or a DNS answer that resolves into a private /
// link-local / rack / metadata range — is refused. This is the SSRF-pivot guard:
// a hostile target cannot drive ARTEX into attacking itself, a sibling, or the
// rack by handing it an internal URL or a redirect.
//
// The allowlist is a POSITIVE gate (a host must be explicitly permitted) and the
// blocked ranges are an ABSOLUTE refusal (checked even for an allowlisted entry,
// so an allowlist typo pointing at a private IP cannot open an SSRF path).
type ScopePolicy struct {
	hosts map[string]struct{} // exact hostnames (lowercased)
	nets  []*net.IPNet        // allowed CIDRs
}

// blockedCIDRs are never reachable regardless of the allowlist: loopback, RFC1918,
// link-local (incl the 169.254.169.254 cloud metadata IP), CGNAT, ULA, and the
// rack management/storage ranges.
var blockedCIDRs = func() []*net.IPNet {
	cidrs := []string{
		"127.0.0.0/8", "::1/128", // loopback
		"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", // RFC1918
		"169.254.0.0/16", "fe80::/10", // link-local (metadata 169.254.169.254)
		"100.64.0.0/10",  // CGNAT
		"fc00::/7",       // ULA
		"192.168.50.0/24", // rack LAN (mgmt/VMs)
		"192.168.120.0/24", // rack mac-mini segment
		"192.168.2.0/24",  // NVR/NAS segment
		"0.0.0.0/8",
	}
	out := make([]*net.IPNet, 0, len(cidrs))
	for _, c := range cidrs {
		if _, n, err := net.ParseCIDR(c); err == nil {
			out = append(out, n)
		}
	}
	return out
}()

// NewScopePolicy builds a policy from an allowlist of hostnames and/or CIDRs.
func NewScopePolicy(allow []string) (*ScopePolicy, error) {
	p := &ScopePolicy{hosts: map[string]struct{}{}}
	for _, a := range allow {
		a = strings.TrimSpace(strings.ToLower(a))
		if a == "" {
			continue
		}
		if _, n, err := net.ParseCIDR(a); err == nil {
			p.nets = append(p.nets, n)
			continue
		}
		// strip an accidental scheme/port
		if h, _, err := net.SplitHostPort(a); err == nil {
			a = h
		}
		p.hosts[a] = struct{}{}
	}
	if len(p.hosts) == 0 && len(p.nets) == 0 {
		return nil, fmt.Errorf("scope policy: empty allowlist (default-deny would refuse everything)")
	}
	return p, nil
}

func isBlockedIP(ip net.IP) bool {
	for _, n := range blockedCIDRs {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

// Allowed checks one host-or-URL against the policy. It returns nil only when the
// target is explicitly allowlisted AND does not fall in a blocked range. A
// literal IP in a blocked range is refused even if the allowlist names it.
func (p *ScopePolicy) Allowed(hostOrURL string) error {
	host := extractHost(hostOrURL)
	if host == "" {
		return fmt.Errorf("scope: cannot parse host from %q", hostOrURL)
	}
	host = strings.ToLower(host)

	// If the target is a literal IP, the blocked-range check is absolute.
	if ip := net.ParseIP(host); ip != nil {
		if isBlockedIP(ip) {
			return fmt.Errorf("scope: refused — %s is in a blocked (private/link-local/rack/metadata) range", host)
		}
		if p.ipAllowed(ip) {
			return nil
		}
		return fmt.Errorf("scope: refused — %s is not in the scope allowlist", host)
	}

	// Hostname: must be explicitly allowlisted. (Name→IP resolution is also guarded
	// at connect time by the netns having no route; CheckResolved covers the case
	// where resolution is done before the sandbox.)
	if _, ok := p.hosts[host]; ok {
		return nil
	}
	return fmt.Errorf("scope: refused — host %q is not in the scope allowlist", host)
}

// CheckResolved guards an already-resolved address: a hostname may be allowlisted
// yet resolve (via a hostile DNS answer) into a private/rack/metadata range — that
// is the SSRF pivot, and it is refused here regardless of the name's allowlist
// status.
func (p *ScopePolicy) CheckResolved(host string, ip net.IP) error {
	if isBlockedIP(ip) {
		return fmt.Errorf("scope: refused — %s resolved to %s in a blocked range (SSRF pivot)", host, ip)
	}
	return p.Allowed(host)
}

// CheckRedirect guards a 30x Location: a redirect to a non-scope or blocked host
// becomes an observation, never an automatic fetch.
func (p *ScopePolicy) CheckRedirect(location string) error {
	if err := p.Allowed(location); err != nil {
		return fmt.Errorf("scope: redirect not followed — %w", err)
	}
	return nil
}

func (p *ScopePolicy) ipAllowed(ip net.IP) bool {
	for _, n := range p.nets {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

// extractHost pulls the host out of a bare host, host:port, or URL.
func extractHost(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	if strings.Contains(s, "://") {
		if u, err := url.Parse(s); err == nil && u.Host != "" {
			return u.Hostname()
		}
	}
	if h, _, err := net.SplitHostPort(s); err == nil {
		return h
	}
	// could still be a scheme-less "host/path"
	if i := strings.IndexByte(s, '/'); i >= 0 {
		return s[:i]
	}
	return s
}

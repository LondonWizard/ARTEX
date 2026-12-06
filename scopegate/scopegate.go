// Package scopegate is the process-wide authorization gate for ARTEX's attack
// and recon egress. It is deliberately tiny and dependency-free (no db import)
// so the recording proxy can consult it on every request without a query and
// without an import cycle: the server loads scope rows from the database and
// pushes them in via Load/SetEnabled; the proxy only calls Allow.
//
// Default-deny is the whole point. A freshly built container ships with the
// gate DISABLED, which denies ALL attack egress. Nothing is attacked until an
// operator configures an explicit allow-scope AND turns the gate on. This is the
// hard authorization requirement: the tool refuses to touch a host that is not
// in an explicit allow-scope.
package scopegate

import (
	"fmt"
	"net"
	"strings"
	"sync"
)

// Entry is one allow-scope rule pushed in from configuration or the database.
// Kind is one of: host, domain, root_domain, subdomain, ip, cidr. Other kinds
// (icp, keyword, company) are not network hosts and are ignored for gating.
type Entry struct {
	Kind  string
	Value string
}

// snapshot is an immutable compiled allow-set. Allow reads it under RLock; Load
// swaps a freshly built one in, so readers never see a half-updated set.
type snapshot struct {
	exactHosts map[string]bool // exact hostnames (lowercased, no trailing dot)
	suffixes   []string        // domain suffixes: host==s OR host endswith "."+s
	ips        map[string]bool // exact IP literals
	cidrs      []*net.IPNet
	raw        []Entry // for status/diagnostics
}

// Gate is the live, swappable authorization gate.
type Gate struct {
	mu          sync.RWMutex
	enabled     bool
	snap        *snapshot
	ua          string          // stable identifiable User-Agent stamped on egress
	alwaysAllow map[string]bool // narrow infra allow-list (exact hosts), always permitted
	// allowLoopback re-enables loopback targets (127.0.0.0/8, ::1, "localhost").
	// It is OFF by default: ARTEX never attacks its own loopback, and blocking it
	// is an SSRF-to-self safety net. It exists only so the self-contained smoke
	// test and unit tests can use a local stand-in target; real deploys leave it
	// off. Set via ARTEX_SCOPEGATE_ALLOW_LOOPBACK=1 (logged loudly at startup).
	allowLoopback bool
}

// New returns a gate in its safe default state: DISABLED (deny-all) and empty.
func New() *Gate {
	return &Gate{
		snap:        &snapshot{exactHosts: map[string]bool{}, ips: map[string]bool{}},
		alwaysAllow: map[string]bool{},
	}
}

// SetEnabled turns the gate on (allow in-scope) or off (deny all). Off is the default.
func (g *Gate) SetEnabled(b bool) {
	g.mu.Lock()
	g.enabled = b
	g.mu.Unlock()
}

// Enabled reports whether attack egress is currently permitted for in-scope hosts.
func (g *Gate) Enabled() bool {
	g.mu.RLock()
	defer g.mu.RUnlock()
	return g.enabled
}

// SetUserAgent sets the stable identifiable User-Agent the proxy stamps on egress.
func (g *Gate) SetUserAgent(ua string) {
	g.mu.Lock()
	g.ua = strings.TrimSpace(ua)
	g.mu.Unlock()
}

// UserAgent returns the stable User-Agent, or "" if unset.
func (g *Gate) UserAgent() string {
	g.mu.RLock()
	defer g.mu.RUnlock()
	return g.ua
}

// SetAllowLoopback toggles whether loopback targets are permitted. OFF by
// default; see the allowLoopback field. For self-test only.
func (g *Gate) SetAllowLoopback(b bool) {
	g.mu.Lock()
	g.allowLoopback = b
	g.mu.Unlock()
}

// AllowLoopback reports whether loopback targets are currently permitted.
func (g *Gate) AllowLoopback() bool {
	g.mu.RLock()
	defer g.mu.RUnlock()
	return g.allowLoopback
}

// SetAlwaysAllow installs a narrow, explicit set of infra hosts (exact match)
// that are permitted regardless of scope — e.g. an out-of-band callback host the
// tool itself depends on. Keep this list short and auditable.
func (g *Gate) SetAlwaysAllow(hosts []string) {
	m := make(map[string]bool, len(hosts))
	for _, h := range hosts {
		if h = normHost(h); h != "" {
			m[h] = true
		}
	}
	g.mu.Lock()
	g.alwaysAllow = m
	g.mu.Unlock()
}

// Load atomically replaces the allow-set with one compiled from entries.
// Invalid entries are skipped. It does NOT change the enabled flag.
func (g *Gate) Load(entries []Entry) {
	s := &snapshot{exactHosts: map[string]bool{}, ips: map[string]bool{}}
	for _, e := range entries {
		v := strings.TrimSpace(e.Value)
		if v == "" {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(e.Kind)) {
		case "ip":
			if ip := net.ParseIP(v); ip != nil {
				s.ips[ip.String()] = true
				s.raw = append(s.raw, e)
			}
		case "cidr":
			if _, n, err := net.ParseCIDR(v); err == nil {
				s.cidrs = append(s.cidrs, n)
				s.raw = append(s.raw, e)
			}
		case "domain", "root_domain", "subdomain":
			if h := normHost(v); h != "" {
				s.suffixes = append(s.suffixes, h)
				s.raw = append(s.raw, e)
			}
		case "host":
			if h := normHost(v); h != "" {
				s.exactHosts[h] = true
				s.raw = append(s.raw, e)
			}
		default:
			// icp / keyword / company / unknown: not a network host, ignored.
		}
	}
	g.mu.Lock()
	g.snap = s
	g.mu.Unlock()
}

// LoadPermissive parses free-form scope tokens (as from ARTEX_SCOPE or a
// scope.allow file) by shape: a CIDR becomes a cidr, a bare IP an ip, anything
// else a domain suffix (covers the domain and all its subdomains).
func (g *Gate) LoadPermissive(tokens []string) {
	entries := make([]Entry, 0, len(tokens))
	for _, raw := range tokens {
		v := strings.TrimSpace(raw)
		if v == "" || strings.HasPrefix(v, "#") {
			continue
		}
		switch {
		case strings.Contains(v, "/") && parsesCIDR(v):
			entries = append(entries, Entry{Kind: "cidr", Value: v})
		case net.ParseIP(v) != nil:
			entries = append(entries, Entry{Kind: "ip", Value: v})
		default:
			entries = append(entries, Entry{Kind: "domain", Value: v})
		}
	}
	g.Load(entries)
}

func parsesCIDR(v string) bool { _, _, err := net.ParseCIDR(v); return err == nil }

// Allow reports whether an attack/recon request to host may egress, and a reason.
// host may include a port ("example.com:443"). The decision is:
//   - gate disabled                      -> DENY (default; attack off until configured)
//   - host in the narrow always-allow set -> ALLOW
//   - IP literal in ips or any cidr       -> ALLOW
//   - hostname == an exact host            -> ALLOW
//   - hostname == a suffix or *.suffix     -> ALLOW
//   - otherwise                            -> DENY (not in allow-scope)
func (g *Gate) Allow(host string) (bool, string) {
	h := normHost(host)
	if h == "" {
		return false, "empty host"
	}
	g.mu.RLock()
	defer g.mu.RUnlock()
	// Unconditional safety net: IMDS/link-local/metadata (and loopback unless
	// explicitly re-enabled) are refused even if an operator put them in scope.
	if bad, why := dangerousTarget(h, g.allowLoopback); bad {
		return false, why
	}
	if !g.enabled {
		return false, "attack disabled: scope gate is off by default — configure an allow-scope and enable it"
	}
	if g.alwaysAllow[h] {
		return true, "infra always-allow"
	}
	s := g.snap
	if s == nil {
		return false, "no allow-scope configured"
	}
	if ip := net.ParseIP(h); ip != nil {
		if s.ips[ip.String()] {
			return true, "ip in scope"
		}
		for _, n := range s.cidrs {
			if n.Contains(ip) {
				return true, "ip in cidr " + n.String()
			}
		}
		return false, fmt.Sprintf("ip %s not in allow-scope", h)
	}
	if s.exactHosts[h] {
		return true, "host in scope"
	}
	for _, suf := range s.suffixes {
		if h == suf || strings.HasSuffix(h, "."+suf) {
			return true, "host under " + suf
		}
	}
	return false, fmt.Sprintf("host %s not in allow-scope", h)
}

// Status is a diagnostic snapshot for the API/UI and startup logging.
type Status struct {
	Enabled       bool     `json:"enabled"`
	UserAgent     string   `json:"user_agent"`
	Hosts         int      `json:"hosts"`
	Suffixes      int      `json:"suffixes"`
	IPs           int      `json:"ips"`
	CIDRs         int      `json:"cidrs"`
	AlwaysAllow   int      `json:"always_allow"`
	AllowLoopback bool     `json:"allow_loopback"`
	Scope         []string `json:"scope"`
}

// Status returns the current gate state.
func (g *Gate) Status() Status {
	g.mu.RLock()
	defer g.mu.RUnlock()
	st := Status{Enabled: g.enabled, UserAgent: g.ua, AlwaysAllow: len(g.alwaysAllow), AllowLoopback: g.allowLoopback}
	if s := g.snap; s != nil {
		st.Hosts = len(s.exactHosts)
		st.Suffixes = len(s.suffixes)
		st.IPs = len(s.ips)
		st.CIDRs = len(s.cidrs)
		for _, e := range s.raw {
			st.Scope = append(st.Scope, e.Kind+":"+e.Value)
		}
	}
	return st
}

// v6imds is the IPv6 cloud instance-metadata address (AWS/GCP link-local).
var v6imds = net.ParseIP("fd00:ec2::254")

// metadataNames are hostnames that resolve to a cloud metadata endpoint. We
// cannot resolve arbitrary hostnames inside the gate (no DNS here; the network-
// namespace firewall is the DNS-rebinding backstop), but the well-known names
// are refused by name as defense in depth.
var metadataNames = map[string]bool{
	"metadata.google.internal": true,
	"metadata.goog":            true,
}

// dangerousTarget reports whether a host is one no legitimate engagement may
// reach from ARTEX regardless of scope: the cloud instance-metadata service
// (169.254.169.254 / fd00:ec2::254 / metadata.google.internal), the whole IPv4
// link-local range 169.254.0.0/16, and — unless allowLoopback is set — loopback
// (127.0.0.0/8, ::1, "localhost"). These are the scanner's own attack surface
// [design S0497/S0577]. allowLoopback is OFF by default; a true value is only
// for self-test against a local stand-in target.
func dangerousTarget(h string, allowLoopback bool) (bool, string) {
	if h == "localhost" {
		if allowLoopback {
			return false, ""
		}
		return true, "loopback blocked (scanner's own host); set ARTEX_SCOPEGATE_ALLOW_LOOPBACK=1 only for self-test"
	}
	if metadataNames[h] {
		return true, "cloud instance-metadata endpoint blocked unconditionally"
	}
	ip := net.ParseIP(h)
	if ip == nil {
		return false, ""
	}
	if ip.Equal(v6imds) {
		return true, "IPv6 cloud instance-metadata endpoint blocked unconditionally"
	}
	if v4 := ip.To4(); v4 != nil && v4[0] == 169 && v4[1] == 254 {
		return true, "link-local / cloud IMDS (169.254.0.0/16) blocked unconditionally"
	}
	if ip.IsLoopback() && !allowLoopback {
		return true, "loopback blocked (scanner's own host); set ARTEX_SCOPEGATE_ALLOW_LOOPBACK=1 only for self-test"
	}
	return false, ""
}

// normHost lowercases a host, strips any port and a trailing dot, and trims
// surrounding brackets from an IPv6 literal.
func normHost(host string) string {
	h := strings.TrimSpace(strings.ToLower(host))
	if h == "" {
		return ""
	}
	// strip port if present (but keep bare IPv6 without brackets)
	if strings.Count(h, ":") == 1 || strings.HasPrefix(h, "[") {
		if hh, _, err := net.SplitHostPort(h); err == nil {
			h = hh
		}
	}
	h = strings.TrimPrefix(h, "[")
	h = strings.TrimSuffix(h, "]")
	h = strings.TrimSuffix(h, ".")
	return h
}

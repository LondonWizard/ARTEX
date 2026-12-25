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
	// Owner identifies the company/task (or explicit owned environment) that
	// authorized this entry. Strict containment refuses entries without one.
	Owner string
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
	ua          string          // legacy identifiable User-Agent; always empty in strict mode
	alwaysAllow map[string]bool // legacy infra exceptions; ignored in strict mode
	strict      bool
	minPrefix4  int
	minPrefix6  int
	loadErr     string // strict compile failure: poison the snapshot to deny all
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

// Strict reports whether the P-1 fail-closed policy is active.
func (g *Gate) Strict() bool {
	g.mu.RLock()
	defer g.mu.RUnlock()
	return g.strict
}

// SetStrict enables the P-1 fail-closed policy. The legacy path is unchanged
// when strict is false. Strict mode ignores infra exceptions and never permits
// the legacy ARTEX-identifying User-Agent.
func (g *Gate) SetStrict(strict bool) {
	g.mu.Lock()
	g.strict = strict
	if strict {
		g.ua = ""
		if g.minPrefix4 == 0 {
			g.minPrefix4 = 24
		}
		if g.minPrefix6 == 0 {
			g.minPrefix6 = 64
		}
	}
	g.mu.Unlock()
}

// SetPrefixCaps changes the broadest CIDRs accepted in strict mode. Values of
// zero restore the defaults (/24 for IPv4, /64 for IPv6).
func (g *Gate) SetPrefixCaps(v4, v6 int) {
	if v4 == 0 {
		v4 = 24
	}
	if v6 == 0 {
		v6 = 64
	}
	g.mu.Lock()
	g.minPrefix4, g.minPrefix6 = v4, v6
	g.mu.Unlock()
}

// SetUserAgent is the legacy attribution knob. Strict mode deliberately ignores
// it: native clients keep their own browser-consistent fingerprint instead.
func (g *Gate) SetUserAgent(ua string) {
	g.mu.Lock()
	if !g.strict {
		g.ua = strings.TrimSpace(ua)
	}
	g.mu.Unlock()
}

// UserAgent returns the legacy User-Agent, or "" in strict mode.
func (g *Gate) UserAgent() string {
	g.mu.RLock()
	defer g.mu.RUnlock()
	if g.strict {
		return ""
	}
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

// Load atomically replaces the allow-set. Legacy mode skips invalid entries;
// strict mode poisons the whole snapshot on any invalid entry (fail closed).
// It does NOT change the enabled flag.
func (g *Gate) Load(entries []Entry) { _ = g.load(entries) }

// LoadStrict is Load with the validation error returned to the boot/wiring
// boundary. On error the gate is left empty and Allow refuses everything.
func (g *Gate) LoadStrict(entries []Entry) error { return g.load(entries) }

func (g *Gate) load(entries []Entry) error {
	g.mu.RLock()
	strict, min4, min6 := g.strict, g.minPrefix4, g.minPrefix6
	g.mu.RUnlock()
	s, err := compileSnapshot(entries, strict, min4, min6)
	g.mu.Lock()
	if err != nil {
		g.snap = &snapshot{exactHosts: map[string]bool{}, ips: map[string]bool{}}
		g.loadErr = err.Error()
	} else {
		g.snap = s
		g.loadErr = ""
	}
	g.mu.Unlock()
	return err
}

func compileSnapshot(entries []Entry, strict bool, min4, min6 int) (*snapshot, error) {
	s := &snapshot{exactHosts: map[string]bool{}, ips: map[string]bool{}}
	if strict && len(entries) == 0 {
		return nil, fmt.Errorf("strict scope: empty allowlist")
	}
	for _, e := range entries {
		v := strings.TrimSpace(e.Value)
		if v == "" {
			if strict {
				return nil, fmt.Errorf("strict scope: empty value")
			}
			continue
		}
		if strict && strings.TrimSpace(e.Owner) == "" {
			return nil, fmt.Errorf("strict scope: %s %q has no ownership attestation", e.Kind, v)
		}
		switch strings.ToLower(strings.TrimSpace(e.Kind)) {
		case "ip":
			if ip := net.ParseIP(v); ip != nil {
				s.ips[ip.String()] = true
				s.raw = append(s.raw, e)
			} else if strict {
				return nil, fmt.Errorf("strict scope: invalid IP %q", v)
			}
		case "cidr":
			if ip, n, err := net.ParseCIDR(v); err == nil {
				if strict {
					ones, _ := n.Mask.Size()
					min := min4
					if ip.To4() == nil {
						min = min6
					}
					if ones < min {
						return nil, fmt.Errorf("strict scope: CIDR %q broader than /%d", v, min)
					}
				}
				s.cidrs = append(s.cidrs, n)
				s.raw = append(s.raw, e)
			} else if strict {
				return nil, fmt.Errorf("strict scope: invalid CIDR %q", v)
			}
		case "domain", "root_domain", "subdomain":
			if h := normHost(v); h != "" && net.ParseIP(h) == nil {
				s.suffixes = append(s.suffixes, h)
				s.raw = append(s.raw, e)
			} else if strict {
				return nil, fmt.Errorf("strict scope: invalid domain %q", v)
			}
		case "host":
			if h := normHost(v); h != "" {
				s.exactHosts[h] = true
				s.raw = append(s.raw, e)
			} else if strict {
				return nil, fmt.Errorf("strict scope: invalid host %q", v)
			}
		default:
			if strict {
				return nil, fmt.Errorf("strict scope: non-network kind %q", e.Kind)
			}
			// Legacy: icp / keyword / company / unknown are not network hosts.
		}
	}
	if strict && len(s.raw) == 0 {
		return nil, fmt.Errorf("strict scope: no usable network entries")
	}
	return s, nil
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
	if g.strict {
		if ip := net.ParseIP(h); ip != nil && strictBlockedIP(ip) {
			return false, "strict scope: private/rack/link-local/CGNAT/unspecified address blocked"
		}
	}
	if !g.enabled {
		return false, "attack disabled: scope gate is off by default — configure an allow-scope and enable it"
	}
	if g.loadErr != "" {
		return false, "strict scope invalid: " + g.loadErr
	}
	s := g.snap
	if s == nil || (g.strict && len(s.raw) == 0) {
		return false, "no owned allow-scope configured"
	}
	if !g.strict && g.alwaysAllow[h] {
		return true, "infra always-allow"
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
	Strict        bool     `json:"strict"`
	ScopeError    string   `json:"scope_error,omitempty"`
	MinPrefix4    int      `json:"min_prefix4,omitempty"`
	MinPrefix6    int      `json:"min_prefix6,omitempty"`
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
	st := Status{Enabled: g.enabled, Strict: g.strict, ScopeError: g.loadErr, MinPrefix4: g.minPrefix4, MinPrefix6: g.minPrefix6, AlwaysAllow: len(g.alwaysAllow), AllowLoopback: g.allowLoopback}
	if !g.strict {
		st.UserAgent = g.ua
	}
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

// strictBlockedIP is the R7b absolute network refusal. It applies even when an
// operator accidentally allowlists the address; only the explicit self-test
// loopback affordance above can relax loopback.
func strictBlockedIP(ip net.IP) bool {
	if ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified() || ip.IsMulticast() {
		return true
	}
	v4 := ip.To4()
	return v4 != nil && v4[0] == 100 && v4[1] >= 64 && v4[1] <= 127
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

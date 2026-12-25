// Package scopegate implements D1: the separation of target selection (what to
// enumerate) from contact authorisation (what may be contacted).
//
// The defect this fixes: historically ARTEX_SCOPE fed two unrelated consumers —
// the discovery enumerator and the egress allow-list — and the gate was checked
// against the resolved IP while discovery held the name. For a host whose
// certificate carries a DNS SAN and no IP SAN the two can never agree.
//
// The fix is two sources with distinct meanings:
//
//	ARTEX_TARGETS   what to enumerate. Names, IPs, CIDRs.
//	ARTEX_ALLOW     what may be contacted. Names, suffixes, IPs, CIDRs.
//
// Authorisation is decided on the *requested name* when one is present, because
// the name is what a certificate covers; the resolved address is merely where the
// packet goes. A literal-IP request (no name) is authorised on the address alone.
package scopegate

import (
	"fmt"
	"net/netip"
	"strings"
)

// AllowList is an immutable, parsed contact-authorisation set. Build it with
// ParseAllow and consult it through Permits / PermitsName / PermitsAddr.
type AllowList struct {
	names    map[string]struct{} // exact hostnames, lower-cased
	suffixes []string            // domain suffixes, each stored as ".example.com"
	addrs    map[netip.Addr]struct{}
	prefixes []netip.Prefix
	raw      []string
}

// ContactRequest is a single authorisation question: may we contact Addr, which we
// reached by resolving Name? Name may be empty for a literal-IP target.
type ContactRequest struct {
	Name string     // requested hostname, "" for a literal-IP target
	Addr netip.Addr // resolved (or literal) address; may be zero if unknown
}

// ParseAllow parses allow-list entries. Each entry is one of:
//
//   - an exact hostname            "appliance.example"
//   - a domain suffix              ".example.com" or "*.example.com"
//   - an IP address                "10.0.0.5" or "2001:db8::1"
//   - a CIDR prefix                "10.0.0.0/8"
//
// Entries are classified by shape, not by a flag, so a caller cannot mislabel one.
// Blank entries are ignored. An unparseable entry is an error — a malformed
// allow-list must fail loudly, never silently widen or narrow scope.
func ParseAllow(entries []string) (*AllowList, error) {
	a := &AllowList{
		names: map[string]struct{}{},
		addrs: map[netip.Addr]struct{}{},
	}
	for _, e := range entries {
		e = strings.TrimSpace(e)
		if e == "" {
			continue
		}
		a.raw = append(a.raw, e)

		// CIDR?
		if strings.Contains(e, "/") {
			p, err := netip.ParsePrefix(e)
			if err != nil {
				return nil, fmt.Errorf("scopegate: bad CIDR %q: %w", e, err)
			}
			a.prefixes = append(a.prefixes, p.Masked())
			continue
		}
		// Suffix?  ".example.com" or "*.example.com"
		if strings.HasPrefix(e, ".") || strings.HasPrefix(e, "*.") {
			suf := e
			if strings.HasPrefix(e, "*") {
				suf = e[1:] // "*.example.com" -> ".example.com"
			}
			a.suffixes = append(a.suffixes, strings.ToLower(suf))
			continue
		}
		// IP address?
		if addr, err := netip.ParseAddr(e); err == nil {
			a.addrs[addr] = struct{}{}
			continue
		}
		// Otherwise an exact hostname.
		a.names[strings.ToLower(strings.TrimSuffix(e, "."))] = struct{}{}
	}
	return a, nil
}

// Empty reports whether the allow-list has no entries at all. An empty allow-list
// permits nothing (PermitsName / PermitsAddr return false) — fail closed.
func (a *AllowList) Empty() bool {
	return len(a.names) == 0 && len(a.suffixes) == 0 &&
		len(a.addrs) == 0 && len(a.prefixes) == 0
}

// Raw returns the original entries, for logging and provenance.
func (a *AllowList) Raw() []string { return append([]string(nil), a.raw...) }

// PermitsName reports whether a hostname is authorised for contact, by exact match
// or by domain-suffix match. Matching is case-insensitive and a single trailing dot
// is ignored.
func (a *AllowList) PermitsName(name string) bool {
	if name == "" {
		return false
	}
	n := strings.ToLower(strings.TrimSuffix(name, "."))
	if _, ok := a.names[n]; ok {
		return true
	}
	for _, suf := range a.suffixes {
		// ".example.com" matches "a.example.com" and "example.com".
		if n == strings.TrimPrefix(suf, ".") || strings.HasSuffix(n, suf) {
			return true
		}
	}
	return false
}

// PermitsAddr reports whether an address is authorised for contact, by exact match
// or by CIDR containment.
func (a *AllowList) PermitsAddr(addr netip.Addr) bool {
	if !addr.IsValid() {
		return false
	}
	addr = addr.Unmap()
	if _, ok := a.addrs[addr]; ok {
		return true
	}
	for _, p := range a.prefixes {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

// Decision is the structured result of an authorisation question.
type Decision struct {
	Allowed bool
	// On allow, which rule matched: "name" or "addr". On deny: "".
	Basis string
	// On deny, a machine-readable reason. Currently only "out_of_scope".
	Reason string
}

// Permit decides a ContactRequest. The rule, in order:
//
//  1. If a name is present and the allow-list permits it, allow (basis "name").
//     This is the case that is impossible under the old design: a DNS-SAN host is
//     authorised by its name even though the socket is opened to an IP.
//  2. Otherwise, if the address is permitted, allow (basis "addr"). This covers a
//     literal-IP target.
//  3. Otherwise deny, reason "out_of_scope".
//
// Note the asymmetry that the acceptance test turns on: when ALLOW holds only the
// name "appliance.example", a request that carries that name is allowed, but a
// request that carries only the resolved address (name "") is denied — contacting
// the same address written literally is out of scope.
func (a *AllowList) Permit(req ContactRequest) Decision {
	if req.Name != "" && a.PermitsName(req.Name) {
		return Decision{Allowed: true, Basis: "name"}
	}
	if a.PermitsAddr(req.Addr) {
		return Decision{Allowed: true, Basis: "addr"}
	}
	return Decision{Allowed: false, Reason: "out_of_scope"}
}

// Resolve models the backward-compatibility rule for the two configuration
// sources. Given the raw ARTEX_TARGETS and ARTEX_ALLOW values (each already split
// into entries), it returns the allow-list the gate must use:
//
//   - if allow is non-empty, the gate reads allow and nothing else;
//   - if allow is empty (unset), targets feeds both, so a deployment that has not
//     yet adopted ARTEX_ALLOW behaves exactly as it does today.
func Resolve(targets, allow []string) (*AllowList, error) {
	nonEmpty := func(s []string) bool {
		for _, e := range s {
			if strings.TrimSpace(e) != "" {
				return true
			}
		}
		return false
	}
	if nonEmpty(allow) {
		return ParseAllow(allow)
	}
	return ParseAllow(targets)
}

package db

import "strings"

// ScopeAuthEntry is one authorized-scope rule reduced to a (kind,value) pair the
// scope gate understands. Kind is one of: domain, subdomain, ip, cidr.
type ScopeAuthEntry struct {
	Kind  string
	Value string
}

// AuthorizedScopeEntries returns every NETWORK host/range in the operator's
// configured scope — the union of company_scope and task_scope — reduced to
// gateable (kind,value) pairs. icp / keyword / company rows are omitted because
// they are not network hosts. This is what the process-wide scope gate loads so
// that scope the operator added through the UI or tools is honored on egress.
func (d *DB) AuthorizedScopeEntries() ([]ScopeAuthEntry, error) {
	var out []ScopeAuthEntry
	for _, tbl := range []string{"company_scope", "task_scope"} {
		rows, err := d.Query(`SELECT kind, COALESCE(domain,''), COALESCE(net,''), COALESCE(value,'') FROM ` + tbl)
		if err != nil {
			return out, err
		}
		for rows.Next() {
			var kind, domain, net, value string
			if err := rows.Scan(&kind, &domain, &net, &value); err != nil {
				rows.Close()
				return out, err
			}
			if e, ok := reduceScope(kind, domain, net); ok {
				out = append(out, e)
			}
			_ = value // value holds icp/keyword/company — not a host, ignored
		}
		cerr := rows.Err()
		rows.Close()
		if cerr != nil {
			return out, cerr
		}
	}
	return out, nil
}

func reduceScope(kind, domain, net string) (ScopeAuthEntry, bool) {
	switch strings.ToLower(strings.TrimSpace(kind)) {
	case "domain", "root_domain":
		if domain != "" {
			return ScopeAuthEntry{Kind: "domain", Value: domain}, true
		}
	case "subdomain":
		if domain != "" {
			return ScopeAuthEntry{Kind: "subdomain", Value: domain}, true
		}
	case "ip":
		if net != "" {
			return ScopeAuthEntry{Kind: "ip", Value: net}, true
		}
	case "cidr":
		if net != "" {
			return ScopeAuthEntry{Kind: "cidr", Value: net}, true
		}
	}
	return ScopeAuthEntry{}, false
}

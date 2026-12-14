package db

import (
	"fmt"
	"strings"
)

// ScopeAuthEntry is one authorized-scope rule reduced to a (kind,value) pair the
// scope gate understands. Kind is one of: domain, subdomain, ip, cidr. Owner is
// the durable company/task authorization edge required by strict containment.
type ScopeAuthEntry struct {
	Kind  string
	Value string
	Owner string
}

// AuthorizedScopeEntries returns every NETWORK host/range in the operator's
// configured scope — the union of company_scope and task_scope — reduced to
// gateable (kind,value,owner) triples. icp / keyword / company rows are omitted
// because they are not network hosts. Ownership is loaded from the same row,
// not inferred later from a mutable string.
func (d *DB) AuthorizedScopeEntries() ([]ScopeAuthEntry, error) {
	var out []ScopeAuthEntry
	for _, q := range []struct {
		sql    string
		prefix string
	}{
		{`SELECT kind, COALESCE(domain,''), COALESCE(net,''), COALESCE(value,''), company_id FROM company_scope`, "company"},
		{`SELECT kind, COALESCE(domain,''), COALESCE(net,''), COALESCE(value,''), task_id FROM task_scope`, "task"},
	} {
		rows, err := d.Query(q.sql)
		if err != nil {
			return out, err
		}
		for rows.Next() {
			var kind, domain, net, value string
			var ownerID int64
			if err := rows.Scan(&kind, &domain, &net, &value, &ownerID); err != nil {
				rows.Close()
				return out, err
			}
			if ownerID <= 0 {
				rows.Close()
				return out, fmt.Errorf("authorized scope: %s row has invalid owner id %d", q.prefix, ownerID)
			}
			if e, ok := reduceScope(kind, domain, net); ok {
				e.Owner = fmt.Sprintf("%s:%d", q.prefix, ownerID)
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

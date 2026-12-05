package scopegate

import "testing"

func TestDefaultDeny(t *testing.T) {
	g := New()
	// Fresh gate: disabled, empty. Everything is denied — the shipped default.
	g.Load([]Entry{{Kind: "domain", Value: "example.com"}})
	if ok, _ := g.Allow("example.com"); ok {
		t.Fatal("in-scope host allowed while gate disabled: default-deny violated")
	}
	if ok, _ := g.Allow("evil.test"); ok {
		t.Fatal("out-of-scope host allowed while gate disabled")
	}
}

func TestEnabledScopeMatching(t *testing.T) {
	g := New()
	g.SetEnabled(true)
	g.Load([]Entry{
		{Kind: "domain", Value: "example.com"},
		{Kind: "subdomain", Value: "api.foo.com"},
		{Kind: "host", Value: "exact.bar.com"},
		{Kind: "ip", Value: "203.0.113.7"},
		{Kind: "cidr", Value: "198.51.100.0/24"},
		{Kind: "keyword", Value: "ignored"},
	})
	allow := map[string]bool{
		"example.com":      true,  // suffix self
		"www.example.com":  true,  // under suffix
		"a.b.example.com":  true,  // deep under suffix
		"api.foo.com":      true,  // subdomain suffix self
		"v2.api.foo.com":   true,  // under subdomain suffix
		"exact.bar.com":    true,  // exact host
		"203.0.113.7":      true,  // ip
		"198.51.100.42":    true,  // in cidr
		"example.com:443":  true,  // port stripped
		"foo.com":          false, // parent of a subdomain-only scope is NOT in scope
		"notexample.com":   false, // suffix must be on a dot boundary
		"other.bar.com":    false, // only exact host was scoped
		"203.0.113.8":      false, // adjacent ip
		"192.0.2.1":        false, // outside cidr
		"ignored":          false, // keyword is not a host
	}
	for host, want := range allow {
		got, reason := g.Allow(host)
		if got != want {
			t.Errorf("Allow(%q)=%v (%s), want %v", host, got, reason, want)
		}
	}
}

func TestAlwaysAllow(t *testing.T) {
	g := New()
	g.SetEnabled(true)
	g.SetAlwaysAllow([]string{"oast.example"})
	if ok, _ := g.Allow("oast.example"); !ok {
		t.Fatal("always-allow infra host denied")
	}
	if ok, _ := g.Allow("random.test"); ok {
		t.Fatal("non-infra host allowed via always-allow path")
	}
}

func TestLoadPermissive(t *testing.T) {
	g := New()
	g.SetEnabled(true)
	g.LoadPermissive([]string{"example.com", "10.0.0.0/8", "203.0.113.9", "# comment", ""})
	cases := map[string]bool{
		"sub.example.com": true,
		"10.1.2.3":        true,
		"203.0.113.9":     true,
		"elsewhere.net":   false,
		"11.0.0.1":        false,
	}
	for host, want := range cases {
		if got, _ := g.Allow(host); got != want {
			t.Errorf("LoadPermissive Allow(%q)=%v want %v", host, got, want)
		}
	}
}

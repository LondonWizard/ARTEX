package scopegate

import "testing"

func TestStrictScopeFailClosed(t *testing.T) {
	g := New()
	g.SetStrict(true)
	g.SetEnabled(true)
	g.SetAlwaysAllow([]string{"oast.example"})
	g.SetUserAgent("ARTEX-Pentest/1.0")

	if err := g.LoadStrict(nil); err == nil {
		t.Fatal("strict empty scope loaded; want refusal")
	}
	if ok, reason := g.Allow("oast.example"); ok {
		t.Fatalf("empty strict scope allowed infra exception: %s", reason)
	}
	if got := g.UserAgent(); got != "" {
		t.Fatalf("strict mode retained identifying UA %q", got)
	}

	valid := []Entry{
		{Kind: "host", Value: "app.example.com", Owner: "task:7"},
		{Kind: "ip", Value: "203.0.113.7", Owner: "company:3"},
		{Kind: "cidr", Value: "198.51.100.0/24", Owner: "task:7"},
	}
	if err := g.LoadStrict(valid); err != nil {
		t.Fatal(err)
	}
	for _, host := range []string{"app.example.com", "203.0.113.7", "198.51.100.42"} {
		if ok, reason := g.Allow(host); !ok {
			t.Fatalf("valid owned scope refused %q: %s", host, reason)
		}
	}
	if ok, _ := g.Allow("oast.example"); ok {
		t.Fatal("strict mode honored legacy always-allow exception")
	}

	for _, entries := range [][]Entry{
		{{Kind: "ip", Value: "203.0.113.9"}}, // no owner
		{{Kind: "cidr", Value: "0.0.0.0/0", Owner: "task:7"}},
		{{Kind: "cidr", Value: "198.51.100.0/23", Owner: "task:7"}},
		{{Kind: "keyword", Value: "example", Owner: "task:7"}},
	} {
		if err := g.LoadStrict(entries); err == nil {
			t.Fatalf("strict invalid scope accepted: %+v", entries)
		}
		if ok, _ := g.Allow("203.0.113.7"); ok {
			t.Fatalf("previous snapshot survived invalid strict load: %+v", entries)
		}
	}
}

func TestStrictBlocksPrivateAndRackEvenInScope(t *testing.T) {
	g := New()
	g.SetStrict(true)
	g.SetEnabled(true)
	entries := []Entry{
		{Kind: "ip", Value: "192.168.50.92", Owner: "task:1"},
		{Kind: "ip", Value: "10.0.0.8", Owner: "task:1"},
		{Kind: "ip", Value: "100.64.0.8", Owner: "task:1"},
		{Kind: "ip", Value: "169.254.169.254", Owner: "task:1"},
	}
	if err := g.LoadStrict(entries); err != nil {
		t.Fatal(err)
	}
	for _, host := range []string{"192.168.50.92", "10.0.0.8", "100.64.0.8", "169.254.169.254"} {
		if ok, reason := g.Allow(host); ok {
			t.Errorf("strict private/rack target %s allowed: %s", host, reason)
		}
	}
}

func TestLegacyLoadStillSkipsInvalidEntries(t *testing.T) {
	g := New()
	g.SetEnabled(true)
	g.Load([]Entry{{Kind: "cidr", Value: "10.0.0.0/8"}, {Kind: "ip", Value: "bad"}, {Kind: "keyword", Value: "x"}})
	if ok, _ := g.Allow("10.1.2.3"); !ok {
		t.Fatal("legacy uncapped CIDR behavior changed while containment flag was off")
	}
}

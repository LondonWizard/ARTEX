package toolchain

import (
	"errors"
	"testing"
)

// TestD5_ProbeOnceAcrossCycles is the acceptance test: boot with a deliberately
// incomplete PATH; assert the planner's initial state lists the missing dependencies
// once and that no subsequent cycle repeats the discovery (the lookup is not re-run).
func TestD5_ProbeOnceAcrossCycles(t *testing.T) {
	// Simulated PATH: "nmap" present, "sslscan" and "nikto" absent.
	present := map[string]string{"nmap": "/usr/bin/nmap"}
	var lookups int
	look := func(name string) (string, error) {
		lookups++
		if p, ok := present[name]; ok {
			return p, nil
		}
		return "", errors.New("not found")
	}

	recipes := []Recipe{
		{Name: "port-scan", Dependency: "nmap"},
		{Name: "tls-audit", Dependency: "sslscan"},
		{Name: "web-scan", Dependency: "nikto"},
		{Name: "noop", Dependency: ""},
	}

	d := New(look)

	// Boot / first cycle.
	states := d.Probe(recipes)
	lookupsAfterBoot := lookups
	if lookupsAfterBoot != 3 { // nmap, sslscan, nikto; the noop recipe is not looked up
		t.Fatalf("boot should perform 3 lookups, did %d", lookupsAfterBoot)
	}

	missing := d.Missing()
	if len(missing) != 2 {
		t.Fatalf("expected 2 missing deps, got %v", missing)
	}
	// states are sorted by name: noop, port-scan, tls-audit, web-scan.
	byName := map[string]RecipeState{}
	for _, s := range states {
		byName[s.Name] = s
	}
	if !byName["port-scan"].Available {
		t.Fatal("port-scan should be available (nmap present)")
	}
	if byName["tls-audit"].Available || byName["tls-audit"].Reason == "" {
		t.Fatal("tls-audit should be disabled with a reason")
	}
	if !byName["noop"].Available {
		t.Fatal("a recipe with no dependency is always available")
	}

	// Several subsequent planner cycles: no further lookups.
	for i := 0; i < 5; i++ {
		d.Probe(recipes)
	}
	if lookups != lookupsAfterBoot {
		t.Fatalf("subsequent cycles must not re-probe: lookups went %d -> %d",
			lookupsAfterBoot, lookups)
	}
}

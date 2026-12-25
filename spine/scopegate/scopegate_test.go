package scopegate

import (
	"net/netip"
	"testing"
)

// TestD1_NameAuthorisedAddrNot is the acceptance test named in the spec:
// ARTEX_TARGETS=appliance.example and ARTEX_ALLOW=appliance.example must permit a
// connection to the *resolved address* of appliance.example (a request that carries
// the name) and refuse the *same address written literally* (a request that carries
// only the address). This is the behaviour that is impossible under the old design.
func TestD1_NameAuthorisedAddrNot(t *testing.T) {
	allow, err := Resolve(
		[]string{"appliance.example"}, // ARTEX_TARGETS
		[]string{"appliance.example"}, // ARTEX_ALLOW
	)
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}

	resolved := netip.MustParseAddr("192.0.2.10") // where the name resolves

	byName := allow.Permit(ContactRequest{Name: "appliance.example", Addr: resolved})
	if !byName.Allowed {
		t.Fatalf("connection by name must be allowed, got deny %q", byName.Reason)
	}
	if byName.Basis != "name" {
		t.Fatalf("expected basis name, got %q", byName.Basis)
	}

	byAddr := allow.Permit(ContactRequest{Name: "", Addr: resolved})
	if byAddr.Allowed {
		t.Fatalf("same address written literally must be refused, but was allowed")
	}
	if byAddr.Reason != "out_of_scope" {
		t.Fatalf("expected reason out_of_scope, got %q", byAddr.Reason)
	}
}

// TestD1_BackwardCompatUnsetAllow: when ARTEX_ALLOW is unset, ARTEX_TARGETS feeds
// both, so an existing deployment behaves exactly as before.
func TestD1_BackwardCompatUnsetAllow(t *testing.T) {
	allow, err := Resolve([]string{"10.0.0.0/24", "host.internal"}, nil)
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	if !allow.PermitsName("host.internal") {
		t.Fatal("targets should feed allow when allow is unset")
	}
	if !allow.PermitsAddr(netip.MustParseAddr("10.0.0.7")) {
		t.Fatal("CIDR from targets should be permitted when allow is unset")
	}
}

func TestD1_AllowOverridesTargets(t *testing.T) {
	// When allow is set, the gate reads allow and nothing else.
	allow, err := Resolve([]string{"everything.internal"}, []string{"only.allowed"})
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	if allow.PermitsName("everything.internal") {
		t.Fatal("targets must not leak into the gate when allow is set")
	}
	if !allow.PermitsName("only.allowed") {
		t.Fatal("allow entry should be permitted")
	}
}

func TestD1_Shapes(t *testing.T) {
	allow, err := ParseAllow([]string{
		"exact.example",
		".suffix.example",
		"*.wild.example",
		"203.0.113.9",
		"198.51.100.0/24",
	})
	if err != nil {
		t.Fatalf("ParseAllow: %v", err)
	}
	cases := []struct {
		name string
		req  ContactRequest
		want bool
	}{
		{"exact name", ContactRequest{Name: "exact.example"}, true},
		{"exact name uppercase", ContactRequest{Name: "EXACT.EXAMPLE"}, true},
		{"exact name trailing dot", ContactRequest{Name: "exact.example."}, true},
		{"suffix child", ContactRequest{Name: "a.suffix.example"}, true},
		{"suffix apex", ContactRequest{Name: "suffix.example"}, true},
		{"wild child", ContactRequest{Name: "x.wild.example"}, true},
		{"unknown name", ContactRequest{Name: "nope.example"}, false},
		{"exact addr", ContactRequest{Addr: netip.MustParseAddr("203.0.113.9")}, true},
		{"cidr addr", ContactRequest{Addr: netip.MustParseAddr("198.51.100.42")}, true},
		{"cidr miss", ContactRequest{Addr: netip.MustParseAddr("198.51.101.1")}, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := allow.Permit(c.req).Allowed; got != c.want {
				t.Fatalf("Permit(%+v)=%v want %v", c.req, got, c.want)
			}
		})
	}
}

func TestD1_EmptyFailsClosed(t *testing.T) {
	allow, err := ParseAllow(nil)
	if err != nil {
		t.Fatalf("ParseAllow: %v", err)
	}
	if !allow.Empty() {
		t.Fatal("expected empty")
	}
	if allow.Permit(ContactRequest{Name: "anything", Addr: netip.MustParseAddr("1.2.3.4")}).Allowed {
		t.Fatal("empty allow-list must permit nothing")
	}
}

func TestD1_BadEntryErrors(t *testing.T) {
	if _, err := ParseAllow([]string{"10.0.0.0/999"}); err == nil {
		t.Fatal("expected error on bad CIDR")
	}
}

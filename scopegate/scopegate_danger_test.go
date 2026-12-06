package scopegate

import "testing"

// TestDangerousTargetsBlockedEvenInScope proves the unconditional safety net:
// cloud IMDS, link-local and (by default) loopback are refused even when the
// operator has put them in the allow-scope and the gate is enabled (design §4.2).
func TestDangerousTargetsBlockedEvenInScope(t *testing.T) {
	g := New()
	g.SetEnabled(true)
	// Deliberately put the dangerous targets IN scope — they must still be denied.
	g.Load([]Entry{
		{Kind: "ip", Value: "169.254.169.254"},
		{Kind: "cidr", Value: "169.254.0.0/16"},
		{Kind: "ip", Value: "127.0.0.1"},
		{Kind: "host", Value: "metadata.google.internal"},
	})
	blocked := []string{
		"169.254.169.254",          // AWS/GCP IMDS
		"169.254.169.254:80",       // with port
		"169.254.10.20",            // link-local range
		"127.0.0.1",                // loopback (default off)
		"127.9.9.9",                // loopback range
		"localhost",                // loopback by name
		"[::1]",                    // IPv6 loopback
		"metadata.google.internal", // GCP metadata by name
		"[fd00:ec2::254]",          // IPv6 IMDS
	}
	for _, h := range blocked {
		if ok, reason := g.Allow(h); ok {
			t.Errorf("Allow(%q) = allowed, want BLOCKED (unconditional safety net); reason=%q", h, reason)
		}
	}
}

// TestLoopbackToggle proves loopback is blocked by default and only reachable
// when the explicit self-test affordance is enabled, while IMDS/link-local stay
// blocked regardless of that affordance.
func TestLoopbackToggle(t *testing.T) {
	g := New()
	g.SetEnabled(true)
	g.Load([]Entry{{Kind: "ip", Value: "127.0.0.1"}, {Kind: "ip", Value: "169.254.169.254"}})

	if ok, _ := g.Allow("127.0.0.1"); ok {
		t.Fatal("loopback must be blocked by default")
	}
	g.SetAllowLoopback(true)
	if ok, reason := g.Allow("127.0.0.1"); !ok {
		t.Fatalf("with allowLoopback, in-scope loopback must be allowed; got reason=%q", reason)
	}
	// IMDS stays blocked even with the loopback affordance on.
	if ok, _ := g.Allow("169.254.169.254"); ok {
		t.Fatal("IMDS must stay blocked regardless of the loopback affordance")
	}
	if !g.Status().AllowLoopback {
		t.Fatal("Status should report AllowLoopback=true")
	}
}

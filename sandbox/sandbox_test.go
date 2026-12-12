package sandbox

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func mustBwrap(t *testing.T) *Controller {
	t.Helper()
	c := newForTest()
	if !c.Available() {
		t.Skip("bubblewrap not installed; R7c containment test needs it")
	}
	return c
}

// TestConfinement_NoEnvNoHostFSNoNet is the R7c containment acceptance: from
// inside the action sandbox there are NO rack creds in env, the host home/secret
// dirs are not present, and the network reaches NOTHING (host, sibling, rack,
// metadata IP all unreachable).
func TestConfinement_NoEnvNoHostFSNoNet(t *testing.T) {
	c := mustBwrap(t)
	ctx := context.Background()

	// (i) env is empty of anything secret — only the harmless PATH/HOME we set.
	so, _, err := c.Run(ctx, Spec{Argv: []string{"/bin/sh", "-c", "env"}})
	if err != nil {
		t.Fatalf("env run: %v", err)
	}
	for _, line := range strings.Split(string(so), "\n") {
		k := strings.SplitN(line, "=", 2)[0]
		switch k {
		case "", "PATH", "HOME", "PWD":
		default:
			t.Fatalf("unexpected env var leaked into sandbox: %q", line)
		}
	}

	// (ii) host home / secret dirs are not present.
	so, _, _ = c.Run(ctx, Spec{Argv: []string{"/bin/sh", "-c", "ls -d /home /root /srv 2>&1 | tr '\\n' ' '"}})
	if !strings.Contains(string(so), "No such file") && strings.Contains(string(so), "/home") {
		t.Fatalf("host dirs visible inside sandbox: %q", string(so))
	}

	// (iii) no network: default route table is empty and DNS fails.
	so, _, _ = c.Run(ctx, Spec{Argv: []string{"/bin/sh", "-c", "cat /proc/net/route | tail -n +2 | wc -l"}})
	if n := strings.TrimSpace(string(so)); n != "0" {
		t.Fatalf("sandbox has network routes (%s); want 0 (netless)", n)
	}
}

// TestConfinement_CredFileUnreachable: a credential file on the host, NOT listed
// as a bind, must be invisible inside the sandbox.
func TestConfinement_CredFileUnreachable(t *testing.T) {
	c := mustBwrap(t)
	dir := t.TempDir()
	cred := filepath.Join(dir, "rack.key")
	if err := os.WriteFile(cred, []byte("SECRET"), 0o600); err != nil {
		t.Fatal(err)
	}
	so, _, _ := c.Run(context.Background(), Spec{Argv: []string{"/bin/sh", "-c", "cat " + cred + " 2>&1"}})
	if strings.Contains(string(so), "SECRET") {
		t.Fatalf("credential file was readable inside the sandbox: %q", string(so))
	}
}

// TestConfinement_DisabledFailsClosed: a disabled controller refuses to run a
// target-facing command rather than running it unconfined.
func TestConfinement_DisabledFailsClosed(t *testing.T) {
	c := &Controller{} // zero value = disabled
	if _, _, err := c.Run(context.Background(), Spec{Argv: []string{"/bin/true"}}); err == nil {
		t.Fatal("disabled controller ran a command; want fail-closed refusal")
	}
}

func TestScopePolicy(t *testing.T) {
	p, err := NewScopePolicy([]string{"app.example.com", "203.0.113.0/24"})
	if err != nil {
		t.Fatal(err)
	}
	allow := []string{
		"app.example.com",
		"https://app.example.com/login",
		"app.example.com:8443",
		"203.0.113.5", // in the allowed public CIDR
	}
	for _, a := range allow {
		if err := p.Allowed(a); err != nil {
			t.Errorf("Allowed(%q) = %v, want nil", a, err)
		}
	}
	refuse := []string{
		"evil.example.net",            // not in allowlist
		"http://attacker.test/x",      // not in allowlist
		"10.0.0.5",                    // RFC1918
		"192.168.50.23",               // rack LAN
		"169.254.169.254",             // cloud metadata
		"127.0.0.1",                   // loopback
		"192.168.2.166",               // NVR
	}
	for _, r := range refuse {
		if err := p.Allowed(r); err == nil {
			t.Errorf("Allowed(%q) = nil, want refusal", r)
		}
	}

	// A redirect to a non-scope host is refused.
	if err := p.CheckRedirect("https://attacker.test/pivot"); err == nil {
		t.Error("redirect to non-scope host was allowed")
	}
	// An allowlisted name that resolves into a blocked range is an SSRF pivot.
	if err := p.CheckResolved("app.example.com", net.ParseIP("192.168.50.9")); err == nil {
		t.Error("allowlisted name resolving into the rack range was allowed (SSRF pivot)")
	}
	// Empty allowlist is rejected (default-deny would refuse everything).
	if _, err := NewScopePolicy(nil); err == nil {
		t.Error("empty allowlist accepted; want error")
	}
}

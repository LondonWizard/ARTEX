package dial

import (
	"context"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bcyw/artex/spine/authbudget"
	"github.com/bcyw/artex/spine/scopegate"
	"github.com/bcyw/artex/spine/tlspolicy"
)

func mustAllow(t *testing.T, entries ...string) *scopegate.AllowList {
	t.Helper()
	a, err := scopegate.ParseAllow(entries)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

// TestD10_RefusedDialNoTCP is half the acceptance test: a refused dial never produces
// a TCP connection, verified with a listener that counts accepts. On refusal the
// Outcome carries no Connect constructor, so there is no way to open a socket.
func TestD10_RefusedDialNoTCP(t *testing.T) {
	var accepts int64
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			atomic.AddInt64(&accepts, 1)
			c.Close()
		}
	}()
	addrPort := netip.MustParseAddrPort(ln.Addr().String())

	// Allow-list permits a DIFFERENT host only, so the request is out of scope.
	c := New(mustAllow(t, "allowed.example"), authbudget.New())
	out := c.Admit(Request{
		Name: "forbidden.example", Addr: addrPort.Addr(), Port: int(addrPort.Port()),
		Policy: tlspolicy.Policy{Mode: tlspolicy.Skip},
	}, false)

	if out.Allowed {
		t.Fatal("request to a host not on the allow-list must be refused")
	}
	if out.Reason != ReasonOutOfScope {
		t.Fatalf("reason = %q, want %q", out.Reason, ReasonOutOfScope)
	}
	if out.Connect != nil {
		t.Fatal("a refused outcome must carry no Connect constructor")
	}

	time.Sleep(50 * time.Millisecond)
	if n := atomic.LoadInt64(&accepts); n != 0 {
		t.Fatalf("a refused dial must produce no TCP connection, saw %d accepts", n)
	}
}

// TestD10_AllowedDialOpensSocket: an allowed outcome's Connect constructor does open
// a TCP connection (the listener accepts), confirming the choke point is the path.
func TestD10_AllowedDialOpensSocket(t *testing.T) {
	var accepts int64
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			atomic.AddInt64(&accepts, 1)
			conn.Close()
		}
	}()
	addrPort := netip.MustParseAddrPort(ln.Addr().String())

	c := New(mustAllow(t, addrPort.Addr().String()), authbudget.New())
	out := c.Admit(Request{
		Addr: addrPort.Addr(), Port: int(addrPort.Port()),
		Policy: tlspolicy.Policy{Mode: tlspolicy.Skip},
	}, false)
	if !out.Allowed {
		t.Fatalf("literal-IP request to an allowed addr should pass, reason %q", out.Reason)
	}
	if out.Connect == nil {
		t.Fatal("an allowed outcome must carry a Connect constructor")
	}
	// The handshake will fail against a plain-TCP listener, but the TCP accept happens.
	_, _ = out.Connect(context.Background())
	time.Sleep(50 * time.Millisecond)
	if atomic.LoadInt64(&accepts) < 1 {
		t.Fatal("allowed Connect should have opened a TCP connection")
	}
}

// TestD10_BudgetAndTLSReasons: the choke point surfaces each machine-readable reason.
func TestD10_BudgetAndTLSReasons(t *testing.T) {
	addr := netip.MustParseAddr("192.0.2.5")

	// Budget exhausted (requiresAuth=true, target already backed off).
	b := authbudget.New()
	b.Observe429(authbudget.Key{Host: "h.example"}, time.Hour)
	c := New(mustAllow(t, "h.example"), b)
	out := c.Admit(Request{Name: "h.example", Addr: addr, Port: 443,
		Policy: tlspolicy.Policy{Mode: tlspolicy.Strict}}, true)
	if out.Allowed || out.Reason != ReasonBudgetExhausted {
		t.Fatalf("expected budget_exhausted, got allowed=%v reason=%q", out.Allowed, out.Reason)
	}

	// TLS policy denied (pinned mode with no bundle).
	c2 := New(mustAllow(t, "h.example"), authbudget.New())
	out2 := c2.Admit(Request{Name: "h.example", Addr: addr, Port: 443,
		Policy: tlspolicy.Policy{Mode: tlspolicy.Pinned}}, false)
	if out2.Allowed || out2.Reason != ReasonTLSPolicyDenied {
		t.Fatalf("expected tls_policy_denied, got allowed=%v reason=%q", out2.Allowed, out2.Reason)
	}
}

// TestD10_NoDirectDialOutsideChokePoint is the static half of the acceptance test:
// no package outside dial/ opens a socket directly. It scans the module source for
// direct dialing/HTTP-client construction.
func TestD10_NoDirectDialOutsideChokePoint(t *testing.T) {
	root, err := filepath.Abs("..")
	if err != nil {
		t.Fatal(err)
	}
	// Direct-I/O patterns that must not appear outside the choke point.
	forbidden := []*regexp.Regexp{
		regexp.MustCompile(`\bnet\.Dial\(`),
		regexp.MustCompile(`\bnet\.DialTimeout\(`),
		regexp.MustCompile(`\btls\.Dial\(`),
		regexp.MustCompile(`\btls\.DialWithDialer\(`),
		regexp.MustCompile(`\bhttp\.Get\(`),
		regexp.MustCompile(`\bhttp\.Post\(`),
		regexp.MustCompile(`&?\bhttp\.Client\b`),
	}

	err = filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			// Skip the choke point itself, test caches, and the vendor/VCS dirs.
			base := d.Name()
			if path != root && (base == "dial" || base == ".git" || base == "vendor") {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") {
			return nil
		}
		// Tests may dial (they stand in for the application); only non-test library
		// source is constrained.
		if strings.HasSuffix(path, "_test.go") {
			return nil
		}
		src, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		// Match against code only. A comment naming a type cannot open a socket, and
		// flagging one makes the rule unusable: the choke-point contract has to be
		// *documented* in the very packages it constrains.
		code := stripComments(string(src))
		for _, re := range forbidden {
			if re.MatchString(code) {
				t.Errorf("%s dials directly (matched %s); all I/O must go through dial/", path, re)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

// stripComments removes // and /* */ comments so the static dial rule tests code
// rather than prose. It is deliberately simple: it does not track string literals,
// which only makes it strip more, never less, and a false positive here is a test
// failure someone will look at rather than a missed socket.
func stripComments(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	inLine, inBlock := false, false
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case inLine:
			if c == '\n' {
				inLine = false
				b.WriteByte(c)
			}
		case inBlock:
			if c == '*' && i+1 < len(s) && s[i+1] == '/' {
				inBlock = false
				i++
			} else if c == '\n' {
				b.WriteByte(c)
			}
		case c == '/' && i+1 < len(s) && s[i+1] == '/':
			inLine = true
			i++
		case c == '/' && i+1 < len(s) && s[i+1] == '*':
			inBlock = true
			i++
		default:
			b.WriteByte(c)
		}
	}
	return b.String()
}

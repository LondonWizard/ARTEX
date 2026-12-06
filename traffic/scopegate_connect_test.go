package traffic

import (
	"crypto/tls"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bcyw/artex/scopegate"
)

// countingTarget is a bare TCP listener that counts every connection it accepts.
// A single accepted connection means bytes egressed to the (fake) target — the
// precise signal the HTTPS pre-gate leak produced (arav measured a full TCP+TLS
// session reaching example.com:443 before the gate refused).
func countingTarget(t *testing.T) (addr string, accepted *int64, stop func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("target listen: %v", err)
	}
	var c int64
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			atomic.AddInt64(&c, 1)
			conn.Close()
		}
	}()
	return ln.Addr().String(), &c, func() { ln.Close() }
}

// freeAddr returns a currently-free loopback address for the proxy to bind.
func freeAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("free port: %v", err)
	}
	a := ln.Addr().String()
	ln.Close()
	return a
}

func startProxy(t *testing.T, g *scopegate.Gate) *Traffic {
	t.Helper()
	tr, err := Open(t.TempDir(), freeAddr(t))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	tr.SetGate(g)
	go func() { _ = tr.Start() }()
	hostport := strings.TrimPrefix(tr.ProxyAddr(), "http://")
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if c, err := net.DialTimeout("tcp", hostport, 200*time.Millisecond); err == nil {
			c.Close()
			return tr
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatal("proxy did not become ready")
	return nil
}

func proxyClient(tr *Traffic) *http.Client {
	pu, _ := url.Parse(tr.ProxyAddr())
	return &http.Client{
		Timeout: 4 * time.Second,
		Transport: &http.Transport{
			Proxy:           http.ProxyURL(pu),
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
			DialContext:     (&net.Dialer{Timeout: 2 * time.Second}).DialContext,
		},
	}
}

// TestScopeGateHTTPSConnectNoLeak is the regression for the HTTPS pre-gate leak.
// An out-of-scope HTTPS CONNECT (and plain-HTTP request) must reach the target
// with ZERO upstream packets — the scope decision is made on the CONNECT line,
// before any upstream dial. The positive control proves the counter can observe
// egress at all, so a zero in the denied case is a real block, not a dead test.
func TestScopeGateHTTPSConnectNoLeak(t *testing.T) {
	target, accepted, stop := countingTarget(t)
	defer stop()

	// DENY: gate enabled, allow-scope does not include the target host.
	// The stand-in target is on loopback, so we enable the self-test loopback
	// affordance — this makes the denial below purely a scope decision (not the
	// unconditional loopback safety net), which is what this regression exercises.
	g := scopegate.New()
	g.SetEnabled(true)
	g.SetAllowLoopback(true)
	g.Load([]scopegate.Entry{{Kind: "host", Value: "allowed.example"}})

	tr := startProxy(t, g)
	defer tr.Close()
	cl := proxyClient(tr)

	// Out-of-scope HTTPS CONNECT: must be refused before the upstream dial.
	if _, err := cl.Get("https://" + target + "/"); err == nil {
		t.Fatal("out-of-scope HTTPS CONNECT was not refused")
	}
	// Out-of-scope plain HTTP: also refused, also zero egress.
	if resp, err := cl.Get("http://" + target + "/"); err == nil {
		resp.Body.Close()
	}

	time.Sleep(200 * time.Millisecond) // let any stray dial land before we read
	if n := atomic.LoadInt64(accepted); n != 0 {
		t.Fatalf("out-of-scope target saw %d upstream connection(s), want 0 (HTTPS pre-gate leak)", n)
	}
	if b := tr.BlockedCount(); b == 0 {
		t.Fatal("scope gate recorded 0 blocks; expected the out-of-scope requests to be counted")
	}

	// POSITIVE CONTROL: allow the target; the dial MUST now reach it.
	thost, _, _ := net.SplitHostPort(target)
	g.Load([]scopegate.Entry{{Kind: "ip", Value: thost}})
	_, _ = cl.Get("https://" + target + "/") // TLS fails at the fake target, but the TCP dial lands
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) && atomic.LoadInt64(accepted) == 0 {
		time.Sleep(50 * time.Millisecond)
	}
	if n := atomic.LoadInt64(accepted); n == 0 {
		t.Fatal("positive control: in-scope target saw 0 connections — the test cannot observe egress")
	}
}

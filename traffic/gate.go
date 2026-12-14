package traffic

import (
	"context"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/bcyw/artex/scopegate"
	mproxy "github.com/lqqyt2423/go-mitmproxy/proxy"
)

// EgressIdentity is what a target sees of us: the egress source IP (the address
// the target's logs record as the client), the stable User-Agent we stamp, the
// upstream egress proxy descriptor (empty = direct dial) and when it was
// resolved. It is what makes a finding reproducible from the company's side —
// they can grep their logs for this IP + UA at the recorded time.
type EgressIdentity struct {
	IP         string    `json:"egress_ip"`
	UserAgent  string    `json:"user_agent"`
	Upstream   string    `json:"upstream"`
	ResolvedAt time.Time `json:"resolved_at"`
}

// SetGate wires the process-wide authorization gate. Safe to call before the
// proxy starts. Nil disables gating (legacy behaviour: record, do not block).
func (t *Traffic) SetGate(g *scopegate.Gate) { t.gate = g }

// Gate returns the wired gate (may be nil).
func (t *Traffic) Gate() *scopegate.Gate { return t.gate }

// BlockedCount returns how many requests the scope gate has refused.
func (t *Traffic) BlockedCount() int64 { return t.blocked.Load() }

// SetEgressIdentity stores a resolved egress identity for annotation.
func (t *Traffic) SetEgressIdentity(e EgressIdentity) { t.egress.Store(&e) }

// EgressInfo returns the current egress identity (zero value if unresolved).
func (t *Traffic) EgressInfo() EgressIdentity {
	if e := t.egress.Load(); e != nil {
		return *e
	}
	return EgressIdentity{}
}

// egressAnnotation returns the X-ARTEX-* annotation lines appended to a stored
// request head so the capture carries, in-band, how the company can find it in
// their own logs. Annotation only — not sent on the wire.
func (t *Traffic) egressAnnotation(now time.Time) string {
	var b strings.Builder
	e := t.EgressInfo()
	if e.IP != "" {
		b.WriteString("X-ARTEX-Egress-IP: ")
		b.WriteString(e.IP)
		b.WriteByte('\n')
	}
	if e.Upstream != "" {
		b.WriteString("X-ARTEX-Egress-Upstream: ")
		b.WriteString(e.Upstream)
		b.WriteByte('\n')
	}
	b.WriteString("X-ARTEX-Captured-UTC: ")
	b.WriteString(now.UTC().Format(time.RFC3339))
	b.WriteByte('\n')
	return b.String()
}

// Requestheaders is the authorization + instrumentation chokepoint. It fires for
// every intercepted request before it is sent upstream. A request to a host that
// is not in the explicit allow-scope (or when attack egress is globally off) is
// answered locally with a 403 and NEVER leaves the box. An allowed request has a
// stable identifiable User-Agent stamped on it so the company can find it later.
func (s *sink) Requestheaders(f *mproxy.Flow) {
	if f == nil || f.Request == nil || f.Request.URL == nil {
		return
	}
	host := f.Request.URL.Hostname()
	g := s.t.gate
	if g != nil {
		if g.Strict() {
			for k := range f.Request.Header {
				if strings.HasPrefix(strings.ToLower(k), "x-artex-") {
					f.Request.Header.Del(k)
				}
			}
		}
		if ok, reason := g.Allow(host); !ok {
			s.t.blocked.Add(1)
			body := fmt.Sprintf("ARTEX scope gate: request to %q refused — %s\n", host, reason)
			f.Response = &mproxy.Response{
				StatusCode: 403,
				Header: http.Header{
					"Content-Type":         {"text/plain; charset=utf-8"},
					"X-ARTEX-Scope-Block":  {host},
					"X-ARTEX-Block-Reason": {reason},
				},
				Body: []byte(body),
			}
			// Log sparsely-ish: every block is security-relevant, but a scan of a
			// large out-of-scope space could be noisy. One line per block is
			// acceptable and auditable; downstream log rate-limiting can trim it.
			log.Printf("[scopegate] BLOCK %s %s: %s", f.Request.Method, host, reason)
			return
		}
		// Allowed: stamp the stable identifiable User-Agent unless the worker asked
		// to keep its own (deliberate UA for a UA-sensitive test) via X-ARTEX-UA-Keep.
		if ua := g.UserAgent(); ua != "" {
			if f.Request.Header.Get("X-ARTEX-UA-Keep") != "" {
				f.Request.Header.Del("X-ARTEX-UA-Keep")
			} else {
				f.Request.Header.Set("User-Agent", ua)
			}
		}
		injectRequiredHeaders(host, f.Request.Header.Set)
		if g.Strict() {
			// Required-header configuration is operator-controlled, but it must
			// not re-introduce internal correlation/identity headers after the
			// first scrub.
			for k := range f.Request.Header {
				if strings.HasPrefix(strings.ToLower(k), "x-artex-") {
					f.Request.Header.Del(k)
				}
			}
		}
		if !loadHostLimiter().waitHost(host) {
			f.Response = &mproxy.Response{StatusCode: 429, Header: http.Header{"Content-Type": {"text/plain"}, "X-ARTEX-Rate-Limit": {host}},
				Body: []byte("ARTEX politeness limiter: per-host rate cap reached (ARTEX_HOST_RPS); slow down\n")}
			return
		}
	}
}

// ResolveEgress best-effort discovers the egress source IP a target would see,
// by asking an external echo service THROUGH the same upstream egress proxy the
// recording proxy uses (so a VPN/relay exit is reported, not the box LAN IP).
// It does not touch the recording proxy or the gate. On failure the egress IP is
// left empty and the report says so honestly rather than inventing one.
func (t *Traffic) ResolveEgress(ctx context.Context, ua string) EgressIdentity {
	e := EgressIdentity{UserAgent: ua, ResolvedAt: time.Now().UTC()}
	up := t.upstream.Load()
	tr := &http.Transport{}
	if up != nil {
		e.Upstream = up.Redacted()
		u := *up
		tr.Proxy = func(*http.Request) (*url.URL, error) { return &u, nil }
	}
	cl := &http.Client{Timeout: 10 * time.Second, Transport: tr}
	for _, echo := range []string{"https://api.ipify.org", "https://ifconfig.me/ip", "https://ipinfo.io/ip"} {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, echo, nil)
		if err != nil {
			continue
		}
		req.Header.Set("User-Agent", ua)
		resp, err := cl.Do(req)
		if err != nil {
			continue
		}
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 128))
		resp.Body.Close()
		if ip := net.ParseIP(strings.TrimSpace(string(b))); ip != nil {
			e.IP = ip.String()
			break
		}
	}
	t.SetEgressIdentity(e)
	if e.IP == "" {
		log.Printf("[egress] could not resolve egress IP (reports will say 'egress IP not resolved')")
	} else {
		log.Printf("[egress] resolved egress source IP %s (upstream=%q, UA=%q)", e.IP, e.Upstream, ua)
	}
	return e
}

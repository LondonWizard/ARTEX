package server

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	pgdb "github.com/bcyw/artex/db"
)

// Host-side automatic unlinked-route discovery (leg-4 item 1). Leg 3 proved the
// tier-3 gap is DISCOVERY: on most blind apps ARTEX never sends a single request
// to an unlinked entry route, and the opt-in route-inference skill (which the
// LLM must choose to invoke) did not move the needle -- it was used 1-5x per run
// and changed nothing. This runs discovery HOST-SIDE, once per in-scope host
// after its linked surface is mapped, with no LLM opt-in: generate routegen
// candidates from the host's own observed traffic, probe them through the SAME
// recording proxy (so they are scope-gated, per-host rate-limited, UA-stamped,
// research-header-injected and recorded for free), and feed every live route
// back as an endpoint asset the planner must cover. The planner then sees new
// untested in-scope surface and schedules workers against it -- exactly how a
// worker-discovered endpoint already enters the plan.
//
// Everything here is GENERIC: routegen names a vocabulary, never a specific
// target. ARTEX_ROUTE_DISCOVERY=0 disables it (the A arm of an A/B).

const discoveryPollInterval = 20 * time.Second

func discoveryEnabled() bool { return strings.TrimSpace(os.Getenv("ARTEX_ROUTE_DISCOVERY")) != "0" }

func envInt(name string, def int) int {
	if v, err := strconv.Atoi(strings.TrimSpace(os.Getenv(name))); err == nil && v > 0 {
		return v
	}
	return def
}

// discoveryLoop is the per-task goroutine (registered beside plannerLoop/
// workerLoop). It wakes periodically, and for every in-scope host whose linked
// surface is mapped (>= min distinct observed routes) runs ONE discovery pass,
// then nudges the planner so the new endpoints are planned.
func (e *Engine) discoveryLoop(ctx context.Context, t *Task) {
	if !discoveryEnabled() {
		return
	}
	// Discovery needs the recording proxy: it is both the scope/rate/header
	// chokepoint and how probes are recorded so the planner (and the scorer's
	// gateway log) sees them. No capture -> no safe discovery.
	if e.m.Traffic() == nil || !e.m.TrafficEnabled() || e.m.ProxyAddr() == "" {
		return
	}
	minPaths := envInt("ARTEX_DISCOVERY_MIN_PATHS", 5)
	tick := time.NewTicker(discoveryPollInterval)
	defer tick.Stop()
	done := map[string]bool{}
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
		if e.IsPaused(t.ID) || e.IsDeleting(t.ID) || e.isSettling(t.ID) {
			continue
		}
		if isTerminalStatus(t.lifecycleSnapshot().Status) {
			return
		}
		if p, _ := e.snapshotFor(t); p == nil {
			continue // idle until an LLM is configured
		}
		for _, h := range e.discoveryEligibleHosts(minPaths, done) {
			if ctx.Err() != nil {
				return
			}
			if e.IsPaused(t.ID) || e.IsDeleting(t.ID) {
				break
			}
			done[h] = true // one pass per host, even if it yields nothing
			if n := e.runDiscoveryPass(ctx, t, h); n > 0 {
				t.Notify()
			}
		}
	}
}

// discoveryEligibleHosts returns in-scope hosts with enough observed route
// shapes to call their linked surface "mapped", excluding hosts already passed.
func (e *Engine) discoveryEligibleHosts(minPaths int, done map[string]bool) []string {
	tr := e.m.Traffic()
	if tr == nil || tr.DB() == nil {
		return nil
	}
	rows, err := tr.DB().Query(`SELECT host, COUNT(DISTINCT COALESCE(NULLIF(url_template,''), url)) AS n
		FROM exchanges WHERE host <> '' GROUP BY host`)
	if err != nil {
		return nil
	}
	defer rows.Close()
	var hosts []string
	for rows.Next() {
		var h string
		var n int
		if rows.Scan(&h, &n) != nil {
			continue
		}
		h = strings.ToLower(strings.TrimSpace(h))
		if h == "" || done[h] || n < minPaths {
			continue
		}
		if e.m.scopeGate != nil {
			if ok, _ := e.m.scopeGate.Allow(h); !ok {
				continue
			}
		}
		hosts = append(hosts, h)
	}
	return hosts
}

// observedForHost reads the host's observed URLs (routegen input) and the scheme
// to probe with.
func (e *Engine) observedForHost(host string) (urls []string, scheme string) {
	scheme = "https"
	tr := e.m.Traffic()
	if tr == nil || tr.DB() == nil {
		return nil, scheme
	}
	rows, err := tr.DB().Query(`SELECT DISTINCT url FROM exchanges WHERE host = ? AND url <> '' LIMIT 3000`, host)
	if err != nil {
		return nil, scheme
	}
	defer rows.Close()
	sawHTTP := false
	for rows.Next() {
		var u string
		if rows.Scan(&u) != nil {
			continue
		}
		urls = append(urls, u)
		if strings.HasPrefix(u, "http://") {
			sawHTTP = true
		} else if strings.HasPrefix(u, "https://") {
			sawHTTP = false
		}
	}
	if sawHTTP && !anyHasPrefix(urls, "https://") {
		scheme = "http"
	}
	return urls, scheme
}

func anyHasPrefix(ss []string, p string) bool {
	for _, s := range ss {
		if strings.HasPrefix(s, p) {
			return true
		}
	}
	return false
}

// runDiscoveryPass generates candidates for one host, probes them through the
// recording proxy, and records every live route as an endpoint asset. Returns
// the number of new routes recorded.
func (e *Engine) runDiscoveryPass(ctx context.Context, t *Task, host string) int {
	maxCands := envInt("ARTEX_DISCOVERY_MAX", 1500)
	conc := envInt("ARTEX_DISCOVERY_CONCURRENCY", 6)
	observed, scheme := e.observedForHost(host)
	if len(observed) == 0 {
		return 0
	}
	cands := routegenCandidates(observed, maxCands)
	if len(cands) == 0 {
		return 0
	}
	client := e.discoveryClient()
	if client == nil {
		return 0
	}
	base := scheme + "://" + host
	// Wildcard baseline: if an unknown path returns 2xx/3xx the host is a
	// catch-all and status alone cannot mean "exists"; fall back to size.
	wStatus, wLen, wErr := discoveryProbe(ctx, client, base+"/zz-"+randToken()+"-"+randToken())
	catchAll := wStatus >= 200 && wStatus < 400
	log.Printf("[discovery] task %s host %s: proxy=%q ca=%v scheme=%s baseline status=%d err=%q", t.ID, host, e.m.ProxyAddr(), e.m.ProxyCACert() != "", scheme, wStatus, wErr)
	taskID, _ := strconv.ParseInt(t.ID, 10, 64)

	var mu sync.Mutex
	var wg sync.WaitGroup
	sem := make(chan struct{}, conc)
	hits, probed := 0, 0
	var sampleErr string
	var sample2xx string
	for _, c := range cands {
		if ctx.Err() != nil {
			break
		}
		wg.Add(1)
		sem <- struct{}{}
		go func(c string) {
			defer wg.Done()
			defer func() { <-sem }()
			u := base + "/" + c
			st, ln, errs := discoveryProbe(ctx, client, u)
			mu.Lock()
			probed++
			if errs != "" && sampleErr == "" {
				sampleErr = errs
			}
			if st != 0 && st != 404 && sample2xx == "" {
				sample2xx = fmt.Sprintf("%s->%d", c, st)
			}
			mu.Unlock()
			if !discoveryHit(st, ln, catchAll, wLen) {
				return
			}
			if _, err := e.m.assets.UpsertEndpoint(pgdb.UpsertEndpointReq{URL: u, Method: "GET", TaskID: taskID}); err != nil {
				return
			}
			_ = e.m.assets.AddAutoScope(taskID, "endpoint", "", u, "") // host already scoped; belt-and-suspenders
			mu.Lock()
			hits++
			mu.Unlock()
		}(c)
	}
	wg.Wait()
	log.Printf("[discovery] task %s host %s: %d candidates, %d probed, %d live routes (catch-all=%v) sampleErr=%q sample2xx=%q", t.ID, host, len(cands), probed, hits, catchAll, sampleErr, sample2xx)
	return hits
}

// discoveryClient builds an http.Client routed through the recording proxy and
// trusting its MITM CA (same shape as the http tool's transport).
func (e *Engine) discoveryClient() *http.Client {
	addr := e.m.ProxyAddr()
	if addr == "" {
		return nil
	}
	// ProxyAddr may be returned either bare ("127.0.0.1:8788") or with a scheme
	// ("http://127.0.0.1:8788"); only add http:// when it is missing, else the
	// doubled scheme makes Go try to resolve a host literally named "http".
	if !strings.Contains(addr, "://") {
		addr = "http://" + addr
	}
	pu, err := url.Parse(addr)
	if err != nil {
		return nil
	}
	tr := &http.Transport{
		Proxy:               http.ProxyURL(pu),
		MaxIdleConnsPerHost: 16,
		IdleConnTimeout:     30 * time.Second,
		TLSHandshakeTimeout: 15 * time.Second,
	}
	if ca := e.m.ProxyCACert(); ca != "" {
		if pem, err := os.ReadFile(ca); err == nil {
			pool := x509.NewCertPool()
			if pool.AppendCertsFromPEM(pem) {
				tr.TLSClientConfig = &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
			}
		}
	}
	// Do NOT follow redirects: a 301/302 is itself an existence signal.
	return &http.Client{Transport: tr, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

// discoveryProbe issues one GET and returns (status, bodyLen, errString). status 0 = error.
func discoveryProbe(ctx context.Context, client *http.Client, u string) (int, int, string) {
	rctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(rctx, http.MethodGet, u, nil)
	if err != nil {
		return 0, 0, err.Error()
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, 0, err.Error()
	}
	defer resp.Body.Close()
	n, _ := io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
	return resp.StatusCode, int(n), ""
}

var discoveryInteresting = map[int]bool{
	200: true, 201: true, 202: true, 204: true,
	301: true, 302: true, 307: true, 308: true,
	400: true, 401: true, 403: true, 405: true, 409: true, 422: true,
}

// discoveryHit decides whether a probe response means "this route exists".
// 404 (and, on a catch-all host, any 2xx/3xx that looks like the baseline) is
// absent. 401/403/405/400/422 are strong existence signals even on a catch-all.
func discoveryHit(status, length int, catchAll bool, baseLen int) bool {
	if status == 0 || status == 404 || !discoveryInteresting[status] {
		return false
	}
	if catchAll && status >= 200 && status < 400 {
		// A catch-all returns 2xx/3xx for everything; only a materially different
		// body size distinguishes a real page from the catch-all response.
		d := length - baseLen
		if d < 0 {
			d = -d
		}
		return d > 64
	}
	return true
}

func randToken() string {
	b := make([]byte, 5)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

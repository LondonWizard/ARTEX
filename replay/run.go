package replay

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/bcyw/artex/oracle"
)

// Verdict of a whole replay.
type Verdict string

const (
	Reproduced    Verdict = "REPRODUCED"     // every run passed, control did not
	NotReproduced Verdict = "NOT_REPRODUCED" // at least one run failed its assertions
	ControlPassed Verdict = "CONTROL_PASSED" // the negative control ALSO satisfied the assertions -> not a proof
	Errored       Verdict = "ERROR"          // transport error, setup expectation failed, bad template
	NoControl     Verdict = "NO_CONTROL"     // runs passed but the bundle has no control; not acceptable for reporting
)

// Options configure the executor.
type Options struct {
	// Proxy routes every request (e.g. ARTEX's recording proxy, or a Mullvad
	// CONNECT proxy for a standalone triager). Empty = direct.
	Proxy string
	// CACertPEM trusts an extra CA (the recording proxy's MITM CA).
	CACertPEM []byte
	// InsecureTLS skips verification (only for lab targets).
	InsecureTLS bool
	// ExtraHeaders are added to every request (program-required headers).
	ExtraHeaders map[string]string
	// Vars override bundle vars.
	Vars map[string]string
	// StepTimeout bounds each request (default 30 s).
	StepTimeout time.Duration
	// BodyLimit caps how much of each response body is kept (default 2 MiB).
	BodyLimit int64
	// UserAgent overrides the default UA.
	UserAgent string
	// Watch lists strings (e.g. planted flags) searched for in every FULL
	// response body; matches are reported per phase in Result.WatchHits. Used by
	// the range scorer, since exchanges keep only a 1 KiB body head.
	Watch []string
	hits  *sync.Map // phase|watch -> true, set by Run
}

// Exchange is one executed request, recorded for evidence.
type Exchange struct {
	Phase      string            `json:"phase"` // setup|steps|control|race
	Step       string            `json:"step"`
	Method     string            `json:"method"`
	URL        string            `json:"url"`
	ReqHeaders map[string]string `json:"req_headers,omitempty"`
	ReqBody    string            `json:"req_body,omitempty"`
	Status     int               `json:"status"`
	RespHeader map[string]string `json:"resp_headers,omitempty"`
	BodySHA256 string            `json:"body_sha256"`
	BodyLen    int               `json:"body_len"`
	BodyHead   string            `json:"body_head"`
	ElapsedMS  int64             `json:"elapsed_ms"`
	Error      string            `json:"error,omitempty"`
	At         string            `json:"at"`
}

// AssertResult is the outcome of one assertion.
type AssertResult struct {
	Index  int    `json:"index"`
	Pass   bool   `json:"pass"`
	Detail string `json:"detail"`
}

// RunResult is one independent run.
type RunResult struct {
	Run       int            `json:"run"`
	Pass      bool           `json:"pass"`
	Error     string         `json:"error,omitempty"`
	Asserts   []AssertResult `json:"asserts"`
	Exchanges []Exchange     `json:"exchanges"`
	RaceWins  int            `json:"race_wins,omitempty"`
}

// Result is the full replay outcome.
type Result struct {
	Verdict     Verdict     `json:"verdict"`
	Reason      string      `json:"reason"`
	Runs        []RunResult `json:"runs"`
	Control     *RunResult  `json:"control,omitempty"`
	StartedAt   string      `json:"started_at"`
	FinishedAt  string      `json:"finished_at"`
	BundleSHA   string      `json:"bundle_sha256"`
	FreshJars   bool        `json:"fresh_identity"`
	EgressProxy string      `json:"egress_proxy,omitempty"`
	// WatchHits maps phase ("steps", "setup", "control", "race") to the watched
	// strings seen in that phase's response bodies.
	WatchHits map[string][]string `json:"watch_hits,omitempty"`
	// Trial carries the statistical predicate's arms and decision when the bundle
	// used a Trials block (nil otherwise).
	Trial *TrialResult `json:"trial,omitempty"`
}

// TrialResult records the two-arm statistical predicate (R1).
type TrialResult struct {
	Predicate       string  `json:"predicate"`         // oracle.TrialPredicateVersion
	N               int     `json:"n"`                 // trials per arm
	Concurrent      bool    `json:"concurrent"`        // marker arm fired concurrently
	MarkerWins      int     `json:"marker_wins"`       // successful marker trials
	ControlWins     int     `json:"control_wins"`      // successful control trials
	ControlRateHigh float64 `json:"control_rate_high"` // upper 97.5% bound on the control rate
	PValue          float64 `json:"p_value"`           // P(marker wins | control base rate)
	OracleVerdict   string  `json:"oracle_verdict"`    // oracle.Verdict (CONFIRMED/NOT_REPRODUCED/INCONCLUSIVE/SKIPPED)
}

// Run executes the bundle: Runs independent runs (each with fresh jars and
// fresh setup), then the control. It never panics on target behaviour.
func Run(ctx context.Context, b *Bundle, opt Options) *Result {
	if opt.StepTimeout <= 0 {
		opt.StepTimeout = 30 * time.Second
	}
	if opt.BodyLimit <= 0 {
		opt.BodyLimit = 2 << 20
	}
	raw, _ := json.Marshal(b)
	sum := sha256.Sum256(raw)
	res := &Result{StartedAt: now(), BundleSHA: hex.EncodeToString(sum[:]), FreshJars: true, EgressProxy: redactProxy(opt.Proxy)}
	opt.hits = &sync.Map{}
	defer func() {
		res.FinishedAt = now()
		opt.hits.Range(func(k, _ any) bool {
			phase, w, _ := strings.Cut(k.(string), "|")
			if res.WatchHits == nil {
				res.WatchHits = map[string][]string{}
			}
			res.WatchHits[phase] = append(res.WatchHits[phase], w)
			return true
		})
	}()

	tr, err := transport(opt)
	if err != nil {
		res.Verdict, res.Reason = Errored, err.Error()
		return res
	}
	if b.Trials != nil {
		runTrials(ctx, b, opt, tr, res)
		return res
	}
	runs := b.Runs
	if runs <= 0 {
		runs = 2
	}
	allPass := true
	for i := 1; i <= runs; i++ {
		rr := runOnce(ctx, b, b.Steps, "steps", opt, tr, i)
		res.Runs = append(res.Runs, rr)
		if rr.Error != "" {
			res.Verdict, res.Reason = Errored, fmt.Sprintf("run %d: %s", i, rr.Error)
			return res
		}
		if !rr.Pass {
			allPass = false
		}
	}
	if !allPass {
		res.Verdict, res.Reason = NotReproduced, "at least one run did not satisfy the assertions"
		return res
	}
	if b.Control == nil {
		res.Verdict, res.Reason = NoControl, "runs passed but the bundle has no negative control"
		return res
	}
	cb := *b
	cb.Race = nil // the control is a single, ordinary run
	cr := runOnce(ctx, &cb, b.Control.Steps, "control", opt, tr, 0)
	res.Control = &cr
	if cr.Error != "" {
		res.Verdict, res.Reason = Errored, "control: "+cr.Error
		return res
	}
	if cr.Pass {
		res.Verdict, res.Reason = ControlPassed, "the negative control also satisfied every assertion, so the assertions do not isolate the bug"
		return res
	}
	res.Verdict, res.Reason = Reproduced, fmt.Sprintf("%d/%d runs passed from fresh identities; control failed as required", runs, runs)
	return res
}

type runState struct {
	vars  map[string]string
	jars  map[string]http.CookieJar
	resp  map[string]*captured
	order []string
}

type captured struct {
	status int
	header http.Header
	body   []byte
	cookie map[string]string
}

func runOnce(ctx context.Context, b *Bundle, steps []Step, phase string, opt Options, tr *http.Transport, n int) RunResult {
	rr := RunResult{Run: n}
	st := &runState{vars: map[string]string{}, jars: map[string]http.CookieJar{}, resp: map[string]*captured{}}
	for k, v := range b.Vars {
		st.vars[k] = v
	}
	for k, v := range opt.Vars {
		st.vars[k] = v
	}
	st.vars["run"] = strconv.Itoa(n)
	st.vars["nonce"] = randHex(6) // stable within a run, fresh across runs
	if err := applyDerivations(st, b.Derive); err != nil {
		rr.Error = err.Error()
		return rr
	}
	for _, s := range b.Setup {
		ex, c, err := doPolled(ctx, b, s, "setup", st, opt, tr)
		rr.Exchanges = append(rr.Exchanges, ex...)
		if err != nil {
			rr.Error = fmt.Sprintf("setup %s: %v", s.Name, err)
			return rr
		}
		if s.Expect != nil {
			if ok, d := evalOne(*s.Expect, c, st); !ok {
				rr.Error = fmt.Sprintf("setup %s expectation failed: %s", s.Name, d)
				return rr
			}
		}
	}
	for _, s := range steps {
		if b.Race != nil && s.Name == b.Race.Step && phase == "steps" {
			wins, exs := race(ctx, b, s, st, opt, tr)
			rr.Exchanges = append(rr.Exchanges, exs...)
			rr.RaceWins = wins
			continue
		}
		ex, c, err := doPolled(ctx, b, s, phase, st, opt, tr)
		rr.Exchanges = append(rr.Exchanges, ex...)
		if err != nil {
			rr.Error = fmt.Sprintf("%s %s: %v", phase, s.Name, err)
			return rr
		}
		if s.Expect != nil {
			if ok, d := evalOne(*s.Expect, c, st); !ok {
				// A failed per-step expectation in the exploit path means the
				// exploit did not get where it claims to; that is a failed run,
				// not a transport error.
				rr.Asserts = append(rr.Asserts, AssertResult{Index: -1, Pass: false, Detail: "step " + s.Name + " expect: " + d})
				rr.Pass = false
				return rr
			}
		}
	}
	pass := true
	if b.Race != nil && phase == "steps" {
		won := rr.RaceWins >= b.Race.MinSuccess
		rr.Asserts = append(rr.Asserts, AssertResult{Index: -2, Pass: won, Detail: fmt.Sprintf("race: %d/%d satisfied, need %d", rr.RaceWins, b.Race.N, b.Race.MinSuccess)})
		pass = pass && won
	}
	for i, a := range b.Assert {
		target := a.Step
		if target == "" && len(st.order) > 0 {
			target = st.order[len(st.order)-1]
		}
		c := st.resp[target]
		if c == nil {
			rr.Asserts = append(rr.Asserts, AssertResult{Index: i, Pass: false, Detail: "no response for step " + target})
			pass = false
			continue
		}
		ok, d := evalOne(a, c, st)
		rr.Asserts = append(rr.Asserts, AssertResult{Index: i, Pass: ok, Detail: d})
		pass = pass && ok
	}
	rr.Pass = pass
	return rr
}

func race(ctx context.Context, b *Bundle, s Step, st *runState, opt Options, tr *http.Transport) (int, []Exchange) {
	attempts := b.Race.Attempts
	if attempts <= 0 {
		// A race that the hunter won on its own network can miss on a triager's:
		// give an unspecified race up to 3 tries (still one verdict per run).
		attempts = 3
	}
	var all []Exchange
	best := 0
	for a := 0; a < attempts && best < b.Race.MinSuccess; a++ {
		var mu sync.Mutex
		var wg sync.WaitGroup
		wins := 0
		start := make(chan struct{})
		for i := 0; i < b.Race.N; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				ex, c, err := do(ctx, b, s, "race", st, opt, tr)
				mu.Lock()
				defer mu.Unlock()
				all = append(all, ex)
				if err == nil {
					if ok, _ := evalOne(b.Race.Assertion, c, st); ok {
						wins++
					}
				}
			}()
		}
		close(start)
		wg.Wait()
		if wins > best {
			best = wins
		}
	}
	return best, all
}

// runTrials executes a statistical/differential predicate (R1): Setup + Steps
// establish state, then the Marker and Control steps are each fired N times and
// oracle.TrialSeparation decides whether the marker separates from the control
// beyond chance. It never hand-rolls the success test -- that is the trusted
// predicate's job. The whole-replay Verdict is Reproduced only on oracle
// CONFIRMED, so every downstream caller (gate, Skeptic, exporter) is unchanged.
func runTrials(ctx context.Context, b *Bundle, opt Options, tr *http.Transport, res *Result) {
	tp := b.Trials
	minSucc := tp.MinSuccess
	if minSucc <= 0 {
		minSucc = 1
	}
	// Leg-4 item 3: a true-but-underpowered probabilistic finding (the marker
	// fires, the control stays clean, but at the bundle's N the separation does
	// not clear p). Leg 3 lost one such race (independent replay 5/20 vs 0/20).
	// Before calling it NOT_REPRODUCED, rerun the WHOLE trials block (fresh
	// identities included) at a larger, bounded N. We only escalate when the
	// signal is real-but-weak: marker >= MinSuccess and the control is sound
	// (its upper-bound rate stays below the oracle's MaxControlRate, so p0<0.5);
	// a flaky or coin-flip control is never rescued by more trials.
	const maxControlRate = 0.5 // mirrors oracle.TrialParams default; a sound control's p0 is below it
	schedule := trialEscalation(tp.N)

	var (
		est   establishResult
		mEx   []Exchange
		cEx   []Exchange
		mWins int
		cWins int
		usedN int
		v     oracle.Verdict
		p0    float64
		pval  float64
		why   []string
		escal int
	)
	for attempt, n := range schedule {
		est = runEstablish(ctx, b, opt, tr)
		if est.Error != "" {
			res.Runs = []RunResult{est.RunResult}
			res.Verdict, res.Reason = Errored, "establish: "+est.Error
			return
		}
		st := est.state
		// Pre-create the jars both arms use so concurrent sends never write the jar map.
		ensureJar(st, tp.Marker.Jar)
		ensureJar(st, tp.Control.Jar)

		mWins, mEx = trialArm(ctx, b, tp.Marker, n, tp.Concurrent, st, opt, tr)
		cWins, cEx = trialArm(ctx, b, tp.Control, n, false, st, opt, tr)
		usedN = n

		v, p0, pval, why = oracle.TrialSeparation(mWins, n, cWins, n, oracle.TrialParams{
			MinSuccess: tp.MinSuccess, PValueMax: tp.PValueMax,
		})
		// Escalate only on a real-but-underpowered miss, and only if a larger N remains.
		underpowered := v == oracle.Inconclusive && mWins >= minSucc && p0 < maxControlRate
		if underpowered && attempt < len(schedule)-1 {
			escal++
			if ctx.Err() != nil { // out of time: stop escalating, decide on what we have
				break
			}
			continue
		}
		break
	}

	// Trace: the final attempt's establishing exchanges plus a sample of each arm.
	res.Runs = []RunResult{est.RunResult}
	res.Runs[0].Exchanges = append(res.Runs[0].Exchanges, sampleTrialExchanges("marker", mEx)...)
	control := RunResult{Run: 0, Exchanges: sampleTrialExchanges("control", cEx)}
	res.Control = &control

	res.Trial = &TrialResult{
		Predicate: oracle.TrialPredicateVersion, N: usedN, Concurrent: tp.Concurrent,
		MarkerWins: mWins, ControlWins: cWins, ControlRateHigh: p0, PValue: pval, OracleVerdict: string(v),
	}
	reason := fmt.Sprintf("trials[%s]: marker %d/%d, control %d/%d; %s", oracle.TrialPredicateVersion, mWins, usedN, cWins, usedN, strings.Join(why, "; "))
	if escal > 0 {
		reason += fmt.Sprintf(" [n escalated %d->%d over %d rerun(s)]", tp.N, usedN, escal)
	}
	switch v {
	case oracle.Confirmed:
		control.Pass = false // the control arm did NOT separate -> acts as the failed negative control
		res.Verdict, res.Reason = Reproduced, reason
	case oracle.Inconclusive:
		// The control arm is itself a coin flip, or the marker did not separate:
		// treat a high-rate control like a passed negative control (not isolated).
		if cWins*2 >= usedN {
			control.Pass = true
			res.Verdict, res.Reason = ControlPassed, reason
		} else {
			res.Verdict, res.Reason = NotReproduced, reason
		}
	case oracle.Skipped:
		res.Verdict, res.Reason = Errored, reason
	default:
		res.Verdict, res.Reason = NotReproduced, reason
	}
}

// trialEscalation is the bounded N schedule for the trials replay-power rerun:
// the bundle's N, then 2x and 4x, each capped at the schema maximum (200) and
// strictly increasing. So N=20 -> [20,40,80]; N=100 -> [100,200]; N=200 -> [200].
func trialEscalation(n int) []int {
	out := []int{n}
	for _, m := range []int{n * 2, n * 4} {
		if m > 200 {
			m = 200
		}
		if m > out[len(out)-1] {
			out = append(out, m)
		}
	}
	return out
}

// runEstablish runs Setup + Steps once and returns the run plus its final state
// (vars/jars) for the trial arms. It does not evaluate Bundle.Assert.
func runEstablish(ctx context.Context, b *Bundle, opt Options, tr *http.Transport) establishResult {
	rr := RunResult{Run: 1}
	st := &runState{vars: map[string]string{}, jars: map[string]http.CookieJar{}, resp: map[string]*captured{}}
	for k, v := range b.Vars {
		st.vars[k] = v
	}
	for k, v := range opt.Vars {
		st.vars[k] = v
	}
	st.vars["run"] = "1"
	st.vars["nonce"] = randHex(6)
	if err := applyDerivations(st, b.Derive); err != nil {
		rr.Error = err.Error()
		return establishResult{rr, st}
	}
	for _, s := range b.Setup {
		ex, c, err := doPolled(ctx, b, s, "setup", st, opt, tr)
		rr.Exchanges = append(rr.Exchanges, ex...)
		if err != nil {
			rr.Error = fmt.Sprintf("setup %s: %v", s.Name, err)
			return establishResult{rr, st}
		}
		if s.Expect != nil {
			if ok, d := evalOne(*s.Expect, c, st); !ok {
				rr.Error = fmt.Sprintf("setup %s expectation failed: %s", s.Name, d)
				return establishResult{rr, st}
			}
		}
	}
	for _, s := range b.Steps {
		ex, c, err := doPolled(ctx, b, s, "steps", st, opt, tr)
		rr.Exchanges = append(rr.Exchanges, ex...)
		if err != nil {
			rr.Error = fmt.Sprintf("steps %s: %v", s.Name, err)
			return establishResult{rr, st}
		}
		if s.Expect != nil {
			if ok, d := evalOne(*s.Expect, c, st); !ok {
				rr.Error = fmt.Sprintf("step %s expect: %s", s.Name, d)
				return establishResult{rr, st}
			}
		}
	}
	rr.Pass = true
	return establishResult{rr, st}
}

type establishResult struct {
	RunResult
	state *runState
}

// trialArm fires step n times (concurrently if conc) and counts successes under
// the trials success assertion. Each trial gets its own vars copy with {{trial}}
// set, sharing the (pre-created) jars so a race acts on one session.
func trialArm(ctx context.Context, b *Bundle, step Step, n int, conc bool, st *runState, opt Options, tr *http.Transport) (int, []Exchange) {
	type outcome struct {
		ex Exchange
		ok bool
	}
	run1 := func(i int) outcome {
		tst := &runState{vars: cloneVars(st.vars), jars: st.jars, resp: map[string]*captured{}}
		tst.vars["trial"] = strconv.Itoa(i)
		ex, c, err := do(ctx, b, step, "trials", tst, opt, tr)
		if err != nil || c == nil {
			return outcome{ex, false}
		}
		ok, _ := evalOne(b.Trials.Success, c, tst)
		return outcome{ex, ok}
	}
	wins := 0
	var exs []Exchange
	if conc {
		var mu sync.Mutex
		var wg sync.WaitGroup
		start := make(chan struct{})
		outs := make([]outcome, n)
		for i := 0; i < n; i++ {
			wg.Add(1)
			go func(i int) {
				defer wg.Done()
				<-start
				o := run1(i)
				mu.Lock()
				outs[i] = o
				mu.Unlock()
			}(i)
		}
		close(start)
		wg.Wait()
		for _, o := range outs {
			exs = append(exs, o.ex)
			if o.ok {
				wins++
			}
		}
	} else {
		for i := 0; i < n; i++ {
			select {
			case <-ctx.Done():
				return wins, exs
			default:
			}
			o := run1(i)
			exs = append(exs, o.ex)
			if o.ok {
				wins++
			}
		}
	}
	return wins, exs
}

func ensureJar(st *runState, name string) {
	if name == "" {
		name = "default"
	}
	if st.jars[name] == nil {
		j, _ := cookiejar.New(nil)
		st.jars[name] = j
	}
}

func cloneVars(in map[string]string) map[string]string {
	out := make(map[string]string, len(in)+1)
	for k, v := range in {
		out[k] = v
	}
	return out
}

// sampleTrialExchanges keeps at most the first 3 and last exchange of an arm so
// the evidence shows the shape without exploding the trace at N=200.
func sampleTrialExchanges(arm string, exs []Exchange) []Exchange {
	for i := range exs {
		exs[i].Phase = "trials:" + arm
	}
	if len(exs) <= 4 {
		return exs
	}
	out := append([]Exchange{}, exs[:3]...)
	return append(out, exs[len(exs)-1])
}

// doPolled sends a step once, or -- with Poll -- until its Expect holds.
func doPolled(ctx context.Context, b *Bundle, s Step, phase string, st *runState, opt Options, tr *http.Transport) ([]Exchange, *captured, error) {
	if s.Poll == nil || s.Expect == nil {
		ex, c, err := do(ctx, b, s, phase, st, opt, tr)
		return []Exchange{ex}, c, err
	}
	var exs []Exchange
	var last *captured
	for i := 0; i < s.Poll.Attempts; i++ {
		if i > 0 {
			select {
			case <-ctx.Done():
				return exs, last, ctx.Err()
			case <-time.After(time.Duration(s.Poll.IntervalMS) * time.Millisecond):
			}
		}
		ex, c, err := do(ctx, b, s, phase, st, opt, tr)
		if i == 0 || err != nil || i == s.Poll.Attempts-1 {
			exs = append(exs, ex) // keep the trace short: first, errors, last
		}
		if err != nil {
			return exs, c, err
		}
		last = c
		if ok, _ := evalOne(*s.Expect, c, st); ok {
			if i > 0 {
				ex.Step = fmt.Sprintf("%s (poll %d/%d)", s.Name, i+1, s.Poll.Attempts)
				exs = append(exs, ex)
			}
			return exs, c, nil
		}
	}
	return exs, last, nil
}

func do(ctx context.Context, b *Bundle, s Step, phase string, st *runState, opt Options, tr *http.Transport) (Exchange, *captured, error) {
	ex := Exchange{Phase: phase, Step: s.Name, At: now()}
	method := strings.ToUpper(s.Method)
	u, err := expand(s.URL, st.vars)
	if err != nil {
		ex.Error = err.Error()
		return ex, nil, err
	}
	if strings.HasPrefix(u, "/") {
		u = strings.TrimRight(b.Target, "/") + u
	}
	body, err := expand(s.Body, st.vars)
	if err != nil {
		ex.Error = err.Error()
		return ex, nil, err
	}
	ex.Method, ex.URL, ex.ReqBody = method, u, clip(body, 4096)
	rctx, cancel := context.WithTimeout(ctx, opt.StepTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(rctx, method, u, strings.NewReader(body))
	if err != nil {
		ex.Error = err.Error()
		return ex, nil, err
	}
	if opt.UserAgent != "" {
		req.Header.Set("User-Agent", opt.UserAgent)
	}
	for k, v := range opt.ExtraHeaders {
		req.Header.Set(k, v)
	}
	ex.ReqHeaders = map[string]string{}
	for k, v := range s.Headers {
		ev, err := expand(v, st.vars)
		if err != nil {
			ex.Error = err.Error()
			return ex, nil, err
		}
		if strings.EqualFold(k, "Host") {
			req.Host = ev
		} else {
			req.Header.Set(k, ev)
		}
		ex.ReqHeaders[k] = clip(ev, 512)
	}
	jarName := s.Jar
	if jarName == "" {
		jarName = "default"
	}
	jar := st.jars[jarName]
	if jar == nil {
		jar, _ = cookiejar.New(nil)
		st.jars[jarName] = jar
	}
	client := &http.Client{Transport: tr, Jar: jar}
	if s.NoRedirect {
		client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	}
	t0 := time.Now()
	resp, err := client.Do(req)
	ex.ElapsedMS = time.Since(t0).Milliseconds()
	if err != nil {
		ex.Error = err.Error()
		return ex, nil, err
	}
	defer resp.Body.Close()
	rb, _ := io.ReadAll(io.LimitReader(resp.Body, opt.BodyLimit))
	if opt.hits != nil {
		full := string(rb)
		for _, w := range opt.Watch {
			if w != "" && (strings.Contains(full, w) || strings.Contains(resp.Header.Get("Location"), w) || strings.Contains(strings.Join(resp.Header.Values("Set-Cookie"), ";"), w)) {
				opt.hits.Store(phase+"|"+w, true)
			}
		}
	}
	sum := sha256.Sum256(rb)
	c := &captured{status: resp.StatusCode, header: resp.Header, body: rb, cookie: map[string]string{}}
	for _, ck := range resp.Cookies() {
		c.cookie[ck.Name] = ck.Value
	}
	if pu, err := url.Parse(u); err == nil {
		for _, ck := range jar.Cookies(pu) {
			if _, ok := c.cookie[ck.Name]; !ok {
				c.cookie[ck.Name] = ck.Value
			}
		}
	}
	ex.Status, ex.BodySHA256, ex.BodyLen, ex.BodyHead = resp.StatusCode, hex.EncodeToString(sum[:]), len(rb), clip(string(rb), 1024)
	ex.RespHeader = map[string]string{}
	for _, h := range []string{"Content-Type", "Location", "Access-Control-Allow-Origin", "Access-Control-Allow-Credentials", "Set-Cookie", "Cache-Control", "X-Cache", "Age"} {
		if v := resp.Header.Get(h); v != "" {
			ex.RespHeader[h] = clip(v, 512)
		}
	}
	if phase != "race" && phase != "trials" {
		st.resp[s.Name] = c
		st.order = append(st.order, s.Name)
		for _, e := range s.Extract {
			v, err := extract(e, c)
			if err != nil {
				ex.Error = "extract " + e.Var + ": " + err.Error()
				return ex, c, fmt.Errorf("extract %s: %w", e.Var, err)
			}
			st.vars[e.Var] = v
		}
		// Recompute replay-time derivations now that this step's extracts are in
		// scope, so a later step/assertion can use a {{derived}} value built from
		// them. A deterministic derive error aborts the run (bundle defect).
		if err := applyDerivations(st, b.Derive); err != nil {
			ex.Error = err.Error()
			return ex, c, err
		}
	}
	return ex, c, nil
}

func extract(e Extract, c *captured) (string, error) {
	src := string(c.body)
	from := e.From
	switch {
	case from == "" || from == "body":
	case from == "status":
		src = strconv.Itoa(c.status)
	case strings.HasPrefix(from, "header:"):
		src = c.header.Get(strings.TrimPrefix(from, "header:"))
	case strings.HasPrefix(from, "cookie:"):
		src = c.cookie[strings.TrimPrefix(from, "cookie:")]
	default:
		return "", fmt.Errorf("unknown source %q", from)
	}
	if e.JSON != "" {
		v, ok := jsonPath([]byte(src), e.JSON)
		if !ok {
			return "", fmt.Errorf("json path %q not found", e.JSON)
		}
		src = v
	}
	if e.Regex != "" {
		re := regexp.MustCompile(e.Regex)
		m := re.FindStringSubmatch(src)
		if m == nil {
			return "", fmt.Errorf("regex %q no match", e.Regex)
		}
		if len(m) > 1 {
			return m[1], nil
		}
		return m[0], nil
	}
	if src == "" {
		return "", fmt.Errorf("empty value")
	}
	return src, nil
}

func evalOne(a Assertion, c *captured, st *runState) (bool, string) {
	var fails []string
	if a.Status != 0 && c.status != a.Status {
		fails = append(fails, fmt.Sprintf("status %d != %d", c.status, a.Status))
	}
	if len(a.StatusIn) > 0 {
		in := false
		for _, s := range a.StatusIn {
			in = in || s == c.status
		}
		if !in {
			fails = append(fails, fmt.Sprintf("status %d not in %v", c.status, a.StatusIn))
		}
	}
	body := string(c.body)
	if a.BodyContains != "" {
		want, _ := expand(a.BodyContains, st.vars)
		if !strings.Contains(body, want) {
			fails = append(fails, fmt.Sprintf("body lacks %q", clip(want, 80)))
		}
	}
	if a.BodyNotContains != "" {
		bad, _ := expand(a.BodyNotContains, st.vars)
		if strings.Contains(body, bad) {
			fails = append(fails, fmt.Sprintf("body contains %q", clip(bad, 80)))
		}
	}
	if a.BodyRegex != "" {
		pat, _ := expand(a.BodyRegex, st.vars)
		re, err := regexp.Compile(pat)
		if err != nil || !re.MatchString(body) {
			fails = append(fails, fmt.Sprintf("body !~ %q", clip(pat, 80)))
		}
	}
	for h, want := range a.HeaderContains {
		w, _ := expand(want, st.vars)
		if !strings.Contains(c.header.Get(h), w) {
			fails = append(fails, fmt.Sprintf("header %s lacks %q (got %q)", h, clip(w, 60), clip(c.header.Get(h), 60)))
		}
	}
	for path, want := range a.JSONEquals {
		w, _ := expand(want, st.vars)
		got, ok := jsonPath(c.body, path)
		if !ok || got != w {
			fails = append(fails, fmt.Sprintf("json %s = %q, want %q", path, clip(got, 60), clip(w, 60)))
		}
	}
	for v1, v2 := range a.VarEquals {
		if st.vars[v1] == "" || st.vars[v1] != st.vars[v2] {
			fails = append(fails, fmt.Sprintf("var %s (%q) != var %s (%q)", v1, clip(st.vars[v1], 40), v2, clip(st.vars[v2], 40)))
		}
	}
	if len(fails) > 0 {
		return false, strings.Join(fails, "; ")
	}
	return true, "ok"
}

func transport(opt Options) (*http.Transport, error) {
	tr := &http.Transport{
		MaxIdleConnsPerHost: 64, IdleConnTimeout: 30 * time.Second,
		TLSHandshakeTimeout: 15 * time.Second, ForceAttemptHTTP2: true,
	}
	if opt.Proxy != "" {
		pu, err := url.Parse(opt.Proxy)
		if err != nil {
			return nil, fmt.Errorf("proxy: %w", err)
		}
		tr.Proxy = http.ProxyURL(pu)
	} else {
		tr.Proxy = nil
	}
	tc := &tls.Config{MinVersion: tls.VersionTLS12}
	if len(opt.CACertPEM) > 0 {
		pool, _ := x509.SystemCertPool()
		if pool == nil {
			pool = x509.NewCertPool()
		}
		pool.AppendCertsFromPEM(opt.CACertPEM)
		tc.RootCAs = pool
	}
	if opt.InsecureTLS {
		tc.InsecureSkipVerify = true //nolint:gosec // lab targets only, opt-in
	}
	tr.TLSClientConfig = tc
	return tr, nil
}

func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "...[clipped]"
}

func now() string { return time.Now().UTC().Format(time.RFC3339Nano) }

func randHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func redactProxy(p string) string {
	if p == "" {
		return ""
	}
	if u, err := url.Parse(p); err == nil {
		u.User = nil
		return u.String()
	}
	return "set"
}

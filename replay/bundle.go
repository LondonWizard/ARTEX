// Package replay defines the PoC bundle -- the machine-replayable form of a
// finding -- and a deterministic executor for it.
//
// A bundle is the contract between whoever found a bug and whoever must re-find
// it (ARTEX's own reproducer, a triager, a scorer). It carries every request
// needed to reproduce the issue FROM A CLEAN IDENTITY (setup steps register or
// log in fresh accounts), the assertions that define "the bug happened", and a
// negative control that must NOT satisfy those assertions. Secrets and
// per-run values are variables, never literals.
package replay

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
)

// SchemaVersion is the bundle format version this package reads and writes.
const SchemaVersion = 1

// Bundle is a replayable proof of concept.
type Bundle struct {
	Version int    `json:"version"`
	Title   string `json:"title"`
	// Target is the base origin, e.g. "https://app.example.com". Steps may use
	// relative URLs ("/api/x"), which are resolved against it.
	Target string `json:"target"`
	// Vars are initial template variables. "{{rand}}" style built-ins are
	// available without declaring them (see template.go).
	Vars map[string]string `json:"vars,omitempty"`
	// Derive computes variables at replay time from other variables, using a
	// closed set of pure functions (hashes, HMAC, base64/url, JWT-HS256,
	// itsdangerous sign). It is how a forged/signed credential is REBUILT from a
	// freshly-extracted key or id rather than pasted as a stale literal. Each
	// result is a {{name}} usable in any step/assertion. See derive.go.
	Derive []Derived `json:"derive,omitempty"`
	// Setup builds the fresh identities the proof needs (register, login, create
	// the victim object). Its extractions feed Steps. Setup is run in every run.
	Setup []Step `json:"setup,omitempty"`
	// Steps are the exploit requests, in order.
	Steps []Step `json:"steps"`
	// Assert defines success. ALL assertions must hold.
	Assert []Assertion `json:"assert"`
	// Control is the negative control: the same idea without the exploit
	// ingredient (no forged token, own object id, unmodified parameter...). The
	// bundle reproduces only if Control does NOT satisfy Assert.
	Control *Control `json:"control,omitempty"`
	// Runs is how many independent runs must all pass (default 2).
	Runs int `json:"runs,omitempty"`
	// Race, when set, fires one step concurrently (race-condition classes).
	Race *Race `json:"race,omitempty"`
	// Trials, when set, is a STATISTICAL/DIFFERENTIAL predicate for inherently
	// probabilistic classes (see Trials). It replaces Assert/Control/Race as the
	// success test. Setup and Steps still run first to establish state/vars.
	Trials *Trials `json:"trials,omitempty"`
	// Class is the vulnerability class slug (idor, ssrf, xss, race-condition ...).
	Class string `json:"class,omitempty"`
}

// Step is one HTTP request.
type Step struct {
	Name    string            `json:"name"`
	Method  string            `json:"method"`
	URL     string            `json:"url"`
	Headers map[string]string `json:"headers,omitempty"`
	Body    string            `json:"body,omitempty"`
	// Jar selects an isolated cookie jar by name ("attacker", "victim" ...).
	// Empty = "default". Each run starts with ALL jars empty.
	Jar string `json:"jar,omitempty"`
	// NoRedirect stops redirect following (needed to observe Location).
	NoRedirect bool      `json:"no_redirect,omitempty"`
	Extract    []Extract `json:"extract,omitempty"`
	// Expect is an optional per-step sanity check (e.g. setup login must 200).
	// A failed Expect aborts the run as ERROR (not as "not reproduced").
	Expect *Assertion `json:"expect,omitempty"`
	// Poll re-sends this step until Expect (required) holds, for out-of-band
	// evidence that arrives later: a request-bin hit, a bot that visits a link, an
	// async job. Bounded: attempts x interval <= 5 minutes.
	Poll *Poll `json:"poll,omitempty"`
}

// Poll bounds a re-sent step.
type Poll struct {
	Attempts   int `json:"attempts"`
	IntervalMS int `json:"interval_ms"`
}

// Extract pulls a value out of a response into a variable.
type Extract struct {
	Var string `json:"var"`
	// From: "body" (default), "status", "header:<Name>", "cookie:<Name>".
	From string `json:"from,omitempty"`
	// JSON is a dotted path into a JSON body ("data.items.0.id").
	JSON string `json:"json,omitempty"`
	// Regex: first capture group (or whole match) of the source text.
	Regex string `json:"regex,omitempty"`
}

// Assertion is a predicate over one step's response (default: the last step).
type Assertion struct {
	Step            string            `json:"step,omitempty"`
	Status          int               `json:"status,omitempty"`
	StatusIn        []int             `json:"status_in,omitempty"`
	BodyContains    string            `json:"body_contains,omitempty"`
	BodyNotContains string            `json:"body_not_contains,omitempty"`
	BodyRegex       string            `json:"body_regex,omitempty"`
	HeaderContains  map[string]string `json:"header_contains,omitempty"`
	JSONEquals      map[string]string `json:"json_equals,omitempty"`
	// VarEquals compares two variables after the run (e.g. leaked email ==
	// victim email captured in setup): {"leaked_email":"victim_email"}.
	VarEquals map[string]string `json:"var_equals,omitempty"`
	Note      string            `json:"note,omitempty"`
}

// Control is the negative control.
type Control struct {
	// Steps replace Bundle.Steps (Setup is re-run fresh first).
	Steps []Step `json:"steps"`
	Note  string `json:"note,omitempty"`
}

// Race fires one step N times concurrently.
type Race struct {
	Step string `json:"step"`
	N    int    `json:"n"`
	// MinSuccess is how many of the N responses must satisfy Assertion for the
	// race to count as won; the run passes if the race is won in at least one
	// of Attempts tries.
	MinSuccess int       `json:"min_success"`
	Assertion  Assertion `json:"assertion"`
	Attempts   int       `json:"attempts,omitempty"`
}

// Trials is a statistical/differential predicate for inherently probabilistic
// classes -- race conditions, predictable/time-based secrets, bot-triggered or
// async out-of-band effects -- where a single assertion is brittle and
// "reproduced once" is not reproducible (leg 1 withheld three such findings as
// STALE because a single recheck shot flaked). It fires a MARKER request and a
// benign CONTROL request N times each and is satisfied only when the marker
// succeeds materially more often than the control, a difference beyond chance
// (oracle.TrialSeparation, a trusted versioned predicate). When Trials is set it
// REPLACES Assert/Control/Race; Setup and Steps still run first to establish
// state and extract variables the Marker/Control steps reference.
type Trials struct {
	// N trials per arm (2..200). More trials = more statistical power.
	N int `json:"n"`
	// Concurrent fires the N marker trials at once (race-condition classes); the
	// control arm is always sequential. Sequential marker trials (default) suit
	// predictable-secret / timing classes where {{trial}} indexes a candidate.
	Concurrent bool `json:"concurrent,omitempty"`
	// Marker is the exploit request for ONE trial. It may use {{trial}} (the
	// 0-based trial index) and any var extracted in Setup/Steps.
	Marker Step `json:"marker"`
	// Control is the benign counterpart: the SAME operation without the exploit
	// ingredient (own id, unforged token, a random guess of the same shape). It is
	// what makes the separation meaningful and is REQUIRED.
	Control Step `json:"control"`
	// Success defines what counts as ONE successful trial, applied to each trial's
	// response (and compared the same way for both arms).
	Success Assertion `json:"success"`
	// MinSuccess is the floor on marker successes before the statistical test runs
	// (default 1); a single flaky shot is never confirmed regardless.
	MinSuccess int `json:"min_success,omitempty"`
	// PValueMax is the strongest p-value tolerated for CONFIRMED (default 0.01).
	PValueMax float64 `json:"p_value_max,omitempty"`
}

var validMethod = regexp.MustCompile(`^[A-Z]{3,10}$`)

// Parse decodes and validates a bundle.
func Parse(b []byte) (*Bundle, error) {
	var bu Bundle
	dec := json.NewDecoder(strings.NewReader(string(b)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&bu); err != nil {
		return nil, fmt.Errorf("bundle: %w", err)
	}
	if err := bu.Validate(); err != nil {
		return nil, err
	}
	return &bu, nil
}

// Validate enforces the structural rules. It does not contact anything.
func (b *Bundle) Validate() error {
	var errs []string
	if b.Version == 0 {
		b.Version = SchemaVersion
	}
	if b.Version != SchemaVersion {
		errs = append(errs, fmt.Sprintf("version %d unsupported (want %d)", b.Version, SchemaVersion))
	}
	if strings.TrimSpace(b.Target) == "" || !(strings.HasPrefix(b.Target, "http://") || strings.HasPrefix(b.Target, "https://")) {
		errs = append(errs, "target must be an absolute http(s) origin")
	}
	if len(b.Steps) == 0 && b.Trials == nil {
		errs = append(errs, "steps: at least one step is required")
	}
	if len(b.Assert) == 0 && b.Race == nil && b.Trials == nil {
		errs = append(errs, "assert: at least one assertion (or a race/trials block) is required")
	}
	names := map[string]bool{}
	check := func(where string, s Step) {
		if s.Poll != nil {
			if s.Expect == nil {
				errs = append(errs, fmt.Sprintf("%s/%s: poll needs expect (the condition to wait for)", where, s.Name))
			}
			if s.Poll.Attempts < 1 || s.Poll.IntervalMS < 100 || s.Poll.Attempts*s.Poll.IntervalMS > 300000 {
				errs = append(errs, fmt.Sprintf("%s/%s: poll must have attempts>=1, interval_ms>=100, attempts*interval_ms<=300000", where, s.Name))
			}
		}
		if s.Name == "" {
			errs = append(errs, where+": step without name")
		}
		if !validMethod.MatchString(strings.ToUpper(s.Method)) {
			errs = append(errs, fmt.Sprintf("%s/%s: bad method %q", where, s.Name, s.Method))
		}
		if s.URL == "" {
			errs = append(errs, fmt.Sprintf("%s/%s: url required", where, s.Name))
		}
		for _, e := range s.Extract {
			if e.Var == "" {
				errs = append(errs, fmt.Sprintf("%s/%s: extract without var", where, s.Name))
			}
			if e.Regex != "" {
				if _, err := regexp.Compile(e.Regex); err != nil {
					errs = append(errs, fmt.Sprintf("%s/%s: bad regex: %v", where, s.Name, err))
				}
			}
		}
	}
	for _, s := range b.Setup {
		check("setup", s)
		names[s.Name] = true
	}
	for _, s := range b.Steps {
		check("steps", s)
		if names[s.Name] {
			errs = append(errs, "duplicate step name "+s.Name)
		}
		names[s.Name] = true
	}
	for i, a := range b.Assert {
		if a.Step != "" && !names[a.Step] {
			errs = append(errs, fmt.Sprintf("assert[%d]: unknown step %q", i, a.Step))
		}
		if a.BodyRegex != "" {
			if _, err := regexp.Compile(a.BodyRegex); err != nil {
				errs = append(errs, fmt.Sprintf("assert[%d]: bad regex: %v", i, err))
			}
		}
		if a.empty() {
			errs = append(errs, fmt.Sprintf("assert[%d]: empty assertion", i))
		}
	}
	if b.Control != nil {
		if len(b.Control.Steps) == 0 {
			errs = append(errs, "control: steps required when control is present")
		}
		for _, s := range b.Control.Steps {
			check("control", s)
		}
	}
	if b.Race != nil {
		if b.Race.N < 2 || b.Race.N > 200 {
			errs = append(errs, "race.n must be 2..200")
		}
		if !names[b.Race.Step] {
			errs = append(errs, "race.step unknown")
		}
		if b.Race.MinSuccess < 1 {
			errs = append(errs, "race.min_success must be >= 1")
		}
	}
	if b.Trials != nil {
		if b.Race != nil || b.Control != nil {
			errs = append(errs, "trials is mutually exclusive with race and a top-level control (the control arm IS the negative control)")
		}
		if b.Trials.N < 2 || b.Trials.N > 200 {
			errs = append(errs, "trials.n must be 2..200")
		}
		check("trials.marker", b.Trials.Marker)
		check("trials.control", b.Trials.Control)
		if b.Trials.Marker.Name == "" || b.Trials.Control.Name == "" {
			errs = append(errs, "trials: marker and control each need a name")
		}
		if b.Trials.Marker.Name == b.Trials.Control.Name {
			errs = append(errs, "trials: marker and control must have distinct names")
		}
		if b.Trials.Success.empty() {
			errs = append(errs, "trials.success: a non-empty success assertion is required")
		}
		if b.Trials.Success.BodyRegex != "" {
			if _, err := regexp.Compile(b.Trials.Success.BodyRegex); err != nil {
				errs = append(errs, fmt.Sprintf("trials.success: bad regex: %v", err))
			}
		}
		if b.Trials.MinSuccess < 0 {
			errs = append(errs, "trials.min_success must be >= 0")
		}
		if b.Trials.PValueMax < 0 || b.Trials.PValueMax > 0.5 {
			errs = append(errs, "trials.p_value_max must be in [0,0.5] (0 = default 0.01)")
		}
	}
	dnames := map[string]bool{}
	for i, d := range b.Derive {
		if d.Name == "" {
			errs = append(errs, fmt.Sprintf("derive[%d]: name required", i))
		}
		if dnames[d.Name] {
			errs = append(errs, fmt.Sprintf("derive[%d]: duplicate name %q", i, d.Name))
		}
		dnames[d.Name] = true
		spec, ok := deriveFns[d.Fn]
		if !ok {
			errs = append(errs, fmt.Sprintf("derive[%d] %q: unknown fn %q (allowed: %s)", i, d.Name, d.Fn, deriveFnNames()))
			continue
		}
		max := spec.maxArgs
		if max == 0 {
			max = spec.minArgs
		}
		if len(d.Args) < spec.minArgs || len(d.Args) > max {
			errs = append(errs, fmt.Sprintf("derive[%d] %q: fn %q wants %s (%d..%d args), got %d", i, d.Name, d.Fn, spec.argInfo, spec.minArgs, max, len(d.Args)))
		}
	}
	if b.Runs == 0 {
		b.Runs = 2
	}
	if b.Runs < 1 || b.Runs > 5 {
		errs = append(errs, "runs must be 1..5")
	}
	if len(errs) > 0 {
		return fmt.Errorf("bundle invalid: %s", strings.Join(errs, "; "))
	}
	return nil
}

func (a Assertion) empty() bool {
	return a.Status == 0 && len(a.StatusIn) == 0 && a.BodyContains == "" && a.BodyNotContains == "" &&
		a.BodyRegex == "" && len(a.HeaderContains) == 0 && len(a.JSONEquals) == 0 && len(a.VarEquals) == 0
}

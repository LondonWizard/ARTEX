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
	if len(b.Steps) == 0 {
		errs = append(errs, "steps: at least one step is required")
	}
	if len(b.Assert) == 0 && b.Race == nil {
		errs = append(errs, "assert: at least one assertion (or a race block) is required")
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

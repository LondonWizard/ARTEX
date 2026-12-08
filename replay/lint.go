package replay

import (
	"fmt"
	"regexp"
	"strings"
)

// Lint returns non-fatal warnings about properties that make a bundle brittle
// for an independent replayer (R2, from the first range run: a race bundle that
// asserted one seeded account's exact balance "-5249999" reproduced for the
// hunter and failed for the independent scorer once that balance had moved).
//
// Rule: a literal in an assertion that is (a) a number of 4+ digits or a long
// hex/uuid-like token and (b) appears nowhere in the bundle's own requests or
// vars is assumed to be pre-existing shared state. Assert a relation instead
// (extract it in setup and use var_equals / {{var}}, or a body_regex shape).
func (b *Bundle) Lint() []string {
	var warns []string
	produced := b.producedText()
	check := func(where, lit string) {
		if lit == "" || strings.Contains(lit, "{{") {
			return
		}
		for _, tok := range stateLiteral.FindAllString(lit, -1) {
			if !strings.Contains(produced, tok) {
				warns = append(warns, fmt.Sprintf("%s asserts literal %q that this bundle never sends or creates; if it is existing account/object state the replay breaks when that state changes -- derive it in setup (extract -> {{var}} / var_equals) or assert its shape with body_regex", where, tok))
			}
		}
	}
	all := append([]Assertion{}, b.Assert...)
	if b.Race != nil {
		all = append(all, b.Race.Assertion)
	}
	if b.Trials != nil {
		all = append(all, b.Trials.Success)
	}
	for i, a := range all {
		w := fmt.Sprintf("assert[%d]", i)
		check(w, a.BodyContains)
		for _, v := range a.JSONEquals {
			check(w, v)
		}
		for _, v := range a.HeaderContains {
			check(w, v)
		}
	}
	for _, st := range b.lintSteps() {
		for _, e := range st.Extract {
			check("step "+st.Name+" extract", e.Regex)
		}
	}
	// U5: a credential pasted from the hunter's own session defeats fresh-identity
	// replay -- the triager does not have that session.
	for _, st := range b.lintSteps() {
		for k, v := range st.Headers {
			if strings.Contains(v, "{{") {
				continue
			}
			lk := strings.ToLower(k)
			if lk == "cookie" || lk == "authorization" || strings.Contains(lk, "token") || strings.Contains(lk, "api-key") || strings.Contains(lk, "session") {
				if credLiteral.MatchString(v) {
					warns = append(warns, fmt.Sprintf("step %s header %s carries a literal credential; if it came from your own session a fresh triager cannot reproduce -- log in/register in setup and extract it into a {{var}}, or REBUILD it at replay time with a `derive` entry (jwt-hs256 / hmac-* / itsdangerous / base64) from a key or id you extract, so a forged/signed token is recomputed from fresh state rather than pasted stale", st.Name, k))
				}
			}
		}
	}
	// U5: logging into an account this bundle never created (run 1, F4: a "victim" the hunter had
	// registered earlier in the run -> 401 for everyone else after a reset).
	created := ""
	for _, st := range b.lintSteps() {
		body := strings.ToLower(st.Body)
		if strings.Contains(body, "password") && !strings.Contains(st.Body, "{{") {
			if m := emailLiteral.FindString(st.Body); m != "" && !strings.Contains(created, m) && loginish.MatchString(strings.ToLower(st.URL+" "+st.Name)) {
				warns = append(warns, fmt.Sprintf("step %s logs in as %s, an account this bundle never registers; a triager starting fresh does not have it -- register it in setup with {{nonce}} (or state that it is a seeded/demo account the program provides)", st.Name, m))
			}
		}
		created += st.Body + "\n"
	}
	// A hardcoded JWT is almost always a token forged offline from a leaked key
	// (or lifted from the hunter's own session); either way a fresh triager's
	// replay sees it as stale. Rebuild it with derive/jwt-hs256 from an extracted
	// secret. Very specific shape (eyJ... . ... . ...) to stay low-noise.
	for _, st := range b.lintSteps() {
		for _, field := range append([]string{st.URL, st.Body}, headerValues(st)...) {
			if strings.Contains(field, "{{") {
				continue
			}
			if m := jwtLiteral.FindString(field); m != "" {
				warns = append(warns, fmt.Sprintf("step %s carries a literal JWT %s; if it was forged offline from a leaked signing key a fresh triager cannot reuse it -- extract the key/claims and rebuild the token with a `derive` {fn:\"jwt-hs256\", args:[\"{{key}}\", \"{{payload}}\"]} so it is signed at replay time", st.Name, clipTok(m)))
				break
			}
		}
	}
	if b.Control == nil && b.Trials == nil {
		warns = append(warns, "no negative control: the replay can never return REPRODUCED")
	}
	if len(b.Setup) == 0 {
		warns = append(warns, "no setup: the proof relies on pre-existing accounts/objects; a triager starting fresh may not reproduce it -- create identities and victim objects in setup")
	}
	return warns
}

var stateLiteral = regexp.MustCompile(`-?\b\d{4,}\b|\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b|\b[0-9a-fA-F]{16,}\b`)

var (
	emailLiteral = regexp.MustCompile(`[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}`)
	loginish     = regexp.MustCompile(`login|signin|sign-in|session|auth|token`)
)

var credLiteral = regexp.MustCompile(`[A-Za-z0-9_\-\.=%+/]{16,}`)

// jwtLiteral matches a standard-header JWT (base64url of {"...). Three dot-joined
// base64url runs starting eyJ -- specific enough that a false positive is rare.
var jwtLiteral = regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\b`)

func headerValues(s Step) []string {
	out := make([]string, 0, len(s.Headers))
	for _, v := range s.Headers {
		out = append(out, v)
	}
	return out
}

func clipTok(s string) string {
	if len(s) <= 24 {
		return s
	}
	return s[:24] + "..."
}

// lintSteps is every request the bundle issues, including the trials arms.
func (b *Bundle) lintSteps() []Step {
	out := append(append([]Step{}, b.Setup...), b.Steps...)
	if b.Trials != nil {
		out = append(out, b.Trials.Marker, b.Trials.Control)
	}
	return out
}

func (b *Bundle) producedText() string {
	var sb strings.Builder
	for _, v := range b.Vars {
		sb.WriteString(v + "\n")
	}
	for _, s := range b.lintSteps() {
		sb.WriteString(s.URL + "\n" + s.Body + "\n")
		for _, h := range s.Headers {
			sb.WriteString(h + "\n")
		}
	}
	return sb.String()
}

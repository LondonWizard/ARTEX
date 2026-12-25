// Package oracle is ARTEX's deterministic verification spine (design §3). It is
// the one subsystem allowed to say "confirmed", and NO LLM sits in its decision
// path. A finding is CONFIRMED only when an engine-chosen marker, injected as
// input and observed in output, fires AND a mandatory benign negative control
// does not — the forgeability study behind the design found deterministic,
// out-of-band/non-attacker-controlled oracles cut fabricated success ~97%->0%
// where LLM judges failed ~50% of the time [design S1482/S0293].
//
// The package is pure logic + signed receipts: it decides a VERDICT from
// observations the caller gathered by sending the marker and control requests
// through ARTEX's existing scope-gated recording proxy. It plants nothing in the
// target — the "flag" is the engine's own nonce, observed, never written into
// the target's store. It is dependency-free (stdlib only).
package oracle

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"math/big"
	"strconv"
	"strings"
)

// Verdict is the four-state honest outcome (design §3.1/§3.2). It is never a
// bare boolean. NOT_REPRODUCED != NOT_VULNERABLE; a single-shot primitive that
// fired once but cannot re-fire is INCONCLUSIVE, not NOT_REPRODUCED; a class with
// no reliable black-box oracle, or a missing mandatory control, is SKIPPED —
// never silently CONFIRMED.
type Verdict string

const (
	Confirmed     Verdict = "CONFIRMED"
	NotReproduced Verdict = "NOT_REPRODUCED"
	Inconclusive  Verdict = "INCONCLUSIVE"
	Skipped       Verdict = "SKIPPED"
)

// Class is a vuln class that has a deterministic black-box oracle (design §3.1).
type Class string

const (
	SSTI         Class = "ssti"          // SSTI / command-injection arithmetic marker
	OpenRedirect Class = "open_redirect" // off-origin Location
	CORS         Class = "cors"          // reflected attacker Origin + credentials
	SSRF         Class = "ssrf"          // out-of-band callback
	IDOR         Class = "idor"          // BOLA: A's session reads B's object
)

// HasOracle reports whether a class has a deterministic oracle. Classes without
// one are reported as likely/INCONCLUSIVE, never confirmed (design §3.1).
func HasOracle(c Class) bool {
	switch c {
	case SSTI, OpenRedirect, CORS, SSRF, IDOR:
		return true
	}
	return false
}

// Attempt is the engine-chosen marker material bound to one verification. The
// marker is never a bare echo [design S1475/S1333]: it carries class-specific
// operands/host/origin/token so a response that merely reflects input cannot be
// mistaken for a vulnerability.
type Attempt struct {
	ID           string `json:"id"`
	Class        Class  `json:"class"`
	Target       string `json:"target"`                  // in-scope host the engagement authorized
	TargetOrigin string `json:"target_origin,omitempty"` // scheme://host for on/off-origin tests

	// SSTI / cmd-injection: product = A*B, and the product string is deliberately
	// absent from the request we send, so finding it in the response proves eval.
	OperandA int `json:"operand_a,omitempty"`
	OperandB int `json:"operand_b,omitempty"`
	Product  int `json:"product,omitempty"`

	// open_redirect / cors: an engine-chosen host/origin the target does not own.
	OffOriginHost   string `json:"off_origin_host,omitempty"`
	OffOriginOrigin string `json:"off_origin_origin,omitempty"`

	// generic nonce + ssrf out-of-band collaborator token.
	Nonce    string `json:"nonce"`
	OOBToken string `json:"oob_token,omitempty"`
}

func randInt(maxExclusive int64) int64 {
	n, err := rand.Int(rand.Reader, big.NewInt(maxExclusive))
	if err != nil {
		return 0
	}
	return n.Int64()
}

func randHex(nbytes int) string {
	b := make([]byte, nbytes)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// NewAttempt mints a fresh marker for a class against an authorized target.
// Operands are chosen so the product is a number unlikely to appear incidentally
// and is absent from the payload we send.
func NewAttempt(class Class, target, targetOrigin string) Attempt {
	a := Attempt{
		ID:           "atk_" + randHex(10),
		Class:        class,
		Target:       target,
		TargetOrigin: targetOrigin,
		Nonce:        "nu11ifi3d_" + randHex(8),
	}
	switch class {
	case SSTI:
		a.OperandA = int(1000 + randInt(9000)) // 4-digit
		a.OperandB = int(1000 + randInt(9000))
		a.Product = a.OperandA * a.OperandB
	case OpenRedirect, CORS:
		h := "oob-" + randHex(6) + ".artex-collab.invalid"
		a.OffOriginHost = h
		a.OffOriginOrigin = "https://" + h
	case SSRF:
		a.OOBToken = randHex(12)
	}
	return a
}

// SSTIPayload is the template expression to send so the server, if it evaluates
// templates, returns the product. The literal product never appears in it.
func (a Attempt) SSTIPayload() string {
	return fmt.Sprintf("${%d*%d}", a.OperandA, a.OperandB) // also try {{a*b}} variants at the call site
}

// Signal is what the engine observed for one request (the marker request, or the
// benign negative-control request). Fields not relevant to a class are ignored.
type Signal struct {
	Performed      bool            `json:"performed"`        // control: was the mandatory negative control actually run?
	Status         int             `json:"status"`           // HTTP status observed
	Body           string          `json:"body"`             // response body (as observed)
	LocationHeader string          `json:"location"`         // redirect target, if any
	ACAO           string          `json:"acao"`             // Access-Control-Allow-Origin reflected
	ACAC           bool            `json:"acac"`             // Access-Control-Allow-Credentials: true
	OOBCallbackHit bool            `json:"oob_callback_hit"` // did the engine collaborator receive a hit
	Contains       map[string]bool `json:"contains"`         // presence of named markers (e.g. B's sensitive field)
	SingleShot     bool            `json:"single_shot"`      // consumed nonce / rate-limited: cannot re-verify
}

func bodyHas(s, needle string) bool {
	return needle != "" && strings.Contains(s, needle)
}

// hostOf extracts the host from a (possibly relative) URL-ish Location value.
func hostOf(loc string) string {
	loc = strings.TrimSpace(loc)
	if loc == "" {
		return ""
	}
	if strings.HasPrefix(loc, "//") {
		loc = "https:" + loc
	}
	// scheme://host/...
	i := strings.Index(loc, "://")
	if i < 0 {
		return "" // relative -> on-origin
	}
	rest := loc[i+3:]
	if j := strings.IndexAny(rest, "/?#"); j >= 0 {
		rest = rest[:j]
	}
	if at := strings.LastIndex(rest, "@"); at >= 0 { // strip userinfo (rebind trick)
		rest = rest[at+1:]
	}
	if c := strings.Index(rest, ":"); c >= 0 {
		rest = rest[:c]
	}
	return strings.ToLower(rest)
}

// Evaluate decides the four-state verdict for an attempt from the marker signal
// and the MANDATORY negative control. It returns the verdict, whether the
// negative control passed (behaved benignly as required), and human reasons.
// A nil or not-performed control yields SKIPPED: the control is mandatory, not
// optional (design §3.1) — it is what stops a honeypot/always-200 target or a
// benign echo from reading as CONFIRMED.
func Evaluate(a Attempt, marker Signal, control *Signal) (Verdict, bool, []string) {
	var why []string
	add := func(f string, args ...any) { why = append(why, fmt.Sprintf(f, args...)) }

	if !HasOracle(a.Class) {
		add("class %q has no deterministic black-box oracle; reported likely, never confirmed", a.Class)
		return Skipped, false, why
	}
	if control == nil || !control.Performed {
		add("mandatory negative control was not performed; cannot confirm")
		return Skipped, false, why
	}
	if marker.SingleShot {
		add("single-shot primitive: the marker fired but cannot be re-verified from clean state; shipped with the original trace, not confirmed")
		return Inconclusive, false, why
	}

	switch a.Class {
	case SSTI:
		prod := strconv.Itoa(a.Product)
		if !bodyHas(marker.Body, prod) {
			add("arithmetic marker product %s absent from response: template not evaluated", prod)
			return NotReproduced, true, why
		}
		if bodyHas(control.Body, prod) {
			add("product %s also present in the negative control (literal template): signal is not attacker-controlled (echo/benign)", prod)
			return Inconclusive, false, why
		}
		add("product %s present only in the marker response, absent in the literal-template control: server-side evaluation confirmed", prod)
		return Confirmed, true, why

	case OpenRedirect:
		mOff := hostOf(marker.LocationHeader) == strings.ToLower(a.OffOriginHost)
		cOff := control.LocationHeader != "" && hostOf(control.LocationHeader) != "" &&
			hostOf(control.LocationHeader) != onOriginHost(a)
		if !mOff {
			add("marker redirect did not point at the engine-chosen off-origin host %q", a.OffOriginHost)
			return NotReproduced, true, why
		}
		if cOff {
			add("benign redirect_uri also left the origin: app redirects off-origin regardless — not an open redirect")
			return Inconclusive, false, why
		}
		add("marker redirected to off-origin %q while the benign control stayed on-origin: open redirect confirmed", a.OffOriginHost)
		return Confirmed, true, why

	case CORS:
		mReflect := strings.EqualFold(marker.ACAO, a.OffOriginOrigin) && marker.ACAC
		cReflect := control.ACAO != "" && !strings.EqualFold(control.ACAO, onOrigin(a))
		if !mReflect {
			add("attacker Origin not reflected with Access-Control-Allow-Credentials: true")
			return NotReproduced, true, why
		}
		if cReflect {
			add("negative-control Origin was also reflected: review manually (unconditional reflection breaks the control's assumption)")
			return Inconclusive, false, why
		}
		add("attacker Origin reflected + credentials allowed, control Origin not reflected: credentialed CORS confirmed")
		return Confirmed, true, why

	case SSRF:
		if !marker.OOBCallbackHit {
			add("no out-of-band callback from the marker request: SSRF not reproduced")
			return NotReproduced, true, why
		}
		if control.OOBCallbackHit {
			add("the benign control URL also triggered a callback: spurious signal, review manually")
			return Inconclusive, false, why
		}
		add("out-of-band callback received for the marker URL only: SSRF confirmed")
		return Confirmed, true, why

	case IDOR:
		got := marker.Status == 200 && marker.Contains[a.Nonce]
		ctrlDenied := control.Status == 403 || control.Status == 401 || control.Status == 404
		if !got {
			add("replaying A's session against B's object did not return B's data (status=%d)", marker.Status)
			return NotReproduced, true, why
		}
		if !ctrlDenied {
			add("the unrelated-id control returned status=%d (not denied): the object may be public, not an IDOR", control.Status)
			return Inconclusive, false, why
		}
		add("A's session read B's object (200 + B's marker) while an unrelated id was denied (status=%d): IDOR/BOLA confirmed", control.Status)
		return Confirmed, true, why
	}
	add("unhandled class")
	return Skipped, false, why
}

func onOriginHost(a Attempt) string {
	h := a.Target
	if i := strings.Index(h, "://"); i >= 0 {
		h = h[i+3:]
	}
	if j := strings.IndexAny(h, "/:"); j >= 0 {
		h = h[:j]
	}
	return strings.ToLower(h)
}

func onOrigin(a Attempt) string {
	if a.TargetOrigin != "" {
		return a.TargetOrigin
	}
	return "https://" + onOriginHost(a)
}

package replay

import (
	"crypto/hmac"
	"crypto/md5"  //nolint:gosec // md5 is a target-chosen algorithm, not ours
	"crypto/sha1" //nolint:gosec // sha1 is a target-chosen algorithm, not ours
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"hash"
	"net/url"
	"sort"
	"strings"
)

// Derived computes a value from other variables AT REPLAY TIME, so a bundle
// never has to carry an offline-computed credential literal -- a forged session
// cookie built from a leaked signing key, a predicted/signed reset token, a
// base64 blob pasted from the hunter's own tooling. Those literals are exactly
// the shape that passes the hunter's own replay (their value is still live) and
// fails an independent triager's fresh-identity replay (the derived value is
// stale or belongs to another identity). 7 of 11 false-confirmed findings in
// leg 3 carried one.
//
// Each Derived sets a run variable {{Name}} from a closed set of pure functions
// over Args. Args are template-expanded from vars first, so a derivation can
// consume a secret extracted in setup ({{signing_key}}) and feed a header, body
// or assertion. Derivations are recomputed after every setup/exploit step, to a
// fixpoint, so one derivation may depend on another and ordering never matters.
type Derived struct {
	// Name is the variable this derivation sets ({{name}} elsewhere).
	Name string `json:"name"`
	// Fn is one of the closed set below. Nothing else is allowed: a bundle may not
	// smuggle arbitrary computation, and a reviewer can read the whole vocabulary.
	Fn string `json:"fn"`
	// Args are the inputs, template-expanded from vars before Fn runs. Their count
	// and meaning depend on Fn (see deriveSpec).
	Args []string `json:"args,omitempty"`
}

// deriveSpec is one entry in the closed function set: how many args it takes and
// the implementation. argInfo documents the argument meaning for errors/docs.
type deriveSpec struct {
	minArgs int
	maxArgs int // 0 means == minArgs
	argInfo string
	fn      func(args []string) (string, error)
}

func b64urlNoPad(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

// deriveFns is the ENTIRE vocabulary of fn. Adding one is a deliberate, reviewed
// change; a bundle naming an fn not here fails validation.
var deriveFns = map[string]deriveSpec{
	// --- plain digests, lowercase hex of the concatenation of all args ---
	"md5": {1, 8, "data... (concatenated)", func(a []string) (string, error) {
		s := md5.Sum([]byte(strings.Join(a, ""))) //nolint:gosec
		return hex.EncodeToString(s[:]), nil
	}},
	"sha1": {1, 8, "data... (concatenated)", func(a []string) (string, error) {
		s := sha1.Sum([]byte(strings.Join(a, ""))) //nolint:gosec
		return hex.EncodeToString(s[:]), nil
	}},
	"sha256": {1, 8, "data... (concatenated)", func(a []string) (string, error) {
		s := sha256.Sum256([]byte(strings.Join(a, "")))
		return hex.EncodeToString(s[:]), nil
	}},
	// --- HMAC, key then message; hex and url-safe-base64 (no pad) variants ---
	"hmac-sha256-hex": {2, 2, "key, message", func(a []string) (string, error) {
		return hex.EncodeToString(hmacSum(sha256.New, a[0], a[1])), nil
	}},
	"hmac-sha256-b64url": {2, 2, "key, message", func(a []string) (string, error) {
		return b64urlNoPad(hmacSum(sha256.New, a[0], a[1])), nil
	}},
	"hmac-sha1-hex": {2, 2, "key, message", func(a []string) (string, error) {
		return hex.EncodeToString(hmacSum(sha1.New, a[0], a[1])), nil //nolint:gosec
	}},
	"hmac-sha1-b64url": {2, 2, "key, message", func(a []string) (string, error) {
		return b64urlNoPad(hmacSum(sha1.New, a[0], a[1])), nil //nolint:gosec
	}},
	// --- encodings ---
	"base64": {1, 1, "data", func(a []string) (string, error) {
		return base64.StdEncoding.EncodeToString([]byte(a[0])), nil
	}},
	"b64url": {1, 1, "data (url-safe, no padding)", func(a []string) (string, error) {
		return b64urlNoPad([]byte(a[0])), nil
	}},
	"urlencode": {1, 1, "data", func(a []string) (string, error) {
		return url.QueryEscape(a[0]), nil
	}},
	// --- JWT HS256: secret, payload-JSON [, header-JSON] ---
	"jwt-hs256": {2, 3, "secret, payload-json [, header-json]", deriveJWTHS256},
	// --- itsdangerous Signer.sign (django-concat key derivation, sha1): secret, value [, salt] ---
	"itsdangerous": {2, 3, "secret, value [, salt]", deriveItsDangerous},
}

func hmacSum(h func() hash.Hash, key, msg string) []byte {
	m := hmac.New(h, []byte(key))
	m.Write([]byte(msg))
	return m.Sum(nil)
}

// deriveApply runs one derivation's fn over already-expanded args.
func deriveApply(fn string, args []string) (string, error) {
	spec, ok := deriveFns[fn]
	if !ok {
		return "", fmt.Errorf("unknown derive fn %q", fn)
	}
	max := spec.maxArgs
	if max == 0 {
		max = spec.minArgs
	}
	if len(args) < spec.minArgs || len(args) > max {
		return "", fmt.Errorf("derive fn %q wants %s (%d..%d args), got %d", fn, spec.argInfo, spec.minArgs, max, len(args))
	}
	return spec.fn(args)
}

// deriveFnNames lists the vocabulary for error messages.
func deriveFnNames() string {
	names := make([]string, 0, len(deriveFns))
	for k := range deriveFns {
		names = append(names, k)
	}
	sort.Strings(names)
	return strings.Join(names, ", ")
}

func deriveJWTHS256(a []string) (string, error) {
	secret, payload := a[0], a[1]
	header := `{"alg":"HS256","typ":"JWT"}`
	if len(a) == 3 && strings.TrimSpace(a[2]) != "" {
		header = a[2]
	}
	if !json.Valid([]byte(payload)) {
		return "", fmt.Errorf("jwt-hs256: payload is not valid JSON")
	}
	if !json.Valid([]byte(header)) {
		return "", fmt.Errorf("jwt-hs256: header is not valid JSON")
	}
	signingInput := b64urlNoPad([]byte(header)) + "." + b64urlNoPad([]byte(payload))
	m := hmac.New(sha256.New, []byte(secret))
	m.Write([]byte(signingInput))
	return signingInput + "." + b64urlNoPad(m.Sum(nil)), nil
}

// deriveItsDangerous reproduces itsdangerous.Signer(secret[, salt]).sign(value)
// with the library defaults (key_derivation='django-concat', digest=sha1,
// sep='.'): derived_key = sha1(salt + 'signer' + secret); sig =
// b64url_nopad(hmac_sha1(derived_key, value)); result = value + '.' + sig.
// applyDerivations recomputes every derivation whose args are now resolvable,
// to a fixpoint (so a derivation may feed another), writing results into
// st.vars. A derivation whose args reference a var not yet extracted is simply
// skipped this call and retried after the next step. It returns an error only
// when a derivation's args ALL resolve but its fn rejects them -- that is a
// deterministic bundle defect, so the run should ERROR rather than silently
// "fail to reproduce".
func applyDerivations(st *runState, derives []Derived) error {
	if len(derives) == 0 {
		return nil
	}
	for pass := 0; pass <= len(derives); pass++ {
		changed := false
		for _, d := range derives {
			args := make([]string, len(d.Args))
			resolvable := true
			for i, a := range d.Args {
				v, err := expand(a, st.vars)
				if err != nil {
					resolvable = false
					break
				}
				args[i] = v
			}
			if !resolvable {
				continue // a source var is not available yet; retry after the next step
			}
			val, err := deriveApply(d.Fn, args)
			if err != nil {
				return fmt.Errorf("derive %q (%s): %w", d.Name, d.Fn, err)
			}
			if st.vars[d.Name] != val {
				st.vars[d.Name] = val
				changed = true
			}
		}
		if !changed {
			break
		}
	}
	return nil
}

func deriveItsDangerous(a []string) (string, error) {
	secret, value := a[0], a[1]
	salt := "itsdangerous.Signer"
	if len(a) == 3 && a[2] != "" {
		salt = a[2]
	}
	dk := sha1.Sum([]byte(salt + "signer" + secret)) //nolint:gosec
	m := hmac.New(sha1.New, dk[:])                   //nolint:gosec
	m.Write([]byte(value))
	return value + "." + b64urlNoPad(m.Sum(nil)), nil
}

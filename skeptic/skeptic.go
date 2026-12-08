// Package skeptic is U26: an independent triager on a DIFFERENT model family.
//
// The replay gate (U3) proves a behaviour reproduces from a clean identity. It
// cannot prove the behaviour is a vulnerability: intended features, self-only
// effects and overstated severities all replay perfectly. The Skeptic reads the
// claim, the replayed bundle and the observed trace and answers one question as
// a bounty triager would: is this a real security issue, and at what severity?
//
//	ARTEX_SKEPTIC_MODEL    e.g. qwen/qwen4-max   (unset = Skeptic off)
//	ARTEX_SKEPTIC_BASE_URL default = ARTEX_LLM_BASE_URL
//	ARTEX_SKEPTIC_API_KEY  default = OPENAI_API_KEY
//	ARTEX_SKEPTIC_PROXY    default = ARTEX_LLM_PROXY
package skeptic

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/bcyw/artex/internal/envsecret"
)

// Input is what the Skeptic sees.
type Input struct {
	Title, Class, Severity, Description, Impact string
	Bundle                                      json.RawMessage
	Trace                                       []string
}

// Verdict is the Skeptic's answer.
type Verdict struct {
	Real     bool   `json:"real"`
	Severity string `json:"severity"`
	Reason   string `json:"reason"`
	Model    string `json:"model"`
}

// Enabled reports whether a Skeptic model is configured.
func Enabled() bool { return strings.TrimSpace(os.Getenv("ARTEX_SKEPTIC_MODEL")) != "" }

func env(k, def string) string {
	if v := strings.TrimSpace(envsecret.Get(k)); v != "" {
		return v
	}
	return strings.TrimSpace(envsecret.Get(def))
}

const system = `You are an independent, sceptical triager for a vulnerability disclosure program. ` +
	`A hunter submitted a finding. A machine has ALREADY replayed its proof twice from freshly registered identities and the ` +
	`negative control failed, so the described behaviour is real. Your only job: decide whether that behaviour is a SECURITY ` +
	`VULNERABILITY with real impact on someone other than the attacker, and whether the claimed severity is honest. ` +
	`Reject: intended functionality, effects only on the attacker's own data, missing headers or banners without exploit, ` +
	`rate-limit absence without impact, information that is public by design. Accept real authz bypass, data exposure of ` +
	`other users/tenants, injection, RCE, SSRF to internal assets, account takeover, money/state abuse, secret leakage. ` +
	`Answer ONLY a JSON object: {"real": true|false, "severity": "critical|high|medium|low|none", "reason": "<= 2 sentences"}`

var jsonObj = regexp.MustCompile(`(?s)\{.*\}`)

// Review asks the Skeptic. Errors are returned, never guessed into a verdict.
func Review(ctx context.Context, in Input) (*Verdict, error) {
	model := strings.TrimSpace(os.Getenv("ARTEX_SKEPTIC_MODEL"))
	if model == "" {
		return nil, errors.New("skeptic disabled")
	}
	base := strings.TrimRight(env("ARTEX_SKEPTIC_BASE_URL", "ARTEX_LLM_BASE_URL"), "/")
	key := env("ARTEX_SKEPTIC_API_KEY", "OPENAI_API_KEY")
	proxy := env("ARTEX_SKEPTIC_PROXY", "ARTEX_LLM_PROXY")
	trace := strings.Join(in.Trace, "\n")
	if len(trace) > 6000 {
		trace = trace[:6000]
	}
	bundle := string(in.Bundle)
	if len(bundle) > 12000 {
		bundle = bundle[:12000]
	}
	user := fmt.Sprintf("TITLE: %s\nCLASS: %s\nCLAIMED SEVERITY: %s\n\nDESCRIPTION:\n%s\n\nIMPACT CLAIMED:\n%s\n\nREPLAYED PoC BUNDLE (JSON):\n%s\n\nOBSERVED REPLAY TRACE:\n%s",
		in.Title, in.Class, in.Severity, in.Description, in.Impact, bundle, trace)
	body, _ := json.Marshal(map[string]any{
		"model":       model,
		"temperature": 0,
		"max_tokens":  2000,
		"messages":    []map[string]string{{"role": "system", "content": system}, {"role": "user", "content": user}},
	})
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.Proxy = nil
	if proxy != "" {
		if pu, err := url.Parse(proxy); err == nil {
			tr.Proxy = http.ProxyURL(pu)
		}
	}
	client := &http.Client{Transport: tr, Timeout: 120 * time.Second}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, base+"/chat/completions", bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+key)
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("skeptic http %d: %.200s", resp.StatusCode, raw)
	}
	var out struct {
		Choices []struct {
			Message struct {
				Content string `json:"content"`
			} `json:"message"`
		} `json:"choices"`
	}
	if err := json.Unmarshal(raw, &out); err != nil || len(out.Choices) == 0 {
		return nil, fmt.Errorf("skeptic: bad response: %.200s", raw)
	}
	return parse(out.Choices[0].Message.Content, model)
}

func parse(content, model string) (*Verdict, error) {
	m := jsonObj.FindString(content)
	if m == "" {
		return nil, fmt.Errorf("skeptic: no JSON in answer: %.200s", content)
	}
	var v Verdict
	if err := json.Unmarshal([]byte(m), &v); err != nil {
		return nil, fmt.Errorf("skeptic: unparsable verdict: %v", err)
	}
	v.Severity = strings.ToLower(strings.TrimSpace(v.Severity))
	v.Model = model
	return &v, nil
}

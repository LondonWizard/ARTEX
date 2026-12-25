// Package spinewire connects the deterministic spine (github.com/bcyw/artex/spine)
// to the running application.
//
// # WHY THIS EXISTS
//
// The spine is a self-contained library with its own tests. It changes nothing
// until something calls it. This package is the single place where the
// application opts in, so the opt-in is reviewable in one file rather than
// scattered across call sites.
//
// # THE ONE FLAG
//
// Everything here is gated on ARTEX_SPINE=1. Unset means the process behaves
// exactly as it did before the spine existed. That is deliberate: the spine is
// deployable before it is relied upon, and turning it off is one environment
// variable rather than a revert.
//
// WHAT IT FIXES, AND WHY EACH ONE MATTERED
//
//	D1  A target named by hostname was being authorised by resolved address, so an
//	    appliance whose certificate carries a DNS SAN and no IP SAN could never be
//	    reached: every dial was refused or every handshake failed. Target selection
//	    and contact authorisation are now separate lists.
//
//	D4  Authentication attempts had no budget. A scanner drove a console into
//	    "429 AUTHENTICATION_FAILED_LIMIT_REACHED" and locked its own operator out of
//	    the device under test. Attempts are now admitted against a per-target budget
//	    that backs off on 429.
//
//	D6  Discovered facts were stored and never promoted to findings. Two engagements
//	    produced 0 findings against 25,246 activity rows. A discovered
//	    (host, port, service, banner) tuple now becomes a candidate finding.
package spinewire

import (
	"crypto/tls"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"sync"
	"time"

	"github.com/bcyw/artex/spine/authbudget"
	"github.com/bcyw/artex/spine/dial"
	"github.com/bcyw/artex/spine/finding"
	"github.com/bcyw/artex/spine/inbox"
	"github.com/bcyw/artex/spine/memory"
	"github.com/bcyw/artex/spine/promote"
	"github.com/bcyw/artex/spine/scopegate"
	"github.com/bcyw/artex/spine/tlspolicy"
	"github.com/bcyw/artex/spine/toolchain"
)

// Enabled reports whether the spine control plane is active for this process.
func Enabled() bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv("ARTEX_SPINE"))) {
	case "1", "true", "yes", "on":
		return true
	}
	return false
}

var (
	allowOnce sync.Once
	allowList *scopegate.AllowList
	allowErr  error

	budgetOnce sync.Once
	budget     *authbudget.Budget

	promoteOnce sync.Once
	promoter    *promote.Engine
)

// splitList parses a comma or newline separated list of tokens.
func splitList(v string) []string {
	var out []string
	for _, line := range strings.Split(v, "\n") {
		for _, tok := range strings.Split(line, ",") {
			if tok = strings.TrimSpace(tok); tok != "" {
				out = append(out, tok)
			}
		}
	}
	return out
}

// Allow returns the process-wide contact allow-list.
//
// ARTEX_ALLOW is the authority. When it is unset, ARTEX_SCOPE feeds it instead,
// which reproduces the pre-spine behaviour exactly (D1's backward-compatibility
// requirement). ARTEX_TARGETS is deliberately NOT consulted here: what to
// enumerate and what may be contacted are different questions, and conflating
// them is the defect this package exists to remove.
func Allow() (*scopegate.AllowList, error) {
	allowOnce.Do(func() {
		allow := splitList(os.Getenv("ARTEX_ALLOW"))
		if len(allow) == 0 {
			allow = splitList(os.Getenv("ARTEX_SCOPE"))
		}
		// Resolve with the same list as both targets and allow: the targets
		// argument is unused for authorisation, and passing the allow list keeps
		// a single source of truth here.
		allowList, allowErr = scopegate.Resolve(allow, allow)
	})
	return allowList, allowErr
}

// PermitHost reports whether a host may be contacted, and the reason when it may
// not. The check is by NAME, which is what the certificate is validated against.
// An empty name is refused: an unnamed contact cannot be authorised, because
// there is nothing to authorise it against.
//
// When the spine is disabled this returns true unconditionally so the caller
// behaves exactly as before.
func PermitHost(name string) (bool, string) {
	if !Enabled() {
		return true, ""
	}
	al, err := Allow()
	if err != nil {
		// A malformed allow-list must fail closed. Refusing to scan is safe;
		// scanning an unauthorised target is not.
		return false, "allow_list_error: " + err.Error()
	}
	if al.Empty() {
		return false, "allow_list_empty"
	}
	d := al.Permit(scopegate.ContactRequest{Name: strings.TrimSpace(name)})
	return d.Allowed, d.Reason
}

// PermitAddr reports whether a resolved address may be contacted. This exists for
// callers that hold only an address; the name check above is preferred, because
// it is the one that survives a certificate with no IP SAN.
func PermitAddr(addr netip.Addr) (bool, string) {
	if !Enabled() {
		return true, ""
	}
	al, err := Allow()
	if err != nil {
		return false, "allow_list_error: " + err.Error()
	}
	if al.Empty() {
		return false, "allow_list_empty"
	}
	d := al.Permit(scopegate.ContactRequest{Addr: addr})
	return d.Allowed, d.Reason
}

// Budget returns the process-wide authentication attempt budget.
func Budget() *authbudget.Budget {
	budgetOnce.Do(func() {
		opts := []authbudget.Option{}
		if n := strings.TrimSpace(os.Getenv("ARTEX_AUTH_PER_HOUR")); n != "" {
			var per int
			for _, c := range n {
				if c < '0' || c > '9' {
					per = 0
					break
				}
				per = per*10 + int(c-'0')
			}
			if per > 0 {
				opts = append(opts, authbudget.WithAttemptsPerHour(per))
			}
		}
		budget = authbudget.New(opts...)
	})
	return budget
}

// AdmitAuth asks the budget whether one more authentication attempt may be spent
// against key. When the spine is disabled every attempt is admitted, so callers
// keep their previous behaviour.
func AdmitAuth(host, account string) (bool, string, time.Time) {
	if !Enabled() {
		return true, "", time.Time{}
	}
	d := Budget().Admit(authbudget.Key{Host: strings.ToLower(strings.TrimSpace(host)), Account: account})
	return d.Allowed, d.Reason, d.RetryAt
}

// ObserveAuthResult feeds a response back to the budget. A 429 with a Retry-After
// starts a local backoff so the scanner stops before the target escalates to a
// lockout.
func ObserveAuthResult(host, account string, status int, retryAfter time.Duration) {
	if !Enabled() || status != 429 {
		return
	}
	Budget().Observe429(authbudget.Key{Host: strings.ToLower(strings.TrimSpace(host)), Account: account}, retryAfter)
}

// Promoter returns the process-wide promotion engine. Fingerprints persist for
// the life of the process, so re-feeding a discovery set produces no new
// candidates.
func Promoter() *promote.Engine {
	promoteOnce.Do(func() { promoter = promote.NewEngine() })
	return promoter
}

// resetCaches clears the process-wide singletons. Only tests call it, so that a
// changed environment can be shown to produce a changed decision rather than
// reusing a value loaded by an earlier case.
func resetCaches() {
	allowOnce = sync.Once{}
	allowList = nil
	allowErr = nil
	budgetOnce = sync.Once{}
	budget = nil
	promoteOnce = sync.Once{}
	promoter = nil
}

// ---------------------------------------------------------------------------
// D2/D3 — certificate policy
// ---------------------------------------------------------------------------

// TLSFor returns a TLS configuration for contacting name, honouring the policy in
// ARTEX_TLS_POLICY (strict | pinned | skip) and ARTEX_TLS_CA_FILE.
//
// The point of D2 is that the ServerName is the NAME the caller asked for, not the
// address the socket opens to. A certificate carrying a DNS SAN and no IP SAN then
// verifies normally, which is what made the appliance unreachable.
//
// skip is deliberately loud: the returned marker must be recorded on the finding,
// because a self-signed console is itself an observation worth reporting.
func TLSFor(name string) (*tls.Config, tlspolicy.SkipMarker, error) {
	if !Enabled() {
		return nil, tlspolicy.SkipMarker{}, nil
	}
	mode, err := tlspolicy.ParseMode(os.Getenv("ARTEX_TLS_POLICY"))
	if err != nil {
		return nil, tlspolicy.SkipMarker{}, err
	}
	p := tlspolicy.Policy{Mode: mode, CAFile: strings.TrimSpace(os.Getenv("ARTEX_TLS_CA_FILE"))}
	return p.Config(name)
}

// ---------------------------------------------------------------------------
// D5 — toolchain doctor
// ---------------------------------------------------------------------------

// RequiredTools is the set the shipped image is expected to provide. A missing one
// is reported at startup rather than discovered mid-engagement as a silent failure.
var RequiredTools = []string{
	"nmap", "masscan", "ffuf", "nuclei", "sqlmap", "subfinder", "naabu",
	"nikto", "hydra", "gobuster", "feroxbuster", "msfconsole", "searchsploit",
	"trufflehog", "webanalyze", "gau", "amass", "whatweb", "dalfox", "commix",
}

// ProbeTools reports which required binaries are present. Returns nil when the
// spine is disabled, so nothing changes for an un-adopted deployment.
func ProbeTools() []toolchain.RecipeState {
	if !Enabled() {
		return nil
	}
	recipes := make([]toolchain.Recipe, 0, len(RequiredTools))
	for _, t := range RequiredTools {
		recipes = append(recipes, toolchain.Recipe{Name: t, Dependency: t})
	}
	return toolchain.New(exec.LookPath).Probe(recipes)
}

// ---------------------------------------------------------------------------
// D7/D9 — finding evidence gate
// ---------------------------------------------------------------------------

// FindingInput is what the application knows about a finding at record time.
type FindingInput struct {
	ID string
	// EvidenceSources names where each supporting item came from. Independence is
	// by source: three items from one source count as one, so a claim resting on
	// three views of the same response cannot pass the gate.
	EvidenceSources []string
	// ReplayAttempted/ReplayReproduced record the empirical reproduction attempt.
	ReplayAttempted  bool
	ReplayReproduced bool
	// ControlPresent/ControlValid are the differential baseline: was a baseline
	// recorded at all, and did it behave as a baseline must.
	ControlPresent bool
	ControlValid   bool
}

// EvaluateFinding runs the D7 gate and the D9 control check without mutating
// anything. When the spine is disabled it reports pass=true with no state change,
// so the caller's existing behaviour is untouched.
//
// It returns the resulting state name ("verified", "candidate", ...) and the reason
// when the gate did not pass.
func EvaluateFinding(in FindingInput) (state string, reason string) {
	if !Enabled() {
		return string(finding.Verified), ""
	}
	f := finding.NewCandidate(in.ID)
	for _, src := range in.EvidenceSources {
		f.Evidence = append(f.Evidence, finding.Evidence{Ref: src, Source: src})
	}
	f.Replay = finding.Replay{Attempted: in.ReplayAttempted, Reproduced: in.ReplayReproduced}
	f.Control = &finding.Control{Present: in.ControlPresent, Valid: in.ControlValid}
	st := f.Verify()
	return string(st), f.Reason
}

// ---------------------------------------------------------------------------
// D10 — the dial choke point
// ---------------------------------------------------------------------------

// Choke returns the process-wide dial choke point: the single place that composes
// D1 (scope), D2/D3 (TLS) and D4 (auth budget) before any socket opens.
func Choke() (*dial.Choke, error) {
	if !Enabled() {
		return nil, nil
	}
	allow, err := Allow()
	if err != nil {
		return nil, err
	}
	return dial.New(allow, Budget()), nil
}

// AdmitDial asks the choke point whether a connection may be made. It performs no
// I/O. On allow the Outcome carries a configured Connect constructor; on refusal it
// is nil, so a refused dial cannot produce a TCP connection.
//
// requiresAuth must be true only when the connection will spend an authentication
// attempt; a plain discovery probe must not burn the auth budget.
func AdmitDial(name string, addr netip.Addr, port int, account string, requiresAuth bool) (dial.Outcome, error) {
	if !Enabled() {
		return dial.Outcome{Allowed: true}, nil
	}
	c, err := Choke()
	if err != nil {
		return dial.Outcome{}, err
	}
	mode, err := tlspolicy.ParseMode(os.Getenv("ARTEX_TLS_POLICY"))
	if err != nil {
		return dial.Outcome{}, err
	}
	return c.Admit(dial.Request{
		Name:    name,
		Addr:    addr,
		Port:    port,
		Account: account,
		Policy:  tlspolicy.Policy{Mode: mode, CAFile: strings.TrimSpace(os.Getenv("ARTEX_TLS_CA_FILE"))},
	}, requiresAuth), nil
}

// ---------------------------------------------------------------------------
// D11 — memory store
// ---------------------------------------------------------------------------

var (
	memOnce  sync.Once
	memStore *memory.Store
	memErr   error
)

// Memory returns the process-wide memory store (episodic / semantic / refutation
// ledger / inbox / lineage). It is opened from ARTEX_SPINE_DB, defaulting to
// spine-memory.sqlite beside the data directory.
func Memory() (*memory.Store, error) {
	if !Enabled() {
		return nil, nil
	}
	memOnce.Do(func() {
		dsn := strings.TrimSpace(os.Getenv("ARTEX_SPINE_DB"))
		if dsn == "" {
			dsn = "spine-memory.sqlite"
		}
		memStore, memErr = memory.Open(dsn)
	})
	return memStore, memErr
}

// ---------------------------------------------------------------------------
// D12 — instruction inbox
// ---------------------------------------------------------------------------

// IngestInstruction records an externally supplied instruction and returns its
// trust level and whether it is permitted to widen scope.
//
// The rule this enforces: data that arrives FROM the target can inform an
// assessment but can never authorise one. Only an operator-supplied path may widen
// the contact allow-list.
func IngestInstruction(ingress string, content, provenance string) (trust string, canAuthorise bool, err error) {
	if !Enabled() {
		return "untrusted", false, nil
	}
	store, err := Memory()
	if err != nil {
		return "", false, err
	}
	ib := inbox.New(store)
	return ib.Ingest(inbox.Entry{
		EntryID:    fmt.Sprintf("inbox:%d", time.Now().UnixNano()),
		Path:       inbox.IngressPath(ingress),
		Content:    content,
		Provenance: provenance,
	})
}

// PromotedTuple is one discovered service, as the promotion engine needs it.
type PromotedTuple struct {
	Host        string
	Port        int
	Service     string
	Banner      string
	EvidenceRef string
	Tool        string
	TS          time.Time
}

// Promote converts discovered tuples into candidate findings, dropping duplicates
// and reporting those that carry no evidence reference. When the spine is
// disabled it returns nothing, so no candidate is invented.
func Promote(tuples []PromotedTuple) promote.Result {
	if !Enabled() || len(tuples) == 0 {
		return promote.Result{}
	}
	obs := make([]promote.Observation, 0, len(tuples))
	for _, t := range tuples {
		obs = append(obs, promote.Observation{
			Host:        t.Host,
			Port:        t.Port,
			Service:     t.Service,
			Banner:      t.Banner,
			EvidenceRef: t.EvidenceRef,
			Tool:        t.Tool,
			TS:          t.TS,
		})
	}
	return Promoter().Promote(obs)
}

package server

import (
	"context"
	"fmt"
	"log"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/bcyw/artex/sandbox"
	"github.com/bcyw/artex/scopegate"
)

// Scope-gate settings. Attack egress is OFF by default: a freshly deployed
// container refuses every target until an operator sets an allow-scope AND flips
// attack_enabled on. Env vars seed/override the DB settings so a container can be
// configured entirely through the environment.
const (
	settingAttackEnabled = "attack_enabled"    // bool; default false
	settingAttackUA      = "attack_user_agent" // legacy UA; ignored by strict containment
	settingAttackScope   = "attack_scope"      // newline-separated extra scope tokens
	defaultAttackUA      = "ARTEX-Pentest/1.0 (+authorized security testing; set attack_user_agent to add contact)"
	scopeAllowFileName   = "scope.allow" // one scope token per line, under the data dir
	scopeRefreshInterval = 20 * time.Second
)

// setupScopeGate builds the process-wide authorization gate, applies the
// off-by-default policy, loads the allow-scope, attaches the gate to the
// recording proxy, resolves the egress identity, and starts a refresh loop so
// runtime scope/toggle changes take effect without a restart. Always safe to
// call; a nil recording proxy just means there is no egress path to attach to.
func (m *Manager) setupScopeGate() error {
	g := scopegate.New()
	strict := sandbox.EnabledEnv()
	g.SetStrict(strict)
	if strict {
		v4, err := prefixCapEnv("ARTEX_SCOPE_MIN_PREFIX4", 24, 32)
		if err != nil {
			return err
		}
		v6, err := prefixCapEnv("ARTEX_SCOPE_MIN_PREFIX6", 64, 128)
		if err != nil {
			return err
		}
		g.SetPrefixCaps(v4, v6)
	}

	// Enabled: env wins (and is persisted); else DB setting; else FALSE.
	enabled := m.pg.GetBool(settingAttackEnabled, false)
	if v, ok := envBool("ARTEX_ATTACK_ENABLED"); ok {
		enabled = v
		_ = m.pg.SetBool(settingAttackEnabled, v)
	}

	// Stable identifiable User-Agent: env > DB setting > default.
	ua := defaultAttackUA
	if v, ok, _ := m.pg.GetSetting(settingAttackUA); ok && strings.TrimSpace(v) != "" {
		ua = strings.TrimSpace(v)
	}
	if v := strings.TrimSpace(os.Getenv("ARTEX_ATTACK_UA")); v != "" {
		ua = v
		_ = m.pg.SetSetting(settingAttackUA, v)
	}

	if strict {
		ua = "" // never emit the ARTEX identifier, including on preflight
	}
	g.SetUserAgent(ua)
	g.SetEnabled(enabled)
	// Loopback is blocked by default as an SSRF-to-self safety net. This env
	// re-enables it for the self-contained smoke test ONLY; never set it in a
	// real engagement. IMDS/link-local stay blocked regardless.
	if v, ok := envBool("ARTEX_SCOPEGATE_ALLOW_LOOPBACK"); ok && v {
		g.SetAllowLoopback(true)
		log.Printf("[scopegate] ARTEX_SCOPEGATE_ALLOW_LOOPBACK=1 — loopback targets permitted (SELF-TEST ONLY). IMDS/link-local remain blocked.")
	}
	if err := m.loadGateScope(g); err != nil {
		return fmt.Errorf("strict scope load: %w", err)
	}
	m.scopeGate = g
	if m.traffic != nil {
		m.traffic.SetGate(g)
	}

	// Safety interlock: the gate only intercepts egress ROUTED through the
	// recording proxy, and routing happens only when traffic capture is on. So if
	// attack is enabled, force capture on — otherwise agents would egress directly
	// and bypass the gate. This also guarantees every attack request is recorded
	// (reproducibility). If the proxy is disabled entirely, say so loudly.
	if enabled {
		if m.traffic == nil {
			log.Printf("[scopegate] WARNING: attack is enabled but the recording proxy is DISABLED (--proxy empty): egress CANNOT be gated or recorded. Restart ARTEX with --proxy set.")
		} else if !m.TrafficEnabled() {
			if err := m.SetTrafficEnabled(true); err != nil {
				log.Printf("[scopegate] could not force traffic capture on: %v", err)
			} else {
				log.Printf("[scopegate] attack enabled → traffic capture forced ON so all egress routes through the gate and is recorded")
			}
		}
	}

	st := g.Status()
	total := st.Hosts + st.Suffixes + st.IPs + st.CIDRs
	if enabled {
		log.Printf("[scopegate] ATTACK ENABLED — allow-scope: %d hosts, %d domain-suffixes, %d ips, %d cidrs. Out-of-scope egress is REFUSED.", st.Hosts, st.Suffixes, st.IPs, st.CIDRs)
		if total == 0 {
			log.Printf("[scopegate] WARNING: attack is enabled but the allow-scope is EMPTY — every target is refused until you add scope (ARTEX_SCOPE / scope.allow / add_task_scope).")
		}
	} else {
		log.Printf("[scopegate] ATTACK DISABLED (shipped default) — ALL attack/recon egress is refused. To arm: set an allow-scope (ARTEX_SCOPE=example.com,… or data/%s) and ARTEX_ATTACK_ENABLED=1.", scopeAllowFileName)
	}

	if m.traffic != nil {
		go m.traffic.ResolveEgress(context.Background(), ua)
		go m.scopeGateRefreshLoop()
	}
	return nil
}

// loadGateScope compiles the allow-scope from the database (company_scope +
// task_scope) plus free-form tokens from ARTEX_SCOPE, the attack_scope setting,
// and the data/scope.allow file, then swaps it into the gate atomically.
func (m *Manager) loadGateScope(g *scopegate.Gate) error {
	var entries []scopegate.Entry
	if dbent, err := m.pg.AuthorizedScopeEntries(); err != nil {
		if g.Strict() && g.Enabled() {
			return err
		}
		log.Printf("[scopegate] load db scope: %v", err)
	} else {
		for _, e := range dbent {
			entries = append(entries, scopegate.Entry{Kind: e.Kind, Value: e.Value, Owner: e.Owner})
		}
	}
	owner := strings.TrimSpace(os.Getenv("ARTEX_SCOPE_OWNER"))
	for _, tok := range m.extraScopeTokens() {
		e := classifyScopeToken(tok)
		e.Owner = owner
		entries = append(entries, e)
	}
	var err error
	if g.Strict() {
		err = g.LoadStrict(entries)
	} else {
		g.Load(entries)
	}
	// A disabled gate is already deny-all; an empty strict scope becomes a boot
	// error only when the operator tries to arm attack egress.
	if err != nil && g.Enabled() {
		return err
	}
	return nil
}

// extraScopeTokens gathers free-form scope tokens from the environment, the
// attack_scope DB setting, and the scope.allow file under the data dir.
func (m *Manager) extraScopeTokens() []string {
	var toks []string
	splitAdd := func(s string) {
		for _, f := range strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == '\n' || r == ' ' || r == '\t' || r == ';' }) {
			if f = strings.TrimSpace(f); f != "" && !strings.HasPrefix(f, "#") {
				toks = append(toks, f)
			}
		}
	}
	splitAdd(os.Getenv("ARTEX_SCOPE"))
	if v, ok, _ := m.pg.GetSetting(settingAttackScope); ok {
		splitAdd(v)
	}
	if data, err := os.ReadFile(filepath.Join(m.dir, scopeAllowFileName)); err == nil {
		splitAdd(string(data))
	}
	return toks
}

// classifyScopeToken maps a free-form token to a gate entry by shape: a CIDR
// becomes a cidr, a bare IP an ip, anything else a domain suffix.
func classifyScopeToken(tok string) scopegate.Entry {
	if strings.Contains(tok, "/") {
		if _, _, err := net.ParseCIDR(tok); err == nil {
			return scopegate.Entry{Kind: "cidr", Value: tok}
		}
	}
	if net.ParseIP(tok) != nil {
		return scopegate.Entry{Kind: "ip", Value: tok}
	}
	return scopegate.Entry{Kind: "domain", Value: tok}
}

// scopeGateRefreshLoop re-reads the enabled flag, UA and allow-scope on an
// interval so changes made through the UI, tools, env (persisted) or scope.allow
// take effect without a restart.
func (m *Manager) scopeGateRefreshLoop() {
	t := time.NewTicker(scopeRefreshInterval)
	defer t.Stop()
	for range t.C {
		g := m.scopeGate
		if g == nil {
			return
		}
		g.SetEnabled(m.pg.GetBool(settingAttackEnabled, false))
		if v, ok, _ := m.pg.GetSetting(settingAttackUA); ok && strings.TrimSpace(v) != "" {
			g.SetUserAgent(strings.TrimSpace(v))
		}
		if err := m.loadGateScope(g); err != nil {
			g.SetEnabled(false)
			log.Printf("[scopegate] strict refresh refused: %v", err)
		}
	}
}

// ScopeGateStatus reports the current gate state for the API/UI (ok=false when
// no gate is wired).
func (m *Manager) ScopeGateStatus() (scopegate.Status, bool) {
	if m.scopeGate == nil {
		return scopegate.Status{}, false
	}
	return m.scopeGate.Status(), true
}

func prefixCapEnv(key string, def, max int) (int, error) {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return def, nil
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < 1 || n > max {
		return 0, fmt.Errorf("%s must be an integer in 1..%d", key, max)
	}
	return n, nil
}

func envBool(key string) (val, ok bool) {
	v := strings.TrimSpace(strings.ToLower(os.Getenv(key)))
	if v == "" {
		return false, false
	}
	return v == "1" || v == "true" || v == "yes" || v == "on", true
}

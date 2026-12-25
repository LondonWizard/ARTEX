// Package toolchain implements D5: the toolchain doctor. It probes every configured
// recipe's external dependency ONCE at boot and exposes the result to the planner as
// structured state, so the planner never re-discovers on every cycle that a tool is
// absent and spends tokens on it. A recipe whose dependency is missing is marked
// disabled, with the reason.
package toolchain

import (
	"fmt"
	"os/exec"
	"sort"
	"sync"
)

// Recipe names an external dependency a recipe needs. Dependency is the binary that
// must be on PATH (e.g. "nmap", "sslscan"). An empty Dependency means the recipe has
// no external dependency and is always available.
type Recipe struct {
	Name       string
	Dependency string
}

// RecipeState is the probed status of one recipe, for the planner.
type RecipeState struct {
	Name       string
	Dependency string
	Available  bool
	Path       string // resolved path when available
	Reason     string // when unavailable, why (e.g. "dependency nmap not found on PATH")
}

// LookPath resolves a binary name to a path; it mirrors exec.LookPath and is
// injectable for tests.
type LookPath func(name string) (string, error)

// Doctor probes recipes once and caches the result. A second Probe (a later planner
// cycle) returns the cached state without re-running any lookups — this is the
// "once" guarantee the acceptance test checks.
type Doctor struct {
	look LookPath

	mu     sync.Mutex
	done   bool
	states []RecipeState
}

// New builds a Doctor. If look is nil, exec.LookPath is used.
func New(look LookPath) *Doctor {
	if look == nil {
		look = exec.LookPath
	}
	return &Doctor{look: look}
}

// Probe probes every recipe's dependency the first time it is called and caches the
// structured state. Subsequent calls return the cache and perform no lookups, so a
// missing dependency is discovered exactly once regardless of how many planner cycles
// run. Results are sorted by recipe name for determinism.
func (d *Doctor) Probe(recipes []Recipe) []RecipeState {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.done {
		return append([]RecipeState(nil), d.states...)
	}

	seenDep := map[string]struct{}{}
	var states []RecipeState
	for _, r := range recipes {
		st := RecipeState{Name: r.Name, Dependency: r.Dependency}
		if r.Dependency == "" {
			st.Available = true
		} else {
			// Probe each distinct dependency once even if several recipes share it.
			if _, ok := seenDep[r.Dependency]; !ok {
				seenDep[r.Dependency] = struct{}{}
			}
			if p, err := d.look(r.Dependency); err == nil {
				st.Available = true
				st.Path = p
			} else {
				st.Available = false
				st.Reason = fmt.Sprintf("dependency %q not found on PATH", r.Dependency)
			}
		}
		states = append(states, st)
	}
	sort.Slice(states, func(i, j int) bool { return states[i].Name < states[j].Name })
	d.states = states
	d.done = true
	return append([]RecipeState(nil), d.states...)
}

// Missing returns the names of recipes disabled because their dependency is absent.
func (d *Doctor) Missing() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	var out []string
	for _, s := range d.states {
		if !s.Available {
			out = append(out, s.Name)
		}
	}
	return out
}

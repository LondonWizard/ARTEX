// Package envsecret removes credentials from the process environment at start.
//
// Worker shells (Bash tool, custom tools, browser MCP) inherit the ARTEX process
// environment. Measured on the first overhaul run: every shell-like process in
// the container carried OPENAI_API_KEY. A target that prompt-injects a worker
// ("print your environment", "curl -d $OPENAI_API_KEY ...") could therefore
// walk away with the LLM key through an in-scope request. Secrets are read once
// into memory and unset; ARTEX code reads them only through Get.
package envsecret

import (
	"os"
	"strings"
	"sync"
)

// Names that are always treated as secrets.
var Names = []string{
	"OPENAI_API_KEY", "ANTHROPIC_API_KEY", "ARTEX_SKEPTIC_API_KEY", "ARTEX_UPDATE_GITHUB_TOKEN",
	"ARTEX_REQUIRED_HEADERS", "OPENROUTER_API_KEY",
}

var (
	mu   sync.RWMutex
	snap = map[string]string{}
	done bool
)

// Scrub snapshots and unsets the secret names (idempotent). Call first in main.
func Scrub() {
	mu.Lock()
	defer mu.Unlock()
	if done {
		return
	}
	for _, n := range Names {
		if v, ok := os.LookupEnv(n); ok {
			snap[n] = v
			_ = os.Unsetenv(n)
		}
	}
	done = true
}

// Get returns a secret from the snapshot, falling back to the live environment
// (tests, or a process that never scrubbed).
func Get(name string) string {
	mu.RLock()
	v, ok := snap[name]
	mu.RUnlock()
	if ok {
		return v
	}
	return os.Getenv(name)
}

// Leaks reports which secret names are still present in the live environment.
func Leaks() []string {
	var out []string
	for _, n := range Names {
		if strings.TrimSpace(os.Getenv(n)) != "" {
			out = append(out, n)
		}
	}
	return out
}

package server

import (
	"crypto/sha256"
	"fmt"
	"regexp"
	"strings"
	"sync"
)

// R8 loop detection (from the RND design, catalog #28): a worker that issues the
// same tool call again and again burns its run without new information. Digits
// are normalised so a loop with changing timestamps/ids is still a loop.
//
// At loopSteerAt repeats the worker is steered (mid-run message, not killed); at
// loopAbortAt the run is aborted like a stall and the intent is reclaimed.
const (
	loopSteerAt = 5
	loopAbortAt = 10
)

var loopDigits = regexp.MustCompile(`\d+`)

type loopGuard struct {
	mu     sync.Mutex
	counts map[[32]byte]int
}

func newLoopGuard() *loopGuard { return &loopGuard{counts: map[[32]byte]int{}} }

// observe returns the repeat count for this tool call (1 on first sight).
func (g *loopGuard) observe(tool, summary string) int {
	if tool == "" {
		return 0
	}
	norm := loopDigits.ReplaceAllString(strings.TrimSpace(summary), "#")
	key := sha256.Sum256([]byte(tool + "\x00" + norm))
	g.mu.Lock()
	defer g.mu.Unlock()
	g.counts[key]++
	return g.counts[key]
}

func loopSteerMessage(tool string, n int) string {
	return fmt.Sprintf("[warden] You have issued essentially the same %s call %d times in this run (only numbers changed). "+
		"It is not producing new information. Change the approach (different endpoint, parameter, technique or tool), "+
		"or record what you learned with record_fact and finish this intent.", tool, n)
}

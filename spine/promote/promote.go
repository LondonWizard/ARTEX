// Package promote implements D6: deterministic promotion of a discovered fact to a
// candidate finding. This is the defect that produced zero findings — discovery
// wrote assets and workers recorded facts, but nothing ever converted either into a
// row in findings. A run accumulated tens of thousands of activity rows and zero
// findings while every step "succeeded".
//
// The promotion engine runs on every discovery result, not on a model decision.
// Every (host, port, service, banner) tuple becomes a candidate with a link to the
// evidence row, the tool and timestamp, and a stable fingerprint so the same tuple
// is never promoted twice. Candidates are cheap and expected to be numerous: volume
// is a metric, not a failure. The candidate stage separates "we saw something" from
// "we are asserting something".
package promote

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// Observation is one discovery result row fed to the engine.
type Observation struct {
	Host    string
	Port    int
	Service string
	Banner  string
	// EvidenceRef links back to the evidence row that produced this observation.
	// A candidate must carry one; an observation without it cannot be promoted.
	EvidenceRef string
	Tool        string
	TS          time.Time
}

// Candidate is a promoted tuple. It is a candidate finding, not yet an assertion.
type Candidate struct {
	Fingerprint string
	Host        string
	Port        int
	Service     string
	Banner      string
	EvidenceRef string
	Tool        string
	TS          time.Time
}

// Fingerprint is the stable identity of a (host, port, service, banner) tuple. It
// does not include the evidence ref, tool, or timestamp, so the same tuple seen
// again by a different tool or at a different time fingerprints identically and is
// not promoted twice. Host and service are lower-cased for stability.
func Fingerprint(host string, port int, service, banner string) string {
	// Length-prefixed join so no field boundary can be forged by field contents.
	parts := []string{
		strings.ToLower(strings.TrimSpace(host)),
		strconv.Itoa(port),
		strings.ToLower(strings.TrimSpace(service)),
		strings.TrimSpace(banner),
	}
	var b strings.Builder
	for _, p := range parts {
		fmt.Fprintf(&b, "%d:%s|", len(p), p)
	}
	sum := sha256.Sum256([]byte(b.String()))
	return hex.EncodeToString(sum[:])
}

// Result is the outcome of a promotion pass.
type Result struct {
	// New candidates promoted in this pass (deduped against all prior passes).
	New []Candidate
	// Skipped counts observations that could not be promoted because they carried
	// no evidence reference. These are reported, never silently dropped.
	Skipped []Observation
	// DuplicateCount counts observations whose fingerprint was already known.
	DuplicateCount int
}

// Engine promotes observations to candidates, remembering fingerprints across
// passes so re-feeding the same discovery set produces zero new candidates.
type Engine struct {
	seen map[string]struct{}
}

// NewEngine builds an empty engine.
func NewEngine() *Engine {
	return &Engine{seen: map[string]struct{}{}}
}

// Promote converts a batch of observations into new candidates. An observation with
// no EvidenceRef is skipped (and reported) because a candidate must link to its
// evidence. An observation whose fingerprint is already known is a duplicate and is
// counted but not re-promoted — within this batch and across all prior batches.
func (e *Engine) Promote(obs []Observation) Result {
	var res Result
	for _, o := range obs {
		if strings.TrimSpace(o.EvidenceRef) == "" {
			res.Skipped = append(res.Skipped, o)
			continue
		}
		fp := Fingerprint(o.Host, o.Port, o.Service, o.Banner)
		if _, ok := e.seen[fp]; ok {
			res.DuplicateCount++
			continue
		}
		e.seen[fp] = struct{}{}
		res.New = append(res.New, Candidate{
			Fingerprint: fp,
			Host:        o.Host,
			Port:        o.Port,
			Service:     o.Service,
			Banner:      o.Banner,
			EvidenceRef: o.EvidenceRef,
			Tool:        o.Tool,
			TS:          o.TS,
		})
	}
	return res
}

// Known reports how many distinct fingerprints the engine has promoted.
func (e *Engine) Known() int { return len(e.seen) }

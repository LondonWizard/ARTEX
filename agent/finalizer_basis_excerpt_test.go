package agent

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Autumn-27/norma/llm"
)

// Leg-3 finding: record_fact's contract asks a complete observation for a BASIS only (the host re-derives
// basis.excerpt from the verified activity), but the worker finalizer demanded a separate observation.excerpt the
// contract never mentions. Every finalization-blocked intent in four measured runs (44/44) was exactly this shape:
// a complete, host-verified current-run conclusion rejected, the intent marked blocked, the planner told it failed.
// A complete observation whose basis verifies as a current-run activity must satisfy completion; an observation
// with no verifiable basis, or one that is not complete, must still fail (the prior-run / empty-OOB tests cover the
// other refusals).
func TestWorkerCompletionAcceptsHostVerifiedBasisExcerpt(t *testing.T) {
	for _, mode := range []string{"basis_only", "incomplete"} {
		t.Run(mode, func(t *testing.T) {
			tools := intentTypeToolSet(t)
			created := operationTool(t, tools.PlannerTools(), "add_intent", map[string]any{"summary": "inspect parser", "route": map[string]any{"entry": "https://example.test/parser", "family": "parser"}})
			if created.IsError {
				t.Fatal(created.Flatten())
			}
			id := parseCreatedIntentID(t, created.Flatten())
			intent, _ := tools.ts.GetNode(id)
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "text/plain")
				_, _ = w.Write([]byte("parser endpoint: 404 not found"))
			}))
			defer server.Close()
			p := &experimentDriver{t: t}
			p.turns = []func(llm.CompletionRequest) []llm.StreamEvent{
				experimentTurn("fetch", "WebFetch", map[string]any{"url": server.URL}),
				func(req llm.CompletionRequest) []llm.StreamEvent {
					experimentResult(t, req, "fetch")
					return toolTurn("trace", "get_worker_trace", map[string]any{"intent_id": id})
				},
				func(req llm.CompletionRequest) []llm.StreamEvent {
					step := experimentStep(t, experimentSteps(t, req, "trace"), "WebFetch")
					obs := map[string]any{"state": "complete", "basis": experimentBasis(step)} // NO observation.excerpt
					if mode == "incomplete" {
						obs["state"] = "incomplete"
					}
					return toolTurn("handoff", "record_fact", map[string]any{
						"summary": "parser surface absent", "confidence": "observed",
						"experiment": map[string]any{
							"execution_state": "executed", "execution_basis": experimentBasis(step),
							"conclusion":  "the parser endpoint does not exist on this instance",
							"observation": obs,
						},
					})
				},
				func(req llm.CompletionRequest) []llm.StreamEvent {
					experimentResult(t, req, "handoff")
					return textTurn("conclusion handed off")
				},
			}
			// the finalizer nudges at most twice; pad with text turns so a refusal ends as "finalization failed".
			for i := 0; i < 3; i++ {
				p.turns = append(p.turns, func(llm.CompletionRequest) []llm.StreamEvent { return textTurn("already recorded") })
			}
			w := NewWorker(p, "scripted-fixture", t.TempDir(), nil, 0, 10)
			_, _, err := w.Execute(t.Context(), "worker", tools.taskID, nil, tools.ts, intent, nil, nil, nil, nil)
			switch mode {
			case "basis_only":
				if err != nil {
					t.Fatalf("complete host-verified conclusion was rejected: %v", err)
				}
			case "incomplete":
				if err == nil || !strings.Contains(err.Error(), "finalization failed") {
					t.Fatalf("an incomplete observation satisfied completion: %v", err)
				}
			}
		})
	}
}

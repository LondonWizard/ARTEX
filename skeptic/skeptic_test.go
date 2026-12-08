package skeptic

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestReviewParsesVerdict(t *testing.T) {
	var gotModel string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		var req map[string]any
		_ = json.Unmarshal(b, &req)
		gotModel, _ = req["model"].(string)
		_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"Sure.\n{\"real\": false, \"severity\": \"None\", \"reason\": \"intended feature\"}"}}]}`))
	}))
	defer srv.Close()
	t.Setenv("ARTEX_SKEPTIC_MODEL", "qwen/x")
	t.Setenv("ARTEX_SKEPTIC_BASE_URL", srv.URL)
	t.Setenv("ARTEX_SKEPTIC_API_KEY", "k")
	t.Setenv("ARTEX_SKEPTIC_PROXY", "")
	t.Setenv("ARTEX_LLM_PROXY", "")
	if !Enabled() {
		t.Fatal("should be enabled")
	}
	v, err := Review(context.Background(), Input{Title: "t", Bundle: json.RawMessage(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	if v.Real || v.Severity != "none" || !strings.Contains(v.Reason, "intended") || v.Model != "qwen/x" || gotModel != "qwen/x" {
		t.Fatalf("bad verdict %+v model %q", v, gotModel)
	}
}

func TestReviewErrorsAreNotVerdicts(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(500) }))
	defer srv.Close()
	t.Setenv("ARTEX_SKEPTIC_MODEL", "m")
	t.Setenv("ARTEX_SKEPTIC_BASE_URL", srv.URL)
	t.Setenv("ARTEX_LLM_PROXY", "")
	if _, err := Review(context.Background(), Input{}); err == nil {
		t.Fatal("500 must be an error")
	}
	if _, err := parse("no json here", "m"); err == nil {
		t.Fatal("no JSON must be an error")
	}
}

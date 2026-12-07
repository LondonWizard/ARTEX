package agent

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestExtraBodyMergedIntoPost(t *testing.T) {
	var got map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(b, &got)
		w.WriteHeader(200)
	}))
	defer srv.Close()
	t.Setenv("ARTEX_LLM_EXTRA_BODY", `{"provider":{"order":["DeepInfra"],"allow_fallbacks":false},"model":"must-not-override"}`)
	c, err := quotaAwareHTTPClient("", "")
	if err != nil {
		t.Fatal(err)
	}
	req, _ := http.NewRequest(http.MethodPost, srv.URL+"/chat/completions", bytes.NewReader([]byte(`{"model":"m1","messages":[]}`)))
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if got["model"] != "m1" {
		t.Fatalf("existing key overwritten: %v", got["model"])
	}
	p, ok := got["provider"].(map[string]any)
	if !ok || p["allow_fallbacks"] != false {
		t.Fatalf("provider not merged: %v", got)
	}
}

func TestExtraBodyInvalidIgnored(t *testing.T) {
	t.Setenv("ARTEX_LLM_EXTRA_BODY", `not json`)
	if extraBodyFromEnv() != nil {
		t.Fatal("invalid JSON must be ignored")
	}
}

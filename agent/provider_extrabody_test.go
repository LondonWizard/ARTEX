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

func TestSanitizeContentPartsFillsMissingText(t *testing.T) {
	var got map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(b, &got)
		w.WriteHeader(200)
	}))
	defer srv.Close()
	t.Setenv("ARTEX_LLM_EXTRA_BODY", "")
	c, _ := quotaAwareHTTPClient("", "")
	body := `{"model":"m","messages":[{"role":"tool","content":[{"type":"text"},{"type":"text","text":"ok"},{"type":"image_url","image_url":{"url":"x"}},{"type":"text","text":"  "}]}]}`
	req, _ := http.NewRequest(http.MethodPost, srv.URL+"/chat/completions", bytes.NewReader([]byte(body)))
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	parts := got["messages"].([]any)[0].(map[string]any)["content"].([]any)
	if parts[0].(map[string]any)["text"] != "(empty output)" || parts[1].(map[string]any)["text"] != "ok" || parts[3].(map[string]any)["text"] != "(empty output)" {
		t.Fatalf("parts %v", parts)
	}
	if parts[2].(map[string]any)["type"] != "image_url" {
		t.Fatal("non-text parts must be left alone")
	}
}

func TestSanitizeEmptyStringToolContent(t *testing.T) {
	var got map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(b, &got)
	}))
	defer srv.Close()
	c, _ := quotaAwareHTTPClient("", "")
	body := `{"messages":[{"role":"assistant","content":"","tool_calls":[{"id":"1"}]},{"role":"tool","tool_call_id":"1","content":""},{"role":"user","content":"hi"},{"role":"tool","tool_call_id":"2"},{"role":"assistant","tool_calls":[{"id":"3"}]}]}`
	req, _ := http.NewRequest(http.MethodPost, srv.URL, bytes.NewReader([]byte(body)))
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	msgs := got["messages"].([]any)
	if msgs[0].(map[string]any)["content"] != "" {
		t.Fatal("assistant content must be left alone")
	}
	if _, has := msgs[4].(map[string]any)["content"]; has {
		t.Fatal("assistant without content must stay without content")
	}
	if msgs[1].(map[string]any)["content"] != "(empty output)" || msgs[2].(map[string]any)["content"] != "hi" || msgs[3].(map[string]any)["content"] != "(empty output)" {
		t.Fatalf("%v", msgs)
	}
}

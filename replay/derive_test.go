package replay

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// Known-answer vectors cross-checked against Python stdlib (hashlib/hmac/base64),
// PyJWT (jwt-hs256), and the itsdangerous library (itsdangerous) -- see
// work/FINDINGS.md vec.py. A change that breaks any of these breaks replay of a
// real forged/signed credential.
func TestDeriveKnownAnswers(t *testing.T) {
	cases := []struct {
		fn   string
		args []string
		want string
	}{
		{"sha256", []string{"hello"}, "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"},
		{"sha1", []string{"hello"}, "aaf4c61ddcc5e8a2dabede0f3b482cd9aea9434d"},
		{"md5", []string{"hello"}, "5d41402abc4b2a76b9719d911017c592"},
		{"sha256", []string{"a", "b"}, "fb8e20fc2e4c3f248c60c39bd652f3c1347298bb977b8b4d5903b85055620603"},
		{"hmac-sha256-hex", []string{"k", "m"}, "b60090e3052297aeb5a080889ce2fc4bca957e756faeb4df7d31800ca1e771ec"},
		{"hmac-sha256-b64url", []string{"k", "m"}, "tgCQ4wUil661oICInOL8S8qVfnVvrrTffTGADKHncew"},
		{"hmac-sha1-hex", []string{"k", "m"}, "772b71c8a2997e768be01d9711e4a4f34a24ef33"},
		{"hmac-sha1-b64url", []string{"k", "m"}, "dytxyKKZfnaL4B2XEeSk80ok7zM"},
		{"base64", []string{"hello"}, "aGVsbG8="},
		{"b64url", []string{"hello"}, "aGVsbG8"},
		{"urlencode", []string{"a b&c=d"}, "a+b%26c%3Dd"},
		{"jwt-hs256", []string{"secret", `{"user":"admin","id":1}`},
			"eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJ1c2VyIjoiYWRtaW4iLCJpZCI6MX0.vaxWjAR9hs7fZF8HTOG00b2_xaESRsgOTx22ZnZKT0k"},
		{"itsdangerous", []string{"secret", "hello"}, "hello.7KTthSs1fJgtbigPvFpQH1bpoGA"},
		{"itsdangerous", []string{"secret", "hello", "mysalt"}, "hello.iztw15K2wATD43N3lXsYrD24EcY"},
	}
	for _, c := range cases {
		got, err := deriveApply(c.fn, c.args)
		if err != nil {
			t.Fatalf("%s%v: %v", c.fn, c.args, err)
		}
		if got != c.want {
			t.Errorf("%s%v = %q, want %q", c.fn, c.args, got, c.want)
		}
	}
}

func TestDeriveValidate(t *testing.T) {
	bad := []string{
		`{"target":"http://x","steps":[{"name":"s","method":"GET","url":"/"}],"assert":[{"status":200}],"derive":[{"name":"t","fn":"nope","args":["x"]}]}`,
		`{"target":"http://x","steps":[{"name":"s","method":"GET","url":"/"}],"assert":[{"status":200}],"derive":[{"name":"","fn":"sha256","args":["x"]}]}`,
		`{"target":"http://x","steps":[{"name":"s","method":"GET","url":"/"}],"assert":[{"status":200}],"derive":[{"name":"t","fn":"hmac-sha256-hex","args":["only-one"]}]}`,
		`{"target":"http://x","steps":[{"name":"s","method":"GET","url":"/"}],"assert":[{"status":200}],"derive":[{"name":"t","fn":"sha256","args":["x"]},{"name":"t","fn":"md5","args":["y"]}]}`,
	}
	for i, j := range bad {
		if _, err := Parse([]byte(j)); err == nil {
			t.Errorf("case %d: expected validation error", i)
		}
	}
}

// TestDeriveReplayTimeToken proves a forged signed token is rebuilt at replay
// time from a freshly-extracted secret and used in a later step -- the exact
// shape leg 3 saw fail independent replay as a pasted literal.
func TestDeriveReplayTimeToken(t *testing.T) {
	var gotAuth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		key := "s3cr3t-" + r.Host
		switch {
		case strings.HasPrefix(r.URL.Path, "/leak"):
			json.NewEncoder(w).Encode(map[string]string{"key": key})
		case strings.HasPrefix(r.URL.Path, "/admin"):
			gotAuth = r.Header.Get("Authorization")
			// accept ONLY a correct HS256 token over the leaked key (so the control,
			// which sends a bogus token, is correctly rejected).
			want, _ := deriveApply("jwt-hs256", []string{key, `{"role":"admin"}`})
			if r.Header.Get("Authorization") == "Bearer "+want {
				w.WriteHeader(http.StatusOK)
				w.Write([]byte(`{"ok":true,"role":"admin"}`))
			} else {
				w.WriteHeader(http.StatusUnauthorized)
				w.Write([]byte(`{"error":"bad token"}`))
			}
		}
	}))
	defer srv.Close()

	bundle := `{
	  "target": "` + srv.URL + `",
	  "setup": [
	    {"name":"leak","method":"GET","url":"/leak","extract":[{"var":"key","from":"body","json":"key"}]}
	  ],
	  "derive": [
	    {"name":"jwt","fn":"jwt-hs256","args":["{{key}}","{\"role\":\"admin\"}"]}
	  ],
	  "steps": [
	    {"name":"use","method":"GET","url":"/admin","headers":{"Authorization":"Bearer {{jwt}}"}}
	  ],
	  "assert": [{"step":"use","status":200,"body_contains":"admin"}],
	  "control": {"steps":[{"name":"use","method":"GET","url":"/admin","headers":{"Authorization":"Bearer not-a-token"}}]}
	}`
	b, err := Parse([]byte(bundle))
	if err != nil {
		t.Fatal(err)
	}
	res := Run(context.Background(), b, Options{})
	if res.Verdict != Reproduced {
		t.Fatalf("verdict=%s reason=%s", res.Verdict, res.Reason)
	}
	_ = gotAuth // the control runs last; Reproduced already proves the steps' derived JWT was accepted and the control's bogus token was rejected
}

func TestDeriveErrorAbortsRun(t *testing.T) {
	// jwt payload that is not valid JSON -> deterministic derive error -> ERROR verdict.
	bundle := `{"target":"http://127.0.0.1:1","derive":[{"name":"j","fn":"jwt-hs256","args":["k","not json"]}],
	  "steps":[{"name":"s","method":"GET","url":"/","headers":{"X":"{{j}}"}}],"assert":[{"status":200}],
	  "control":{"steps":[{"name":"s","method":"GET","url":"/"}]}}`
	b, err := Parse([]byte(bundle))
	if err != nil {
		t.Fatal(err)
	}
	res := Run(context.Background(), b, Options{})
	if res.Verdict != Errored || !strings.Contains(res.Reason, "jwt-hs256") {
		t.Fatalf("want ERROR mentioning jwt-hs256, got %s / %s", res.Verdict, res.Reason)
	}
}

package main

import (
	"database/sql"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bcyw/artex/replay"
)

func TestWritePackRendersFromBundle(t *testing.T) {
	b := &replay.Bundle{Target: "https://app.test", Title: "t",
		Setup:   []replay.Step{{Name: "reg", Method: "POST", URL: "/register", Body: `{"u":"a{{nonce}}"}`, Headers: map[string]string{"Content-Type": "application/json"}, Extract: []replay.Extract{{Var: "id", JSON: "id"}}}},
		Steps:   []replay.Step{{Name: "read", Method: "GET", URL: "/notes/1", Jar: "attacker"}},
		Assert:  []replay.Assertion{{Step: "read", BodyContains: "victim"}},
		Control: &replay.Control{Steps: []replay.Step{{Name: "read", Method: "GET", URL: "/notes/{{id}}"}}}}
	if err := b.Validate(); err != nil {
		t.Fatal(err)
	}
	f := finding{ID: 7, Name: "Notes IDOR", Severity: "high", Class: "idor", Description: "desc", Impact: "imp", Remediation: "fix",
		Bundle: sql.NullString{String: "{}", Valid: true}, ReceiptID: sql.NullInt64{Int64: 3, Valid: true},
		Result: sql.NullString{String: `{"verdict":"REPRODUCED","runs":[{"run":1,"pass":true,"exchanges":[{"phase":"steps","step":"read","method":"GET","url":"https://app.test/notes/1","status":200,"body_sha256":"abcdef0123456789abcdef"}]}]}`, Valid: true},
		Reason: sql.NullString{String: "2/2 runs passed", Valid: true}}
	dir := filepath.Join(t.TempDir(), "F7")
	if err := writePack(dir, f, b, "X-Prog: secret"); err != nil {
		t.Fatal(err)
	}
	rep, _ := os.ReadFile(filepath.Join(dir, "REPORT.md"))
	for _, want := range []string{"curl -sS -i", "'https://app.test/notes/1'", "Negative control", "body contains `victim`", "| 1 | GET https://app.test/notes/1 | 200 |"} {
		if !strings.Contains(string(rep), want) {
			t.Errorf("REPORT.md lacks %q", want)
		}
	}
	run, _ := os.ReadFile(filepath.Join(dir, "run.sh"))
	if strings.Contains(string(run), "secret") || !strings.Contains(string(run), "PROGRAM_HEADER_VALUE") {
		t.Error("run.sh must reference the header by variable, never embed its value")
	}
	man, _ := os.ReadFile(filepath.Join(dir, "MANIFEST.sha256"))
	if strings.Count(string(man), "\n") != 4 {
		t.Errorf("manifest: %s", man)
	}
}

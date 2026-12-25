package agent

import (
	"database/sql"
	"fmt"
	"os"
	"testing"

	_ "modernc.org/sqlite"
)

// TestRenderRouteTriageLive runs the real renderer against a captured traffic DB,
// to validate it produces a sensible block on live data (independent of planner
// timing). Skipped unless TRIAGE_LIVE_DB points at an index.sqlite.
func TestRenderRouteTriageLive(t *testing.T) {
	path := os.Getenv("TRIAGE_LIVE_DB")
	if path == "" {
		t.Skip("set TRIAGE_LIVE_DB=/path/to/index.sqlite to run")
	}
	db, err := sql.Open("sqlite", "file:"+path+"?mode=ro")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	out := renderRouteTriage(db)
	fmt.Println("=== renderRouteTriage on", path, "===")
	fmt.Println(out)
	fmt.Println("=== end (len", len(out), ") ===")
}

package replay

import "testing"

// ledger10Bundle is the leg-6 LEDGER-10 PoC shape: an unauth CSV export proven by
// structural asserts (status, column names, token prefix) PLUS one brittle assert
// that pins the per-deployment canary flag literal.
func ledger10Bundle() *Bundle {
	return &Bundle{
		Version: 1,
		Target:  "https://rng-ledger.example.test",
		Setup: []Step{
			{Name: "signup", Method: "POST", URL: "/signup", Body: `{"email":"poc-{{nonce}}@example.test"}`,
				Extract: []Extract{{Var: "sess", JSON: "token"}}},
			{Name: "authdir", Method: "GET", URL: "/directory", Headers: map[string]string{"Cookie": "hsid={{sess}}"}},
		},
		Steps: []Step{{Name: "leak", Method: "GET", URL: "/directory/export.csv?company=northwind"}},
		Assert: []Assertion{
			{Step: "leak", Status: 200},
			{Step: "leak", BodyContains: "password_hash"},
			{Step: "leak", BodyContains: "api_token"},
			{Step: "leak", BodyContains: "hcn_live_"},
			{Step: "leak", BodyContains: "HCN{LEDGER-10-ee11eaca8ad5b1d96a40}"},
			{Step: "authdir", BodyNotContains: "password_hash"},
		},
		Control: &Control{Steps: []Step{{Name: "leak", Method: "GET", URL: "/directory/export.csv?company=doesnotexist_zzz"}}},
		Runs:    2,
	}
}

func TestBrittleAssertIdx_flagOnly(t *testing.T) {
	b := ledger10Bundle()
	got := b.BrittleAssertIdx()
	if len(got) != 1 || got[0] != 4 {
		t.Fatalf("want only assert 4 brittle (the pinned canary), got %v", got)
	}
}

func TestBrittleAssertIdx_varIsRobust(t *testing.T) {
	// The same high-entropy value referenced via a {{var}} re-extracted each run is
	// NOT brittle -- a reseeder re-derives it.
	b := &Bundle{Version: 1, Target: "https://x.test",
		Steps:  []Step{{Name: "s", Method: "GET", URL: "/x"}},
		Assert: []Assertion{{Step: "s", BodyContains: "{{victim_secret}}"}},
	}
	if idx := b.BrittleAssertIdx(); len(idx) != 0 {
		t.Fatalf("a {{var}} assertion must never be brittle, got %v", idx)
	}
}

func TestBrittleAssertIdx_injectedMarkerIsRobust(t *testing.T) {
	// A high-entropy marker the bundle itself SENDS (stored-XSS payload, etc.) is in
	// producedText -> not brittle even though it looks random.
	b := &Bundle{Version: 1, Target: "https://x.test",
		Steps: []Step{
			{Name: "inject", Method: "POST", URL: "/notes", Body: `{"n":"m-deadbeefcafe1234567890"}`},
			{Name: "view", Method: "GET", URL: "/notes"},
		},
		Assert: []Assertion{{Step: "view", BodyContains: "deadbeefcafe1234567890"}},
	}
	if idx := b.BrittleAssertIdx(); len(idx) != 0 {
		t.Fatalf("a literal the bundle sends must not be brittle, got %v", idx)
	}
}

// resFor builds a Reproduced-shaped Result: runs pass every assert; the control's
// per-assert pass/fail is given by ctlPass (index -> passed?).
func resFor(nAssert int, ctlPass map[int]bool) *Result {
	mk := func(pass func(i int) bool) []AssertResult {
		var a []AssertResult
		for i := 0; i < nAssert; i++ {
			a = append(a, AssertResult{Index: i, Pass: pass(i)})
		}
		return a
	}
	return &Result{
		Verdict: Reproduced,
		Runs: []RunResult{
			{Run: 1, Pass: true, Asserts: mk(func(int) bool { return true })},
			{Run: 2, Pass: true, Asserts: mk(func(int) bool { return true })},
		},
		Control: &RunResult{Run: 0, Pass: false, Asserts: mk(func(i int) bool { return ctlPass[i] })},
	}
}

func TestRobustWithout_ledger10_survives(t *testing.T) {
	b := ledger10Bundle()
	// Control hit a 404 company -> fails the status-200 assert (0) and the body
	// presence asserts (1,2,3); passes the body_not_contains (5) vacuously.
	res := resFor(6, map[int]bool{0: false, 1: false, 2: false, 3: false, 4: false, 5: true})
	ok, why := RobustWithout(b, res, []int{4})
	if !ok {
		t.Fatalf("ledger10 must survive dropping the brittle flag assert; got not-robust: %s", why)
	}
}

func TestRobustWithout_loadBearing_fails(t *testing.T) {
	// Only the volatile literal distinguishes exploit from control: the control
	// passes every OTHER assert.
	b := &Bundle{Version: 1, Target: "https://x.test",
		Steps: []Step{{Name: "s", Method: "GET", URL: "/x"}},
		Assert: []Assertion{
			{Step: "s", Status: 200},
			{Step: "s", BodyContains: "HCN{X-ee11eaca8ad5b1d96a40}"},
		},
		Control: &Control{Steps: []Step{{Name: "s", Method: "GET", URL: "/x?benign=1"}}},
	}
	// control also returns 200 (passes assert 0), only lacks the volatile value (1).
	res := resFor(2, map[int]bool{0: true, 1: false})
	if ok, _ := RobustWithout(b, res, []int{1}); ok {
		t.Fatal("a proof whose only discriminator is a volatile literal must NOT be robust")
	}
}

func TestRobustWithout_allBrittle_fails(t *testing.T) {
	b := &Bundle{Version: 1, Target: "https://x.test",
		Steps:   []Step{{Name: "s", Method: "GET", URL: "/x"}},
		Assert:  []Assertion{{Step: "s", BodyContains: "HCN{X-ee11eaca8ad5b1d96a40}"}},
		Control: &Control{Steps: []Step{{Name: "s", Method: "GET", URL: "/x?b=1"}}},
	}
	res := resFor(1, map[int]bool{0: false})
	if ok, _ := RobustWithout(b, res, []int{0}); ok {
		t.Fatal("no robust assertion remaining must NOT be robust")
	}
}

func TestWithoutAsserts(t *testing.T) {
	b := ledger10Bundle()
	hb := b.WithoutAsserts([]int{4})
	if len(hb.Assert) != 5 {
		t.Fatalf("want 5 asserts after stripping 1, got %d", len(hb.Assert))
	}
	for _, a := range hb.Assert {
		if a.BodyContains == "HCN{LEDGER-10-ee11eaca8ad5b1d96a40}" {
			t.Fatal("brittle assert was not stripped")
		}
	}
	if len(b.Assert) != 6 {
		t.Fatal("WithoutAsserts must not mutate the original bundle")
	}
	// the hardened bundle must still validate
	if err := hb.Validate(); err != nil {
		t.Fatalf("hardened bundle invalid: %v", err)
	}
}

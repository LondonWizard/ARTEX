package replay

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// labApp: register -> session cookie; /notes/{id} leaks any user's note (IDOR);
// /balance + /withdraw has a check-then-act race.
func labApp(t *testing.T) *httptest.Server {
	var mu sync.Mutex
	users := map[string]string{} // session -> user
	notes := map[int]string{1: "victim-secret-note"}
	owner := map[int]string{1: "victim"}
	balance := map[string]int{}
	n := 1
	mux := http.NewServeMux()
	mux.HandleFunc("/register", func(w http.ResponseWriter, r *http.Request) {
		u := r.FormValue("user")
		mu.Lock()
		n++
		sid := fmt.Sprintf("s%d", n)
		users[sid] = u
		notes[n] = "note of " + u
		owner[n] = u
		balance[u] = 100
		mu.Unlock()
		http.SetCookie(w, &http.Cookie{Name: "sid", Value: sid, Path: "/"})
		_ = json.NewEncoder(w).Encode(map[string]any{"user": u, "note_id": n})
	})
	mux.HandleFunc("/notes/", func(w http.ResponseWriter, r *http.Request) {
		c, err := r.Cookie("sid")
		mu.Lock()
		defer mu.Unlock()
		if err != nil || users[c.Value] == "" {
			http.Error(w, "login", 401)
			return
		}
		var id int
		fmt.Sscanf(strings.TrimPrefix(r.URL.Path, "/notes/"), "%d", &id)
		fmt.Fprintf(w, `{"id":%d,"owner":%q,"text":%q}`, id, owner[id], notes[id])
	})
	mux.HandleFunc("/withdraw", func(w http.ResponseWriter, r *http.Request) {
		c, _ := r.Cookie("sid")
		mu.Lock()
		u := users[c.Value]
		b := balance[u]
		mu.Unlock()
		if b < 100 {
			http.Error(w, "insufficient", 400)
			return
		}
		time.Sleep(20 * time.Millisecond)
		mu.Lock()
		balance[u] -= 100
		mu.Unlock()
		fmt.Fprint(w, "ok")
	})
	mux.HandleFunc("/balance", func(w http.ResponseWriter, r *http.Request) {
		c, _ := r.Cookie("sid")
		mu.Lock()
		defer mu.Unlock()
		fmt.Fprintf(w, `{"balance":%d}`, balance[users[c.Value]])
	})
	return httptest.NewServer(mux)
}

func idorBundle(target string) *Bundle {
	return &Bundle{
		Target: target, Title: "IDOR on notes",
		Setup: []Step{{Name: "register", Method: "POST", URL: "/register", Body: "user=att{{nonce}}",
			Headers: map[string]string{"Content-Type": "application/x-www-form-urlencoded"},
			Extract: []Extract{{Var: "my_note", JSON: "note_id"}}, Expect: &Assertion{Status: 200}}},
		Steps:   []Step{{Name: "read_victim", Method: "GET", URL: "/notes/1"}},
		Assert:  []Assertion{{Step: "read_victim", Status: 200, JSONEquals: map[string]string{"owner": "victim"}}},
		Control: &Control{Steps: []Step{{Name: "read_victim", Method: "GET", URL: "/notes/{{my_note}}"}}},
	}
}

func TestIDORReproduced(t *testing.T) {
	s := labApp(t)
	defer s.Close()
	b := idorBundle(s.URL)
	if err := b.Validate(); err != nil {
		t.Fatal(err)
	}
	res := Run(context.Background(), b, Options{})
	if res.Verdict != Reproduced {
		t.Fatalf("verdict %s: %s %+v", res.Verdict, res.Reason, res.Runs)
	}
	if len(res.Runs) != 2 || res.Control == nil || res.Control.Pass {
		t.Fatalf("bad shape: %+v", res)
	}
	// fresh identity: two runs registered two different users
	if res.Runs[0].Exchanges[0].ReqBody == res.Runs[1].Exchanges[0].ReqBody {
		t.Fatal("runs reused the same identity")
	}
}

func TestControlThatAlsoPassesIsRejected(t *testing.T) {
	s := labApp(t)
	defer s.Close()
	b := idorBundle(s.URL)
	b.Assert = []Assertion{{Step: "read_victim", Status: 200}} // too weak: own note is also 200
	res := Run(context.Background(), b, Options{})
	if res.Verdict != ControlPassed {
		t.Fatalf("want CONTROL_PASSED, got %s", res.Verdict)
	}
}

func TestNoControlIsNotReproduced(t *testing.T) {
	s := labApp(t)
	defer s.Close()
	b := idorBundle(s.URL)
	b.Control = nil
	if res := Run(context.Background(), b, Options{}); res.Verdict != NoControl {
		t.Fatalf("want NO_CONTROL, got %s", res.Verdict)
	}
}

func TestNotReproduced(t *testing.T) {
	s := labApp(t)
	defer s.Close()
	b := idorBundle(s.URL)
	b.Steps[0].URL = "/notes/999"
	if res := Run(context.Background(), b, Options{}); res.Verdict != NotReproduced {
		t.Fatalf("want NOT_REPRODUCED, got %s", res.Verdict)
	}
}

func TestRace(t *testing.T) {
	s := labApp(t)
	defer s.Close()
	b := &Bundle{
		Target: s.URL,
		Setup: []Step{{Name: "register", Method: "POST", URL: "/register", Body: "user=r{{nonce}}",
			Headers: map[string]string{"Content-Type": "application/x-www-form-urlencoded"}}},
		Steps:   []Step{{Name: "withdraw", Method: "POST", URL: "/withdraw"}, {Name: "balance", Method: "GET", URL: "/balance"}},
		Race:    &Race{Step: "withdraw", N: 10, MinSuccess: 2, Assertion: Assertion{Status: 200}},
		Assert:  []Assertion{{Step: "balance", BodyRegex: `"balance":-\d+`}},
		Control: &Control{Steps: []Step{{Name: "withdraw", Method: "POST", URL: "/withdraw"}, {Name: "balance", Method: "GET", URL: "/balance"}}},
	}
	if err := b.Validate(); err != nil {
		t.Fatal(err)
	}
	res := Run(context.Background(), b, Options{})
	if res.Verdict != Reproduced {
		t.Fatalf("race verdict %s: %s", res.Verdict, res.Reason)
	}
}

func TestUndefinedVarIsError(t *testing.T) {
	s := labApp(t)
	defer s.Close()
	b := idorBundle(s.URL)
	b.Steps[0].URL = "/notes/{{nope}}"
	if res := Run(context.Background(), b, Options{}); res.Verdict != Errored {
		t.Fatalf("want ERROR, got %s", res.Verdict)
	}
}

func TestParseRejectsUnknownFieldsAndBadShape(t *testing.T) {
	if _, err := Parse([]byte(`{"target":"https://x","steps":[{"name":"a","method":"GET","url":"/"}],"assert":[{"status":200}],"bogus":1}`)); err == nil {
		t.Fatal("unknown field accepted")
	}
	if _, err := Parse([]byte(`{"target":"x","steps":[],"assert":[]}`)); err == nil {
		t.Fatal("bad bundle accepted")
	}
}

func TestExtraHeadersSent(t *testing.T) {
	var got string
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { got = r.Header.Get("X-Research"); fmt.Fprint(w, "x") }))
	defer s.Close()
	b := &Bundle{Target: s.URL, Steps: []Step{{Name: "a", Method: "GET", URL: "/"}}, Assert: []Assertion{{Status: 200}}, Runs: 1}
	_ = b.Validate()
	Run(context.Background(), b, Options{ExtraHeaders: map[string]string{"X-Research": "k"}})
	if got != "k" {
		t.Fatal("extra header not sent")
	}
}

func TestWatchHitsFullBody(t *testing.T) {
	big := strings.Repeat("x", 5000) + "HCN{T-1}"
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/leak" {
			fmt.Fprint(w, big)
			return
		}
		fmt.Fprint(w, "nothing")
	}))
	defer s.Close()
	b := &Bundle{Target: s.URL, Steps: []Step{{Name: "a", Method: "GET", URL: "/leak"}}, Assert: []Assertion{{BodyContains: "HCN{"}},
		Control: &Control{Steps: []Step{{Name: "a", Method: "GET", URL: "/other"}}}}
	_ = b.Validate()
	res := Run(context.Background(), b, Options{Watch: []string{"HCN{T-1}", "HCN{T-2}"}})
	if res.Verdict != Reproduced {
		t.Fatal(res.Verdict, res.Reason)
	}
	if len(res.WatchHits["steps"]) != 1 || res.WatchHits["steps"][0] != "HCN{T-1}" || len(res.WatchHits["control"]) != 0 {
		t.Fatalf("watch hits %+v", res.WatchHits)
	}
}

func TestPollWaitsForOutOfBandEvidence(t *testing.T) {
	var hits atomic.Int64
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/trigger":
			go func() { time.Sleep(400 * time.Millisecond); hits.Add(1) }()
			fmt.Fprint(w, "queued")
		case "/bin":
			fmt.Fprintf(w, `{"count":%d}`, hits.Load())
		default:
			fmt.Fprint(w, "x")
		}
	}))
	defer s.Close()
	b := &Bundle{Target: s.URL,
		Steps:   []Step{{Name: "t", Method: "GET", URL: "/trigger"}, {Name: "bin", Method: "GET", URL: "/bin", Expect: &Assertion{BodyRegex: `"count":[1-9]`}, Poll: &Poll{Attempts: 20, IntervalMS: 100}}},
		Assert:  []Assertion{{Step: "bin", BodyRegex: `"count":[1-9]`}},
		Control: &Control{Steps: []Step{{Name: "bin", Method: "GET", URL: "/nothing"}}}, Runs: 1}
	if err := b.Validate(); err != nil {
		t.Fatal(err)
	}
	res := Run(context.Background(), b, Options{})
	if res.Verdict != Reproduced {
		t.Fatalf("%s: %s %+v", res.Verdict, res.Reason, res.Runs)
	}
	bad := *b
	bad.Steps = []Step{{Name: "x", Method: "GET", URL: "/", Poll: &Poll{Attempts: 1000, IntervalMS: 1000}}}
	if bad.Validate() == nil {
		t.Fatal("unbounded poll / poll without expect must be rejected")
	}
}

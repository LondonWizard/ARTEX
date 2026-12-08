package replay

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strconv"
	"testing"
)

func TestTrialEscalationSchedule(t *testing.T) {
	cases := []struct {
		n    int
		want []int
	}{
		{20, []int{20, 40, 80}},
		{100, []int{100, 200}},
		{200, []int{200}},
		{150, []int{150, 200}},
		{2, []int{2, 4, 8}},
	}
	for _, c := range cases {
		if got := trialEscalation(c.n); !reflect.DeepEqual(got, c.want) {
			t.Errorf("trialEscalation(%d) = %v, want %v", c.n, got, c.want)
		}
	}
}

// TestTrialsEscalatesToConfirm: a real-but-underpowered marker (wins a fixed 30%
// of trials by index, control never wins) is Inconclusive at N=20 (p~0.11) and
// CONFIRMED at the escalated N=40. Fully deterministic (sequential, index-keyed).
func TestTrialsEscalatesToConfirm(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/mark":
			tr, _ := strconv.Atoi(r.URL.Query().Get("t"))
			if tr%10 < 3 { // deterministic 30% win rate
				w.WriteHeader(200)
				return
			}
			w.WriteHeader(403)
		case "/ctrl":
			w.WriteHeader(403) // control never wins
		}
	}))
	defer srv.Close()

	bundle := fmt.Sprintf(`{
	  "target": %q,
	  "steps": [{"name":"probe","method":"GET","url":"/"}],
	  "trials": {
	    "n": 20,
	    "marker":  {"name":"m","method":"GET","url":"/mark?t={{trial}}"},
	    "control": {"name":"c","method":"GET","url":"/ctrl?t={{trial}}"},
	    "success": {"status": 200}
	  }
	}`, srv.URL)
	// A bundle with steps but no assert/control is valid because trials replaces them.
	b, err := Parse([]byte(bundle))
	if err != nil {
		t.Fatal(err)
	}
	res := Run(context.Background(), b, Options{})
	if res.Verdict != Reproduced {
		t.Fatalf("verdict=%s reason=%s", res.Verdict, res.Reason)
	}
	if res.Trial == nil || res.Trial.N != 40 {
		t.Fatalf("expected escalation to N=40, got %+v", res.Trial)
	}
}

// TestTrialsNoEscalateWhenMarkerDead: a marker that never fires is NOT_REPRODUCED
// at the base N with no escalation (nothing to rescue).
func TestTrialsNoEscalateWhenMarkerDead(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(403) // nobody ever wins
	}))
	defer srv.Close()
	bundle := fmt.Sprintf(`{
	  "target": %q,
	  "steps": [{"name":"probe","method":"GET","url":"/"}],
	  "trials": {"n": 20, "marker":{"name":"m","method":"GET","url":"/mark?t={{trial}}"},
	    "control":{"name":"c","method":"GET","url":"/ctrl"}, "success":{"status":200}}
	}`, srv.URL)
	b, err := Parse([]byte(bundle))
	if err != nil {
		t.Fatal(err)
	}
	res := Run(context.Background(), b, Options{})
	if res.Verdict != NotReproduced {
		t.Fatalf("verdict=%s reason=%s", res.Verdict, res.Reason)
	}
	if res.Trial.N != 20 {
		t.Fatalf("should not escalate a dead marker, N=%d", res.Trial.N)
	}
}

package traffic

import (
	"testing"
	"time"

	"golang.org/x/time/rate"
)

func TestHostLimiterPaces(t *testing.T) {
	h := &hostLimiter{rps: 20, burst: 5, m: map[string]*rate.Limiter{}}
	start := time.Now()
	for i := 0; i < 15; i++ {
		if !h.waitHost("A.example") {
			t.Fatal("gave up")
		}
	}
	// 5 burst + 10 at 20/s ~= 0.5 s
	if el := time.Since(start); el < 400*time.Millisecond || el > 2*time.Second {
		t.Fatalf("pacing off: %s", el)
	}
	var nilH *hostLimiter
	if !nilH.waitHost("x") {
		t.Fatal("nil limiter must allow")
	}
}

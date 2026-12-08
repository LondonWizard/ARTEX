package traffic

import (
	"context"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/time/rate"
)

// U21: politeness. Programs cap request rates (the range: 50 rps); an engine
// with dozens of workers and race tools can exceed that by accident. Every
// allowed request waits on a per-host token bucket before it leaves the box.
//
//	ARTEX_HOST_RPS   = 40   (per target host; 0/unset = unlimited)
//	ARTEX_HOST_BURST = 40   (bucket size; default = RPS, so a 20-way race still fires together)
type hostLimiter struct {
	mu    sync.Mutex
	rps   float64
	burst int
	m     map[string]*rate.Limiter
}

var (
	hostLimOnce sync.Once
	hostLim     *hostLimiter
)

func loadHostLimiter() *hostLimiter {
	hostLimOnce.Do(func() {
		rps, _ := strconv.ParseFloat(strings.TrimSpace(os.Getenv("ARTEX_HOST_RPS")), 64)
		if rps <= 0 {
			return
		}
		burst, _ := strconv.Atoi(strings.TrimSpace(os.Getenv("ARTEX_HOST_BURST")))
		if burst <= 0 {
			burst = int(rps)
			if burst < 1 {
				burst = 1
			}
		}
		hostLim = &hostLimiter{rps: rps, burst: burst, m: map[string]*rate.Limiter{}}
	})
	return hostLim
}

// waitHost blocks until host may send another request (max 30 s). false = gave up.
func (h *hostLimiter) waitHost(host string) bool {
	if h == nil {
		return true
	}
	host = strings.ToLower(host)
	h.mu.Lock()
	l := h.m[host]
	if l == nil {
		l = rate.NewLimiter(rate.Limit(h.rps), h.burst)
		h.m[host] = l
	}
	h.mu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	return l.Wait(ctx) == nil
}

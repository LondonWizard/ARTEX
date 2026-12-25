package traffic

import (
	"encoding/json"
	"github.com/bcyw/artex/internal/envsecret"
	"log"
	"os"
	"strings"
	"sync"
)

// U22: program-required headers. Many programs (and our range) require every
// research request to carry an identifying header. Injecting it HERE -- in the
// recording proxy, after the scope gate allowed the host -- means every recorded
// request carries it and any tool that bypasses the proxy is refused by the
// target, so unrecorded traffic becomes visible instead of silent.
//
//	ARTEX_REQUIRED_HEADERS       = {"X-Program-Research":"token"}   (JSON object)
//	ARTEX_REQUIRED_HEADERS_HOSTS = example.com,other.org             (optional host suffixes; empty = every allowed host)
type requiredHeaders struct {
	headers map[string]string
	hosts   []string
}

var (
	reqHdrOnce sync.Once
	reqHdr     requiredHeaders
)

func loadRequiredHeaders() requiredHeaders {
	reqHdrOnce.Do(func() {
		raw := strings.TrimSpace(envsecret.Get("ARTEX_REQUIRED_HEADERS"))
		if raw == "" {
			return
		}
		var h map[string]string
		if err := json.Unmarshal([]byte(raw), &h); err != nil {
			log.Printf("[traffic] ARTEX_REQUIRED_HEADERS ignored (not a JSON object of strings): %v", err)
			return
		}
		reqHdr.headers = h
		for _, s := range strings.Split(os.Getenv("ARTEX_REQUIRED_HEADERS_HOSTS"), ",") {
			if s = strings.ToLower(strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(s), "*."))); s != "" {
				reqHdr.hosts = append(reqHdr.hosts, s)
			}
		}
		names := make([]string, 0, len(h))
		for k := range h {
			names = append(names, k)
		}
		log.Printf("[traffic] required headers %v injected for hosts %v (empty = all allowed)", names, reqHdr.hosts)
	})
	return reqHdr
}

func (r requiredHeaders) appliesTo(host string) bool {
	if len(r.headers) == 0 {
		return false
	}
	if len(r.hosts) == 0 {
		return true
	}
	host = strings.ToLower(host)
	for _, s := range r.hosts {
		if host == s || strings.HasSuffix(host, "."+s) {
			return true
		}
	}
	return false
}

// injectRequiredHeaders sets the required headers on an allowed request.
func injectRequiredHeaders(host string, set func(k, v string)) {
	r := loadRequiredHeaders()
	if !r.appliesTo(host) {
		return
	}
	for k, v := range r.headers {
		set(k, v)
	}
}

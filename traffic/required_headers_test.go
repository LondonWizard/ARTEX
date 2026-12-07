package traffic

import (
	"net/http"
	"testing"
)

func TestRequiredHeadersScoping(t *testing.T) {
	r := requiredHeaders{headers: map[string]string{"X-R": "k"}, hosts: []string{"quorumworks.net"}}
	for host, want := range map[string]bool{"rng-pay.quorumworks.net": true, "quorumworks.net": true, "evilquorumworks.net": false, "example.com": false} {
		if r.appliesTo(host) != want {
			t.Errorf("%s: want %v", host, want)
		}
	}
	all := requiredHeaders{headers: map[string]string{"X-R": "k"}}
	if !all.appliesTo("anything.test") {
		t.Error("no host list = all allowed hosts")
	}
	if (requiredHeaders{}).appliesTo("x") {
		t.Error("no headers = no-op")
	}
	h := http.Header{}
	reqHdrOnce.Do(func() {}) // freeze loader: use the explicit value below
	reqHdr = r
	injectRequiredHeaders("rng-docs.quorumworks.net", h.Set)
	if h.Get("X-R") != "k" {
		t.Fatal("not injected")
	}
}

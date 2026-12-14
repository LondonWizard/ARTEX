package traffic

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/bcyw/artex/scopegate"
)

func TestStrictEgressKeepsNativeUAAndStripsInternalHeaders(t *testing.T) {
	var gotUA, gotInternal string
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotUA = r.Header.Get("User-Agent")
		gotInternal = r.Header.Get("X-ARTEX-UA-Keep") + r.Header.Get("X-ARTEX-Correlation-ID")
		w.WriteHeader(http.StatusNoContent)
	}))
	defer target.Close()

	g := scopegate.New()
	g.SetStrict(true)
	g.SetEnabled(true)
	g.SetAllowLoopback(true)
	g.SetUserAgent("ARTEX-Pentest/1.0")
	if err := g.LoadStrict([]scopegate.Entry{{Kind: "ip", Value: "127.0.0.1", Owner: "task:test"}}); err != nil {
		t.Fatal(err)
	}
	tr := startProxy(t, g)
	defer tr.Close()

	req, _ := http.NewRequest(http.MethodGet, target.URL, nil)
	req.Header.Set("User-Agent", "Mozilla/5.0 native-test-client")
	req.Header.Set("X-ARTEX-UA-Keep", "1")
	req.Header.Set("X-ARTEX-Correlation-ID", "internal-only")
	resp, err := proxyClient(tr).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if gotUA != "Mozilla/5.0 native-test-client" {
		t.Fatalf("native UA was replaced: %q", gotUA)
	}
	if gotInternal != "" {
		t.Fatalf("internal ARTEX header leaked on wire: %q", gotInternal)
	}
}

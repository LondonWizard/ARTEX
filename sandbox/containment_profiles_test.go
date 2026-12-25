package sandbox

import (
	"context"
	"errors"
	"strings"
	"testing"
)

func TestNetScanProfileRequiresBrokerAndAddsOnlyNamespacedRawCapability(t *testing.T) {
	c := newForTest()
	if !c.Available() {
		t.Skip("bubblewrap not installed")
	}
	c.enabled = true
	c.netnsRequested = false
	_, _, err := c.Command(context.Background(), Spec{Argv: []string{"/bin/true"}, Profile: "net-scan"})
	if !errors.Is(err, ErrContainmentUnproven) {
		t.Fatalf("net-scan without broker: %v", err)
	}
	c.netnsRequested = true
	c.netns = &netnsState{name: "axs-test", relayURL: "http://10.99.64.1:1234"}
	_, args, err := c.Command(context.Background(), Spec{Argv: []string{"/bin/true"}, Profile: "net-scan"})
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(args, " ")
	if !strings.Contains(joined, "--cap-add CAP_NET_RAW") || !strings.Contains(joined, "--share-net") {
		t.Fatalf("net-scan args missing scoped raw capability/netns: %s", joined)
	}
	if !strings.Contains(joined, defaultRawBwrap) {
		t.Fatalf("net-scan did not select the dedicated AppArmor executable: %s", joined)
	}
}

func TestDefaultNetnsProfileUsesSharedBwrapWithoutRawCapability(t *testing.T) {
	c := newForTest()
	c.enabled = true
	c.netnsRequested = true
	c.netns = &netnsState{name: "axs-test", relayURL: "http://10.99.64.1:1234"}
	_, args, err := c.Command(context.Background(), Spec{Argv: []string{"/bin/true"}, Profile: "default"})
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(args, " ")
	if !strings.Contains(joined, c.bwrap) || strings.Contains(joined, defaultRawBwrap) || strings.Contains(joined, "CAP_NET_RAW") {
		t.Fatalf("default profile acquired raw executable/capability: %s", joined)
	}
}

func TestRawAdmissionFailureClosesSession(t *testing.T) {
	c := newForTest()
	c.enabled = true
	c.netnsRequested = true
	c.netns = &netnsState{name: "axs-test", relayURL: "http://10.99.64.1:1234"}
	c.rawVerify = func() error { return errors.New("tunnel lost") }
	_, _, err := c.Command(context.Background(), Spec{Argv: []string{"/bin/true"}, Profile: "net-scan"})
	if !errors.Is(err, ErrContainmentUnproven) || !c.closed || c.netns != nil {
		t.Fatalf("raw loss did not fail and close session: err=%v closed=%v netns=%v", err, c.closed, c.netns)
	}
	c.rawVerify = func() error { return nil }
	_, _, err = c.Command(context.Background(), Spec{Argv: []string{"/bin/true"}, Profile: "default"})
	if !errors.Is(err, ErrContainmentUnproven) {
		t.Fatalf("closed session permitted non-raw fallback: %v", err)
	}
}

func TestNativeHTTPProfileIsDirectWithoutRawOrProxy(t *testing.T) {
	c := newForTest()
	c.enabled = true
	c.netnsRequested = true
	c.netns = &netnsState{name: "axs-test", relayURL: "http://10.99.64.2:18788", caFile: "/etc/artex-session-ca.pem", caHostFile: "/host/session-ca.pem"}
	_, args, err := c.Command(context.Background(), Spec{Argv: []string{"/bin/true"}, Profile: "native-http", Env: []string{"HTTP_PROXY=http://untrusted", "SSLKEYLOGFILE=/tmp/native.keys"}})
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(args, " ")
	if !strings.Contains(joined, c.bwrap) || strings.Contains(joined, defaultRawBwrap) || strings.Contains(joined, "CAP_NET_RAW") || !strings.Contains(joined, "--share-net") {
		t.Fatalf("native profile acquired raw capability or wrong executable: %s", joined)
	}
	if strings.Contains(joined, "HTTP_PROXY=") || strings.Contains(joined, "HTTPS_PROXY=") || strings.Contains(joined, "ALL_PROXY=") || strings.Contains(joined, "artex-session-ca") {
		t.Fatalf("native profile retained proxy/session MITM configuration: %s", joined)
	}
	if !strings.Contains(joined, "SSLKEYLOGFILE /tmp/native.keys") {
		t.Fatalf("native keylog evidence was not preserved: %s", joined)
	}
}

func TestStaticProfileNeverJoinsSessionNetns(t *testing.T) {
	c := newForTest()
	if !c.Available() {
		t.Skip("bubblewrap not installed")
	}
	c.enabled = true
	c.netnsRequested = true
	c.netns = &netnsState{name: "axs-test", relayURL: "http://10.99.64.1:1234"}
	name, args, err := c.Command(context.Background(), Spec{Argv: []string{"/bin/true"}, Profile: "static"})
	if err != nil {
		t.Fatal(err)
	}
	if name != c.bwrap {
		t.Fatalf("static profile entered netns via %q", name)
	}
	joined := strings.Join(args, " ")
	if strings.Contains(joined, "--share-net") || strings.Contains(joined, "CAP_NET_RAW") || !strings.Contains(joined, "--unshare-net") {
		t.Fatalf("static profile network/capability args: %s", joined)
	}
}

func TestNetnsEnvironmentAlwaysUsesRecordingRelay(t *testing.T) {
	c := newForTest()
	c.netns = &netnsState{name: "axs-test", relayURL: "http://10.99.64.1:1234"}
	env := c.sandboxEnv([]string{"HTTP_PROXY=http://untrusted", "NO_PROXY=*", "SECRET=do-not-pass"})
	joined := strings.Join(env, "\n")
	for _, want := range []string{"HTTP_PROXY=http://10.99.64.1:1234", "HTTPS_PROXY=http://10.99.64.1:1234", "ALL_PROXY=http://10.99.64.1:1234", "NO_PROXY=127.0.0.1,localhost"} {
		if !strings.Contains(joined, want) {
			t.Errorf("environment lacks %q: %s", want, joined)
		}
	}
	if strings.Contains(joined, "untrusted") || strings.Contains(joined, "NO_PROXY=*") || strings.Contains(joined, "SECRET") {
		t.Fatalf("caller proxy bypass/secret survived: %s", joined)
	}
}

func TestUnknownProfileFailsClosed(t *testing.T) {
	c := newForTest()
	if !c.Available() {
		t.Skip("bubblewrap not installed")
	}
	c.enabled = true
	_, _, err := c.Command(context.Background(), Spec{Argv: []string{"/bin/true"}, Profile: "host"})
	if !errors.Is(err, ErrContainmentUnproven) {
		t.Fatalf("unknown profile: %v", err)
	}
}

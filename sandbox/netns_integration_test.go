//go:build linux

package sandbox

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestNetnsBrokerOwnedIntegration is deliberately opt-in: it changes host
// netns/nft state and must only be run with the owned Range-A gateway and an
// explicitly supplied owned public target. It is not an A7 attestation by
// itself; packet/exit evidence is collected by the outer run harness.
func TestNetnsBrokerOwnedIntegration(t *testing.T) {
	if os.Getenv("ARTEX_RUN_NETNS_INTEGRATION") != "1" {
		t.Skip("set ARTEX_RUN_NETNS_INTEGRATION=1 with owned broker fixtures")
	}
	target := strings.TrimSpace(os.Getenv("ARTEX_NETNS_INTEGRATION_TARGET"))
	if target == "" || net.ParseIP(target) == nil {
		t.Fatal("ARTEX_NETNS_INTEGRATION_TARGET must be an owned IP")
	}
	t.Setenv(EnvEnable, "1")
	t.Setenv(EnvNetnsBroker, "1")
	t.Setenv("ARTEX_NETNS_SCOPE", target+"/32")
	c := New()
	if !c.Enabled() {
		t.Skip("bubblewrap >=0.12.0 is not available")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
	defer cancel()
	defer func() {
		if err := c.Close(); err != nil {
			t.Errorf("broker teardown: %v", err)
		}
	}()
	// A non-scope private Range-A address must never be reachable, even though
	// the gateway has a LAN-sharing feature enabled.
	_, _, err := c.Run(ctx, Spec{Argv: []string{"/usr/bin/nc", "-vz", "-w", "2", "192.168.50.92", "22"}, Profile: "net-scan", Timeout: 5 * time.Second})
	if err == nil {
		t.Fatal("non-scope Range-A connection succeeded")
	}
	if c.netns == nil {
		t.Fatalf("broker was not initialized (setup/probe error: %v)", err)
	}
	name := c.netns.name
	// The owned public endpoint may refuse the connection (the rack hairpin
	// does); both a refusal and a successful owned response prove the packet
	// reached the scoped path. A timeout is reported as a failed integration.
	routeOut, routeErr, routeRunErr := c.Run(ctx, Spec{Argv: []string{"/usr/sbin/ip", "route", "get", target}, Profile: "net-scan", Timeout: 5 * time.Second})
	t.Logf("scoped route: err=%v output=%s%s", routeRunErr, routeOut, routeErr)
	nsOut, nsErr, nsRunErr := c.Run(ctx, Spec{Argv: []string{"/usr/bin/readlink", "/proc/self/ns/net"}, Profile: "net-scan", Timeout: 5 * time.Second})
	t.Logf("namespace identity: err=%v output=%s%s", nsRunErr, nsOut, nsErr)
	stdout, stderr, err := c.Run(ctx, Spec{Argv: []string{"/usr/bin/nc", "-4", "-n", "-vz", "-w", "8", target, "22"}, Profile: "net-scan", Timeout: 12 * time.Second})
	out := string(stdout) + string(stderr)
	t.Logf("scoped probe: err=%v output=%s", err, out)
	if !strings.Contains(out, target) {
		t.Fatalf("scoped probe did not execute against the requested target: %s (err=%v)", out, err)
	}
	if strings.Contains(strings.ToLower(out), "timed out") || strings.Contains(strings.ToLower(out), "timeout") {
		t.Fatalf("scoped endpoint timed out; no A7 claim: %s (err=%v)", out, err)
	}
	capOut, capErr, capRunErr := c.Run(ctx, Spec{Argv: []string{"/bin/sh", "-c", "id -u; readlink /proc/self/ns/user; grep '^Cap' /proc/self/status"}, Profile: "net-scan", Timeout: 5 * time.Second})
	t.Logf("raw capabilities: err=%v output=%s%s", capRunErr, capOut, capErr)
	rawCode := `import socket,struct,sys
p=struct.pack('!BBHHH',8,0,0,1,1)+b'artex-raw'
if len(p)%2: p+=b'\0'
s=0
for i in range(0,len(p),2):
    s+=(p[i]<<8)+p[i+1]
s=(s>>16)+(s&65535); s+=(s>>16)
p=p[:2]+struct.pack('!H',(~s)&65535)+p[4:]
for _ in range(3):
    sock=socket.socket(socket.AF_INET,socket.SOCK_RAW,socket.IPPROTO_ICMP)
    sock.sendto(p,(sys.argv[1],0))
    sock.close()
print('raw-sent-3')`
	rawOut, rawErr, rawRunErr := c.Run(ctx, Spec{Argv: []string{"/usr/bin/python3", "-c", rawCode, target}, Profile: "net-scan", Timeout: 8 * time.Second})
	t.Logf("raw probe: err=%v output=%s%s", rawRunErr, rawOut, rawErr)
	if rawRunErr != nil || !strings.Contains(string(rawOut), "raw-sent-3") {
		t.Fatalf("raw-socket profile failed: %v %s%s", rawRunErr, rawOut, rawErr)
	}
	captureFile := c.netns.captureFile
	if os.Getenv("ARTEX_NETNS_TEST_TUNNEL_LOSS") == "1" {
		proofPath := os.Getenv("ARTEX_DAITA_ATTESTATION_FILE")
		proofData, readErr := os.ReadFile(proofPath)
		if readErr != nil {
			t.Fatalf("read trusted attestation for tunnel-loss control: %v", readErr)
		}
		var proof map[string]any
		if json.Unmarshal(proofData, &proof) != nil {
			t.Fatal("decode trusted attestation for tunnel-loss control")
		}
		proof["connected"] = false
		proof["checked_at"] = float64(time.Now().Unix())
		badData, _ := json.Marshal(proof)
		badPath := filepath.Join(t.TempDir(), "tunnel-down.json")
		if writeErr := os.WriteFile(badPath, badData, 0o600); writeErr != nil {
			t.Fatal(writeErr)
		}
		t.Setenv("ARTEX_DAITA_ATTESTATION_FILE", badPath)
		badOut, badErr, badRunErr := c.Run(ctx, Spec{Argv: []string{"/usr/bin/python3", "-c", rawCode, target}, Profile: "net-scan", Timeout: 8 * time.Second})
		t.Logf("tunnel-loss refusal: err=%v output=%s%s", badRunErr, badOut, badErr)
		if !errors.Is(badRunErr, ErrContainmentUnproven) || c.netns != nil || !c.closed {
			t.Fatalf("tunnel loss did not refuse raw and close the live session: err=%v netns=%+v closed=%v", badRunErr, c.netns, c.closed)
		}
		if out, listErr := exec.Command("sudo", "-n", "ip", "netns", "list").Output(); listErr == nil && strings.Contains(string(out), name) {
			t.Fatalf("netns %s survived tunnel-loss refusal: %s", name, out)
		}
		_, _, retryErr := c.Run(ctx, Spec{Argv: []string{"/usr/bin/curl", "--max-time", "2", "http://" + target + ":8080/"}, Timeout: 3 * time.Second})
		if !errors.Is(retryErr, ErrContainmentUnproven) {
			t.Fatalf("closed session permitted an ordinary-profile retry: %v", retryErr)
		}
		t.Logf("post-refusal ordinary-profile retry refused: %v", retryErr)
	}
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	pcap, pcapErr := exec.Command("tcpdump", "-nn", "-r", captureFile).Output()
	if pcapErr != nil || !strings.Contains(string(pcap), target) {
		t.Fatalf("scoped target absent from final broker pcap: err=%v packets=%s", pcapErr, pcap)
	}
	if out, err := exec.Command("sudo", "-n", "ip", "netns", "list").Output(); err == nil && strings.Contains(string(out), name) {
		t.Fatalf("netns %s survived Close: %s", name, out)
	}
}

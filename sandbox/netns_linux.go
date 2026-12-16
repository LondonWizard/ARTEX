//go:build linux

package sandbox

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"
)

type netnsState struct {
	name, hostLink, guestLink string
	table, priority           int
	hostIP, guestIP           string
	relayURL                  string
	relayPort                 int
	caFile                    string
	caHostFile                string
	relayCmd, captureCmd      *exec.Cmd
	captureFile               string
	resolvFile                string
	cfg                       netnsConfig
}

type netnsConfig struct {
	owner, gateway, hostIf, dns string
	proxyBinary                 string
	captureDir                  string
	mtu                         int
	subnet                      *net.IPNet
	scope                       []*net.IPNet
}

var ifNameRE = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,15}$`)

func loadNetnsConfig() (netnsConfig, error) {
	var cfg netnsConfig
	fail := func(format string, args ...any) (netnsConfig, error) {
		return cfg, fmt.Errorf("%w: netns broker: %s", ErrContainmentUnproven, fmt.Sprintf(format, args...))
	}
	cfg.owner = strings.TrimSpace(os.Getenv("ARTEX_SCOPE_OWNER"))
	if cfg.owner == "" {
		return fail("ARTEX_SCOPE_OWNER is required")
	}
	cfg.gateway = strings.TrimSpace(os.Getenv("ARTEX_NETNS_GATEWAY"))
	if net.ParseIP(cfg.gateway) == nil {
		return fail("ARTEX_NETNS_GATEWAY must be an IP")
	}
	cfg.hostIf = strings.TrimSpace(os.Getenv("ARTEX_NETNS_HOST_INTERFACE"))
	if cfg.hostIf == "" {
		cfg.hostIf = "eth0"
	}
	if !ifNameRE.MatchString(cfg.hostIf) {
		return fail("invalid host interface")
	}
	_, subnet, err := net.ParseCIDR(envDefault("ARTEX_NETNS_SUBNET", "10.99.64.0/18"))
	if err != nil {
		return fail("invalid ARTEX_NETNS_SUBNET")
	}
	ones, bits := subnet.Mask.Size()
	if bits != 32 || subnet.IP.To4() == nil || ones < 16 || ones > 26 {
		return fail("ARTEX_NETNS_SUBNET must be an IPv4 /16 through /26 allocation pool")
	}
	cfg.subnet = subnet
	cfg.mtu, err = strconv.Atoi(envDefault("ARTEX_NETNS_MTU", "1280"))
	if err != nil || cfg.mtu < 576 || cfg.mtu > 1500 {
		return fail("ARTEX_NETNS_MTU must be an integer from 576 through 1500")
	}
	for _, tok := range strings.FieldsFunc(os.Getenv("ARTEX_NETNS_SCOPE"), func(r rune) bool { return r == ',' || r == '\n' || r == ' ' || r == '\t' || r == ';' }) {
		if !strings.Contains(tok, "/") {
			if ip := net.ParseIP(tok); ip != nil {
				if ip.To4() != nil {
					tok += "/32"
				} else {
					tok += "/128"
				}
			}
		}
		ip, n, err := net.ParseCIDR(tok)
		if err != nil || ip == nil {
			return fail("invalid network scope %q", tok)
		}
		if ip.To4() == nil {
			return fail("IPv6 network scope is not enabled in the IPv4 broker; refusing %q", tok)
		}
		ones, _ := n.Mask.Size()
		if ones < 24 {
			return fail("network scope %q exceeds prefix cap", tok)
		}
		if brokerBlockedIP(ip) {
			return fail("network scope %q is private/rack/link-local/loopback/CGNAT", tok)
		}
		cfg.scope = append(cfg.scope, n)
	}
	if len(cfg.scope) == 0 {
		return fail("ARTEX_NETNS_SCOPE must contain owned public IP/CIDR entries")
	}
	cfg.dns = strings.TrimSpace(os.Getenv("ARTEX_NETNS_DNS"))
	if cfg.dns != "" && net.ParseIP(cfg.dns) == nil {
		return fail("ARTEX_NETNS_DNS must be an IP")
	}
	cfg.proxyBinary = envDefault("ARTEX_NETNS_PROXY_BINARY", "/usr/libexec/artex-netns-proxy")
	if !filepath.IsAbs(cfg.proxyBinary) {
		return fail("ARTEX_NETNS_PROXY_BINARY must be an absolute path")
	}
	cfg.captureDir = strings.TrimSpace(os.Getenv("ARTEX_NETNS_CAPTURE_DIR"))
	if cfg.captureDir == "" || !filepath.IsAbs(cfg.captureDir) {
		return fail("ARTEX_NETNS_CAPTURE_DIR must be an absolute path")
	}
	if err := os.MkdirAll(cfg.captureDir, 0o700); err != nil {
		return fail("capture dir: %v", err)
	}
	if err := verifyDAITAAttestation(); err != nil {
		return fail("%v", err)
	}
	return cfg, nil
}

func envDefault(k, def string) string {
	if v := strings.TrimSpace(os.Getenv(k)); v != "" {
		return v
	}
	return def
}

func brokerBlockedIP(ip net.IP) bool {
	if ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified() || ip.IsMulticast() {
		return true
	}
	v4 := ip.To4()
	return v4 != nil && v4[0] == 100 && v4[1] >= 64 && v4[1] <= 127
}

func verifyDAITAAttestation() error {
	return verifyAttestation(120*time.Second, false)
}

func verifyRawAttestation() error {
	// Raw admission is deliberately stricter than broker creation. The trusted
	// producer must refresh connected/interface state at least every 15 seconds;
	// the gateway's oifname!=wg0-mullvad drop remains the immediate packet guard.
	return verifyAttestation(15*time.Second, true)
}

func verifyAttestation(maxAge time.Duration, requireTunnel bool) error {
	path := strings.TrimSpace(os.Getenv("ARTEX_DAITA_ATTESTATION_FILE"))
	if path == "" {
		return fmt.Errorf("ARTEX_DAITA_ATTESTATION_FILE is required")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	var a struct {
		Connected        bool    `json:"connected"`
		MullvadInterface string  `json:"mullvad_interface"`
		DAITA            bool    `json:"daita"`
		Lockdown         bool    `json:"lockdown"`
		ExitIP           string  `json:"exit_ip"`
		CheckedAt        float64 `json:"checked_at"`
	}
	if err := json.Unmarshal(data, &a); err != nil {
		return err
	}
	exitIP := net.ParseIP(a.ExitIP)
	if !a.DAITA || !a.Lockdown || exitIP == nil || brokerBlockedIP(exitIP) {
		return fmt.Errorf("attestation does not prove DAITA+lockdown+public exit")
	}
	if requireTunnel && (!a.Connected || a.MullvadInterface != "wg0-mullvad") {
		return fmt.Errorf("attestation does not prove connected wg0-mullvad egress")
	}
	if a.CheckedAt <= 0 || mathAbs(float64(time.Now().Unix())-a.CheckedAt) > maxAge.Seconds() {
		return fmt.Errorf("DAITA attestation is stale")
	}
	return nil
}

func mathAbs(v float64) float64 {
	if v < 0 {
		return -v
	}
	return v
}

func (c *Controller) ensureNetnsLocked(ctx context.Context) error {
	if !c.netnsRequested || c.netns != nil {
		return nil
	}
	cfg, err := loadNetnsConfig()
	if err != nil {
		return err
	}
	var st *netnsState
	for tries := 0; tries < 6; tries++ {
		st = allocateNetns(cfg)
		if err := privileged(ctx, "/usr/sbin/ip", "netns", "add", st.name); err == nil {
			break
		}
		st = nil
	}
	if st == nil {
		return fmt.Errorf("%w: cannot allocate network namespace", ErrContainmentUnproven)
	}
	c.netns = st
	if err := st.writeResolv(); err != nil {
		_ = c.closeNetnsLocked()
		return fmt.Errorf("%w: session resolver: %v", ErrContainmentUnproven, err)
	}
	ok := false
	defer func() {
		if !ok {
			_ = c.closeNetnsLocked()
		}
	}()
	steps := []struct {
		name string
		args []string
	}{
		{"/usr/sbin/ip", []string{"link", "add", st.hostLink, "type", "veth", "peer", "name", st.guestLink}},
		{"/usr/sbin/ip", []string{"link", "set", st.guestLink, "netns", st.name}},
		{"/usr/sbin/ip", []string{"addr", "add", st.hostIP + "/30", "dev", st.hostLink}},
		{"/usr/sbin/ip", []string{"link", "set", "dev", st.hostLink, "mtu", strconv.Itoa(st.cfg.mtu)}},
		{"/usr/sbin/ip", []string{"link", "set", st.hostLink, "up"}},
		{"/usr/sbin/ip", []string{"-n", st.name, "addr", "add", st.guestIP + "/30", "dev", st.guestLink}},
		{"/usr/sbin/ip", []string{"-n", st.name, "link", "set", "lo", "up"}},
		{"/usr/sbin/ip", []string{"-n", st.name, "link", "set", "dev", st.guestLink, "mtu", strconv.Itoa(st.cfg.mtu)}},
		{"/usr/sbin/ip", []string{"-n", st.name, "link", "set", st.guestLink, "up"}},
		{"/usr/sbin/ip", []string{"-n", st.name, "route", "add", "default", "via", st.hostIP}},
		{"/usr/sbin/ip", []string{"rule", "add", "iif", st.hostLink, "priority", strconv.Itoa(st.priority), "table", strconv.Itoa(st.table)}},
		{"/usr/sbin/ip", []string{"route", "add", "default", "via", cfg.gateway, "dev", cfg.hostIf, "table", strconv.Itoa(st.table)}},
	}
	for _, step := range steps {
		if err := privileged(ctx, step.name, step.args...); err != nil {
			return fmt.Errorf("%w: netns setup: %v", ErrContainmentUnproven, err)
		}
	}
	if err := st.startRelay(); err != nil {
		return fmt.Errorf("%w: recording relay: %v", ErrContainmentUnproven, err)
	}
	if err := st.installFirewall(ctx); err != nil {
		return fmt.Errorf("%w: netns firewall: %v", ErrContainmentUnproven, err)
	}
	if err := st.startCapture(); err != nil {
		return fmt.Errorf("%w: raw packet recording: %v", ErrContainmentUnproven, err)
	}
	ok = true
	return nil
}

func allocateNetns(cfg netnsConfig) *netnsState {
	var b [4]byte
	_, _ = rand.Read(b[:])
	n := binary.BigEndian.Uint32(b[:])
	base := cfg.subnet.IP.Mask(cfg.subnet.Mask).To4()
	ones, bits := cfg.subnet.Mask.Size()
	count := uint32(1) << (bits - ones - 2) // /30 allocations
	offset := n % count
	ipNum := binary.BigEndian.Uint32(base) + offset*4
	hostNum, guestNum := ipNum+1, ipNum+2
	host := make(net.IP, 4)
	guest := make(net.IP, 4)
	binary.BigEndian.PutUint32(host, hostNum)
	binary.BigEndian.PutUint32(guest, guestNum)
	id := fmt.Sprintf("%08x", n)
	return &netnsState{
		name: "axs" + id, hostLink: "axh" + id, guestLink: "axi" + id,
		table: 10000 + int(offset%20000), priority: 10000 + int(offset%20000),
		hostIP: host.String(), guestIP: guest.String(), cfg: cfg,
	}
}

func privileged(ctx context.Context, name string, args ...string) error {
	cctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	all := append([]string{"-n", name}, args...)
	out, err := exec.CommandContext(cctx, "sudo", all...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s: %v: %s", strings.Join(all, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

func (s *netnsState) writeResolv() error {
	if s.cfg.dns == "" {
		return nil
	}
	s.resolvFile = filepath.Join(s.cfg.captureDir, s.name+"-resolv.conf")
	return os.WriteFile(s.resolvFile, []byte("nameserver "+s.cfg.dns+"\n"), 0o600)
}

func (s *netnsState) startRelay() error {
	if st, err := os.Stat(s.cfg.proxyBinary); err != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0o111 == 0 {
		return fmt.Errorf("per-session proxy binary is missing or not executable: %s", s.cfg.proxyBinary)
	}
	// A fixed port is safe because every session has a distinct netns. The
	// recording proxy itself runs AFTER ip netns exec, so its upstream dial can
	// never use the host NIC. No host-side recording proxy is consulted.
	const port = 18788
	proxyDir := filepath.Join(s.cfg.captureDir, s.name+"-proxy")
	if out, err := exec.Command("sudo", "-n", "/usr/bin/install", "-d", "-o", "root", "-g", "root", "-m", "0700", proxyDir).CombinedOutput(); err != nil {
		return fmt.Errorf("private proxy dir: %v: %s", err, strings.TrimSpace(string(out)))
	}
	logPath := filepath.Join(s.cfg.captureDir, s.name+"-relay.log")
	f, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	args := []string{"-n", "/usr/sbin/ip", "netns", "exec", s.name, "/usr/bin/bwrap",
		"--clearenv", "--share-net", "--unshare-pid", "--unshare-ipc", "--unshare-uts", "--unshare-cgroup",
		"--die-with-parent", "--new-session", "--cap-drop", "ALL", "--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp",
	}
	for _, b := range defaultSystemBinds {
		if _, err := os.Stat(b); err == nil {
			args = append(args, "--ro-bind", b, b)
		}
	}
	for _, b := range defaultSystemFiles {
		if b == "/etc/resolv.conf" && s.resolvFile != "" {
			continue
		}
		if _, err := os.Stat(b); err == nil {
			args = append(args, "--ro-bind", b, b)
		}
	}
	if s.resolvFile != "" {
		args = append(args, "--ro-bind", s.resolvFile, "/etc/resolv.conf")
	}
	args = append(args,
		"--ro-bind", s.cfg.proxyBinary, s.cfg.proxyBinary,
		"--bind", proxyDir, "/capture", "--chdir", "/capture",
		"--setenv", "PATH", "/usr/bin:/bin:/sbin:/usr/sbin", "--setenv", "HOME", "/tmp",
		"--", s.cfg.proxyBinary,
		"-addr", fmt.Sprintf("%s:%d", s.guestIP, port), "-dir", "/capture",
		"-scope", s.scopeArgument(), "-owner", s.cfg.owner,
	)
	cmd := exec.Command("sudo", args...)
	cmd.Stdout, cmd.Stderr = f, f
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := cmd.Start(); err != nil {
		f.Close()
		return err
	}
	_ = f.Close()
	s.relayCmd, s.relayPort = cmd, port
	s.relayURL = fmt.Sprintf("http://%s:%d", s.guestIP, port)
	s.caHostFile = filepath.Join(proxyDir, "_ca", "mitmproxy-ca-cert.pem")
	s.caFile = "/etc/artex-session-ca.pem"
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		conn, dialErr := net.DialTimeout("tcp", fmt.Sprintf("%s:%d", s.guestIP, port), 100*time.Millisecond)
		if dialErr == nil {
			_ = conn.Close()
			return nil
		}
		time.Sleep(50 * time.Millisecond)
	}
	return fmt.Errorf("in-netns recording proxy/CA did not become ready")
}

func (s *netnsState) scopeArgument() string {
	parts := make([]string, 0, len(s.cfg.scope))
	for _, n := range s.cfg.scope {
		parts = append(parts, n.String())
	}
	return strings.Join(parts, ",")
}

func (s *netnsState) installFirewall(ctx context.Context) error {
	table := "artex_" + strings.TrimPrefix(s.name, "axs")
	commands := [][]string{
		{"add", "table", "inet", table},
		{"add", "chain", "inet", table, "input", "{ type filter hook input priority -10; policy accept; }"},
		{"add", "chain", "inet", table, "forward", "{ type filter hook forward priority -10; policy accept; }"},
		{"add", "rule", "inet", table, "input", "iifname", s.hostLink, "ct", "state", "established,related", "accept"},
		{"add", "rule", "inet", table, "input", "iifname", s.hostLink, "counter", "drop"},
		// These two drops are inserted first; subsequent scoped accepts are
		// inserted at position 1 and therefore precede them. No Docker accept
		// can bypass the per-veth default deny.
		{"add", "rule", "ip", "filter", "DOCKER-USER", "iifname", s.hostLink, "drop"},
		{"add", "rule", "ip", "filter", "DOCKER-USER", "oifname", s.hostLink, "drop"},
	}
	for _, n := range s.cfg.scope {
		cidr := n.String()
		commands = append(commands,
			[]string{"add", "rule", "inet", table, "forward", "iifname", s.hostLink, "oifname", s.cfg.hostIf, "ip", "daddr", cidr, "counter", "accept"},
			[]string{"add", "rule", "inet", table, "forward", "oifname", s.hostLink, "iifname", s.cfg.hostIf, "ip", "saddr", cidr, "ct", "state", "established,related", "counter", "accept"},
		)
		commands = append(commands,
			[]string{"add", "rule", "ip", "filter", "DOCKER-USER", "iifname", s.hostLink, "oifname", s.cfg.hostIf, "ip", "daddr", cidr, "accept"},
			[]string{"add", "rule", "ip", "filter", "DOCKER-USER", "oifname", s.hostLink, "iifname", s.cfg.hostIf, "ip", "saddr", cidr, "ct", "state", "established,related", "accept"},
		)
	}
	if s.cfg.dns != "" {
		for _, proto := range []string{"tcp", "udp"} {
			commands = append(commands,
				[]string{"add", "rule", "inet", table, "forward", "iifname", s.hostLink, "oifname", s.cfg.hostIf, "ip", "daddr", s.cfg.dns, proto, "dport", "53", "accept"},
				[]string{"add", "rule", "ip", "filter", "DOCKER-USER", "iifname", s.hostLink, "oifname", s.cfg.hostIf, "ip", "daddr", s.cfg.dns, proto, "dport", "53", "accept"},
			)
		}
		commands = append(commands,
			[]string{"add", "rule", "inet", table, "forward", "oifname", s.hostLink, "iifname", s.cfg.hostIf, "ip", "saddr", s.cfg.dns, "ct", "state", "established,related", "accept"},
			[]string{"add", "rule", "ip", "filter", "DOCKER-USER", "oifname", s.hostLink, "iifname", s.cfg.hostIf, "ip", "saddr", s.cfg.dns, "ct", "state", "established,related", "accept"},
		)
	}
	commands = append(commands,
		[]string{"add", "rule", "inet", table, "forward", "iifname", s.hostLink, "counter", "drop"},
		[]string{"add", "rule", "inet", table, "forward", "oifname", s.hostLink, "counter", "drop"},
	)
	for _, args := range commands {
		bin := "/usr/sbin/nft"
		if len(args) > 2 && args[0] == "add" && args[1] == "rule" && args[2] == "ip" {
			bin = "/usr/sbin/iptables-nft"
			// Translate the small nft-shaped IPv4 rule into iptables-nft syntax.
			args = translateIPTables(args)
		}
		if err := privileged(ctx, bin, args...); err != nil {
			return err
		}
	}
	return nil
}

func translateIPTables(in []string) []string {
	// input: add rule ip filter DOCKER-USER <matches...> accept
	out := []string{"-I", "DOCKER-USER", "1"}
	for i := 5; i < len(in); i++ {
		switch in[i] {
		case "iifname":
			out = append(out, "-i", in[i+1])
			i++
		case "oifname":
			out = append(out, "-o", in[i+1])
			i++
		case "ip":
			// daddr/saddr carry their own keyword on the next iteration.
		case "daddr":
			out = append(out, "-d", in[i+1])
			i++
		case "saddr":
			out = append(out, "-s", in[i+1])
			i++
		case "ct":
			out = append(out, "-m", "conntrack", "--ctstate", in[i+2])
			i += 2
		case "tcp", "udp":
			out = append(out, "-p", in[i])
		case "dport":
			out = append(out, "--dport", in[i+1])
			i++
		case "accept":
			out = append(out, "-j", "ACCEPT")
		case "drop":
			out = append(out, "-j", "DROP")
		}
	}
	return out
}

func (s *netnsState) startCapture() error {
	if _, err := exec.LookPath("tcpdump"); err != nil {
		return err
	}
	s.captureFile = filepath.Join(s.cfg.captureDir, s.name+"-broker.pcap")
	logPath := filepath.Join(s.cfg.captureDir, s.name+"-capture.log")
	logFile, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	cmd := exec.Command("sudo", "-n", "/usr/bin/tcpdump", "-U", "-Q", "inout", "-i", s.hostLink, "-nn", "-s0", "-w", s.captureFile)
	cmd.Stdout, cmd.Stderr = logFile, logFile
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := cmd.Start(); err != nil {
		_ = logFile.Close()
		return err
	}
	_ = logFile.Close()
	s.captureCmd = cmd
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if st, err := os.Stat(s.captureFile); err == nil && st.Size() > 0 {
			return nil
		}
		time.Sleep(50 * time.Millisecond)
	}
	return fmt.Errorf("pcap did not initialize")
}

func killCmd(cmd *exec.Cmd) {
	if cmd == nil || cmd.Process == nil {
		return
	}
	_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	_, _ = cmd.Process.Wait()
}

func stopCapture(cmd *exec.Cmd) {
	if cmd == nil || cmd.Process == nil {
		return
	}
	// Allow already-transmitted veth packets to reach the AF_PACKET reader
	// before stopping it. The interface is not removed until cmd.Wait returns.
	time.Sleep(1500 * time.Millisecond)
	// tcpdump flushes its pcap and prints dropped-packet statistics on SIGTERM.
	_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGTERM)
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		<-done
	}
}

func (c *Controller) closeNetnsLocked() error {
	s := c.netns
	if s == nil {
		return nil
	}
	c.netns = nil
	if s.hostLink == "" {
		// Unit-test states and failures before allocation have no host resources.
		return nil
	}
	killCmd(s.relayCmd)
	stopCapture(s.captureCmd)
	if s.captureFile != "" {
		_ = os.Chmod(s.captureFile, 0o600)
	}
	if s.resolvFile != "" {
		_ = os.Remove(s.resolvFile)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	var errs []error
	cleanup := func(name string, args ...string) {
		if err := privileged(ctx, name, args...); err != nil && !missingCleanupResource(err) {
			errs = append(errs, err)
		}
	}
	table := "artex_" + strings.TrimPrefix(s.name, "axs")
	// Best-effort exact teardown; no shared table or chain is flushed.
	cleanup("/usr/sbin/nft", "delete", "table", "inet", table)
	cleanup("/usr/sbin/ip", "rule", "del", "iif", s.hostLink, "table", strconv.Itoa(s.table))
	cleanup("/usr/sbin/ip", "route", "flush", "table", strconv.Itoa(s.table))
	cleanup("/usr/sbin/ip", "netns", "del", s.name)
	cleanup("/usr/sbin/ip", "link", "del", s.hostLink)
	// DOCKER-USER rules are tagged by the unique interface and removed with a
	// small exact-match sweep; no unrelated rule is touched.
	out, err := exec.Command("sudo", "-n", "/usr/sbin/iptables-nft", "-S", "DOCKER-USER").Output()
	if err != nil {
		errs = append(errs, err)
	}
	for _, line := range strings.Split(string(out), "\n") {
		if !strings.Contains(line, s.hostLink) {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) > 1 && fields[0] == "-A" {
			if err := privileged(ctx, "/usr/sbin/iptables-nft", append([]string{"-D"}, fields[1:]...)...); err != nil && !missingCleanupResource(err) {
				errs = append(errs, err)
			}
		}
	}
	return errors.Join(errs...)
}

func missingCleanupResource(err error) bool {
	if err == nil {
		return true
	}
	s := strings.ToLower(err.Error())
	for _, needle := range []string{"no such file", "cannot find device", "no such process", "no such table", "not found", "does not exist"} {
		if strings.Contains(s, needle) {
			return true
		}
	}
	return false
}

// Package sandbox is the per-lease ACTION-PLANE confinement controller (design
// §11 R7c) and the scope/SSRF egress policy (R7b).
//
// The legacy flag-off path is unchanged. With ARTEX_FLEET_SANDBOX enabled every
// target-facing exec is confined with bubblewrap: cleared environment, minimal
// rootfs, disposable scratch, dropped capabilities and die-with-parent. The
// default network posture is netless. ARTEX_NETNS_BROKER adds the per-session
// netns/veth broker; setup or attestation failure returns ErrContainmentUnproven
// and never falls back to host networking.
package sandbox

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

const EnvEnable = "ARTEX_FLEET_SANDBOX"
const EnvNetnsBroker = "ARTEX_NETNS_BROKER"
const EnvRawBwrap = "ARTEX_NETNS_RAW_BWRAP"
const defaultRawBwrap = "/usr/libexec/artex-bwrap-netns"

// ErrContainmentUnproven marks a fail-closed refusal at the tool-assembly
// boundary. Callers must release the lease and must not retry on the legacy path.
var ErrContainmentUnproven = errors.New("containment unproven")

func EnabledEnv() bool { return envTrue(os.Getenv(EnvEnable)) }
func envTrue(v string) bool {
	v = strings.TrimSpace(v)
	return v == "1" || strings.EqualFold(v, "true") || strings.EqualFold(v, "on")
}

// Controller confines target-facing commands. A nil-safe zero value is disabled.
type Controller struct {
	bwrap          string
	rawBwrap       string
	enabled        bool
	versionErr     string
	rawVersionErr  string
	rawVerify      func() error
	netnsRequested bool

	mu     sync.Mutex
	closed bool
	netns  *netnsState
}

func New() *Controller {
	c := &Controller{netnsRequested: envTrue(os.Getenv(EnvNetnsBroker)), rawVerify: verifyRawAttestation}
	c.bwrap, _ = exec.LookPath("bwrap")
	c.versionErr = checkBwrapVersion(c.bwrap)
	c.rawBwrap = strings.TrimSpace(os.Getenv(EnvRawBwrap))
	if c.rawBwrap == "" {
		c.rawBwrap = defaultRawBwrap
	}
	c.rawVersionErr = checkBwrapVersion(c.rawBwrap)
	c.enabled = EnabledEnv() && c.bwrap != "" && c.versionErr == ""
	return c
}

func newForTest() *Controller {
	c := &Controller{rawBwrap: defaultRawBwrap, rawVerify: func() error { return nil }}
	c.bwrap, _ = exec.LookPath("bwrap")
	c.enabled = c.bwrap != ""
	return c
}

func checkBwrapVersion(path string) string {
	if path == "" {
		return "bubblewrap not found"
	}
	out, err := exec.Command(path, "--version").Output()
	if err != nil {
		return "cannot read bubblewrap version"
	}
	fields := strings.Fields(string(out))
	if len(fields) != 2 || fields[0] != "bubblewrap" {
		return "unrecognized bubblewrap version"
	}
	parts := strings.Split(fields[1], ".")
	if len(parts) < 2 {
		return "unrecognized bubblewrap version"
	}
	major, e1 := strconv.Atoi(parts[0])
	minor, e2 := strconv.Atoi(parts[1])
	if e1 != nil || e2 != nil || major < 0 || minor < 0 || major == 0 && minor < 12 {
		return "bubblewrap >=0.12.0 required"
	}
	return ""
}

func (c *Controller) Available() bool { return c != nil && c.bwrap != "" }
func (c *Controller) Enabled() bool   { return c != nil && c.enabled }

// Spec describes one confined execution.
type Spec struct {
	Argv         []string
	ExtraROBinds []string
	WorkDir      string // per-session scratch; the only host path bound read-write
	Env          []string
	Stdin        []byte
	Timeout      time.Duration
	// Profile is a reviewed capability profile. Empty/default is network-brokered
	// when configured; static is always netless; net-scan adds CAP_NET_RAW only
	// inside the per-session netns; native-http uses direct scoped TLS without
	// proxy re-origination and without adding raw capability.
	Profile string
}

var defaultSystemBinds = []string{"/usr", "/bin", "/sbin", "/lib", "/lib64", "/etc/ssl", "/etc/alternatives"}
var defaultSystemFiles = []string{"/etc/resolv.conf", "/etc/nsswitch.conf", "/etc/hosts", "/etc/host.conf", "/etc/gai.conf"}

const defaultTimeout = 2 * time.Minute

// Command returns the host executable/argv that enters the configured sandbox.
// It is used by toolrun to preserve streaming, idle cancellation and output caps.
func (c *Controller) Command(ctx context.Context, spec Spec) (string, []string, error) {
	if !c.Enabled() {
		reason := c.versionErr
		if reason == "" {
			reason = "disabled (set " + EnvEnable + "=1)"
		}
		return "", nil, fmt.Errorf("%w: sandbox: %s", ErrContainmentUnproven, reason)
	}
	if len(spec.Argv) == 0 {
		return "", nil, fmt.Errorf("sandbox: empty argv")
	}
	profile := spec.Profile
	if profile == "" {
		profile = "default"
	}
	if profile != "default" && profile != "static" && profile != "net-scan" && profile != "native-http" {
		return "", nil, fmt.Errorf("%w: unsupported sandbox profile %q", ErrContainmentUnproven, profile)
	}
	if (profile == "net-scan" || profile == "native-http") && !c.netnsRequested {
		return "", nil, fmt.Errorf("%w: %s requires ARTEX_NETNS_BROKER=1", ErrContainmentUnproven, profile)
	}
	if spec.WorkDir != "" {
		if err := validateWorkDir(spec.WorkDir); err != nil {
			return "", nil, fmt.Errorf("%w: %v", ErrContainmentUnproven, err)
		}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return "", nil, fmt.Errorf("%w: sandbox controller closed", ErrContainmentUnproven)
	}
	if profile != "static" {
		if err := c.ensureNetnsLocked(ctx); err != nil {
			return "", nil, err
		}
	}
	useNetns := profile != "static" && c.netns != nil && c.netns.name != ""
	bwrap := c.bwrap
	if profile == "net-scan" || profile == "native-http" {
		if !useNetns {
			return "", nil, fmt.Errorf("%w: %s has no per-session netns", ErrContainmentUnproven, profile)
		}
		if err := c.admitDirectLocked(profile == "net-scan"); err != nil {
			return "", nil, err
		}
		if profile == "net-scan" {
			bwrap = c.rawBwrap
		}
	}
	args := c.bwrapArgs(spec, useNetns)
	if useNetns {
		// ip netns exec joins the named namespace BEFORE bwrap; --share-net keeps
		// it while all other namespaces are still unshared. The dedicated raw
		// executable is never selected on the host-network path.
		return "sudo", append([]string{"-n", "/usr/sbin/ip", "netns", "exec", c.netns.name, bwrap}, args...), nil
	}
	return bwrap, args, nil
}

// admitDirectLocked revalidates trusted tunnel evidence immediately before
// every raw or native-direct command. Any failure closes the whole session;
// there is no retry on the ordinary proxy profile and no host-network fallback.
func (c *Controller) admitDirectLocked(raw bool) error {
	var reason error
	switch {
	case raw && c.rawBwrap == "":
		reason = errors.New("dedicated raw bwrap is not configured")
	case raw && c.rawVersionErr != "":
		reason = errors.New(c.rawVersionErr)
	case c.rawVerify == nil:
		reason = errors.New("direct tunnel verifier is not configured")
	default:
		reason = c.rawVerify()
	}
	if reason == nil {
		return nil
	}
	c.closed = true
	cleanupErr := c.closeNetnsLocked()
	if cleanupErr != nil {
		return fmt.Errorf("%w: direct admission refused: %v (session teardown: %v)", ErrContainmentUnproven, reason, cleanupErr)
	}
	return fmt.Errorf("%w: direct admission refused; session closed: %v", ErrContainmentUnproven, reason)
}

// RecordingProxy returns the guest proxy and its host-side CA file for a
// controller-mediated HTTP client. The client may connect to the guest proxy,
// but only the in-netns proxy dials the target. No host target dial is created.
func (c *Controller) RecordingProxy(ctx context.Context) (proxyURL, caHostFile string, err error) {
	if !c.Enabled() {
		return "", "", fmt.Errorf("%w: session recording proxy requires enabled sandbox", ErrContainmentUnproven)
	}
	if !c.netnsRequested {
		return "", "", fmt.Errorf("%w: session recording proxy requires ARTEX_NETNS_BROKER=1", ErrContainmentUnproven)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return "", "", fmt.Errorf("%w: sandbox controller closed", ErrContainmentUnproven)
	}
	if err := c.ensureNetnsLocked(ctx); err != nil {
		return "", "", err
	}
	if c.netns == nil || c.netns.relayURL == "" || c.netns.caHostFile == "" {
		return "", "", fmt.Errorf("%w: session recording proxy is not ready", ErrContainmentUnproven)
	}
	return c.netns.relayURL, c.netns.caHostFile, nil
}

// ShellCommand preserves the SDK Bash/PTY implementations while making their
// actual process enter the sandbox. The original command remains one quoted
// argument to /bin/bash -lc; no target text is interpolated into host argv.
func (c *Controller) ShellCommand(ctx context.Context, command, workDir string, env []string) (string, error) {
	name, args, err := c.Command(ctx, Spec{Argv: []string{"/bin/bash", "-lc", command}, WorkDir: workDir, Env: env})
	if err != nil {
		return "", err
	}
	parts := make([]string, 0, len(args)+1)
	parts = append(parts, shellQuote(name))
	for _, a := range args {
		parts = append(parts, shellQuote(a))
	}
	return strings.Join(parts, " "), nil
}

func shellQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", `'"'"'`) + "'" }

func certBinds(env []string) []string {
	var out []string
	for _, e := range env {
		k, v, ok := strings.Cut(e, "=")
		if !ok || v == "" || !strings.Contains(k, "CA") && k != "SSL_CERT_FILE" && k != "SSLKEYLOGFILE" {
			continue
		}
		if strings.HasPrefix(v, "/") {
			if st, err := os.Stat(v); err == nil && st.Mode().IsRegular() {
				out = append(out, v)
			}
		}
	}
	return out
}

func validateWorkDir(dir string) error {
	if !filepath.IsAbs(dir) {
		return fmt.Errorf("sandbox workdir must be absolute")
	}
	clean := filepath.Clean(dir)
	if resolved, err := filepath.EvalSymlinks(clean); err == nil {
		clean = resolved
	}
	switch clean {
	case "/", "/home", "/root", "/srv", "/etc", "/usr", "/bin", "/sbin", "/lib", "/lib64", "/var", "/opt":
		return fmt.Errorf("sandbox workdir %q is too broad", clean)
	}
	st, err := os.Stat(clean)
	if err != nil || !st.IsDir() {
		return fmt.Errorf("sandbox workdir is not an existing directory")
	}
	return nil
}

// Run executes spec.Argv confined and returns bounded-by-caller stdout/stderr.
func (c *Controller) Run(ctx context.Context, spec Spec) (stdout, stderr []byte, err error) {
	to := spec.Timeout
	if to <= 0 {
		to = defaultTimeout
	}
	runCtx, cancel := context.WithTimeout(ctx, to)
	defer cancel()
	name, args, err := c.Command(runCtx, spec)
	if err != nil {
		return nil, nil, err
	}
	cmd := exec.CommandContext(runCtx, name, args...)
	cmd.Env = []string{"PATH=/usr/bin:/bin:/sbin:/usr/sbin", "HOME=/tmp"}
	if spec.Stdin != nil {
		cmd.Stdin = bytes.NewReader(spec.Stdin)
	}
	var so, se bytes.Buffer
	cmd.Stdout, cmd.Stderr = &so, &se
	err = cmd.Run()
	return so.Bytes(), se.Bytes(), err
}

func (c *Controller) bwrapArgs(spec Spec, useNetns bool) []string {
	args := []string{"--clearenv"}
	if useNetns {
		args = append(args, "--share-net")
	} else {
		args = append(args, "--unshare-net")
	}
	args = append(args,
		"--unshare-pid", "--unshare-ipc", "--unshare-uts", "--unshare-cgroup",
		"--die-with-parent", "--new-session", "--cap-drop", "ALL",
	)
	if spec.Profile == "net-scan" {
		// This capability is never added on the host network path: Command
		// rejects net-scan unless the per-session netns broker is active.
		args = append(args, "--cap-add", "CAP_NET_RAW")
	}
	args = append(args,
		"--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp",
	)
	for _, b := range defaultSystemBinds {
		if _, err := os.Stat(b); err == nil {
			args = append(args, "--ro-bind", b, b)
		}
	}
	for _, b := range defaultSystemFiles {
		if useNetns && c.netns != nil && b == "/etc/resolv.conf" && c.netns.resolvFile != "" {
			continue
		}
		if _, err := os.Stat(b); err == nil {
			args = append(args, "--ro-bind", b, b)
		}
	}
	if useNetns && c.netns != nil && c.netns.resolvFile != "" {
		args = append(args, "--ro-bind", c.netns.resolvFile, "/etc/resolv.conf")
	}
	if useNetns && spec.Profile != "native-http" && c.netns != nil && c.netns.caFile != "" && c.netns.caHostFile != "" {
		args = append(args, "--ro-bind", c.netns.caHostFile, c.netns.caFile)
	}
	for _, b := range append(append([]string{}, spec.ExtraROBinds...), certBinds(spec.Env)...) {
		if b != "" {
			args = append(args, "--ro-bind", b, b)
		}
	}
	if spec.WorkDir != "" {
		args = append(args, "--bind", spec.WorkDir, spec.WorkDir, "--chdir", spec.WorkDir)
	}
	for _, e := range c.sandboxEnv(spec.Env, spec.Profile) {
		k, v, _ := strings.Cut(e, "=")
		args = append(args, "--setenv", k, v)
	}
	args = append(args, "--")
	args = append(args, spec.Argv...)
	return args
}

var allowedEnv = map[string]bool{
	"HTTP_PROXY": true, "HTTPS_PROXY": true, "ALL_PROXY": true, "NO_PROXY": true,
	"http_proxy": true, "https_proxy": true, "all_proxy": true, "no_proxy": true,
	"SSL_CERT_FILE": true, "CURL_CA_BUNDLE": true, "REQUESTS_CA_BUNDLE": true,
	"GIT_SSL_CAINFO": true, "NODE_EXTRA_CA_CERTS": true, "NODE_USE_ENV_PROXY": true,
	"SSLKEYLOGFILE": true, "TERM": true, "LANG": true, "LC_ALL": true,
}

func (c *Controller) sandboxEnv(env []string, profile ...string) []string {
	out := []string{"PATH=/usr/bin:/bin:/sbin:/usr/sbin", "HOME=/tmp"}
	for _, e := range env {
		k, _, ok := strings.Cut(e, "=")
		if ok && (allowedEnv[k] || strings.HasPrefix(k, "TOOL_") && len(k) <= 128) {
			out = append(out, e)
		}
	}
	if c.netns != nil && c.netns.relayURL != "" {
		proxyKeys := map[string]bool{"HTTP_PROXY": true, "HTTPS_PROXY": true, "ALL_PROXY": true, "http_proxy": true, "https_proxy": true, "all_proxy": true, "NO_PROXY": true, "no_proxy": true}
		filtered := out[:0]
		for _, e := range out {
			k, _, _ := strings.Cut(e, "=")
			if !proxyKeys[k] {
				filtered = append(filtered, e)
			}
		}
		out = filtered
		if len(profile) > 0 && profile[0] == "native-http" {
			// Native clients terminate TLS themselves. The scoped netns/nft path
			// and pcap+SSLKEYLOGFILE provide containment/recording without a MITM.
			return out
		}
		// Always install the relay, even when the caller supplied no proxy
		// environment. Loopback is the sole bypass for in-netns RPC; '*', host
		// names, and caller-provided exceptions never survive.
		out = append(out,
			"HTTP_PROXY="+c.netns.relayURL, "HTTPS_PROXY="+c.netns.relayURL, "ALL_PROXY="+c.netns.relayURL,
			"http_proxy="+c.netns.relayURL, "https_proxy="+c.netns.relayURL, "all_proxy="+c.netns.relayURL,
			"NO_PROXY=127.0.0.1,localhost", "no_proxy=127.0.0.1,localhost",
		)
		if c.netns.caFile != "" {
			caKeys := map[string]bool{"SSL_CERT_FILE": true, "CURL_CA_BUNDLE": true, "REQUESTS_CA_BUNDLE": true, "GIT_SSL_CAINFO": true, "NODE_EXTRA_CA_CERTS": true}
			filtered := out[:0]
			for _, e := range out {
				k, _, _ := strings.Cut(e, "=")
				if !caKeys[k] {
					filtered = append(filtered, e)
				}
			}
			out = append(filtered,
				"SSL_CERT_FILE="+c.netns.caFile, "CURL_CA_BUNDLE="+c.netns.caFile,
				"REQUESTS_CA_BUNDLE="+c.netns.caFile, "GIT_SSL_CAINFO="+c.netns.caFile,
				"NODE_EXTRA_CA_CERTS="+c.netns.caFile,
			)
		}
	}
	return out
}

// Close tears down the per-session broker. It is idempotent.
func (c *Controller) Close() error {
	if c == nil {
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.closed = true
	return c.closeNetnsLocked()
}

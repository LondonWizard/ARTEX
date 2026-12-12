// Package sandbox is the per-lease ACTION-PLANE confinement controller (design
// §11 R7c) and the scope/SSRF egress policy (R7b).
//
// The design splits a session into a poolable REASONING plane (the LLM call,
// which touches no raw target bytes and holds no rack creds) and a disposable,
// per-lease ACTION plane (anything that sends bytes to or ingests raw bytes from
// a target: the HTTP/replay client, the headless browser, any target-facing
// tool). R7c requires the action plane to run in a confined, disposable sandbox:
// no rack creds, least privilege, egress restricted to the scope allowlist, torn
// down at lease end, never inherited by a reclaimed lease.
//
// This controller confines a target-facing command with bubblewrap: a cleared
// environment (no rack creds leak in), a minimal read-only system rootfs (no
// /home, no secret dirs, no host mounts it does not need), a fresh tmpfs scratch,
// all namespaces unshared (net/pid/ipc/uts/cgroup), capabilities dropped, and
// die-with-parent so a crash tears the sandbox down. With the network namespace
// unshared and no interface configured, a compromised action reaches NOTHING on
// the network by default (host, sibling, rack, metadata IP all unreachable) —
// the blast-radius boundary R7c demands. Scope egress (reaching the target via
// the Mullvad path only) is added on top at deploy time; the fail-closed default
// here is "no network", never "all networks".
//
// Gated behind ARTEX_FLEET_SANDBOX: unset = disabled (Enabled()==false), so the
// caller runs target-facing tools the legacy way. This is the rollback.
package sandbox

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"
)

// EnvEnable turns the sandbox on. Unset/0 = disabled.
const EnvEnable = "ARTEX_FLEET_SANDBOX"

// Controller confines target-facing commands. A nil-safe zero value is
// "disabled"; use New.
type Controller struct {
	bwrap   string // resolved bubblewrap path ("" = not found)
	enabled bool
}

// New builds a Controller. It is enabled only when ARTEX_FLEET_SANDBOX is set AND
// bubblewrap is present; otherwise Enabled()==false and Run refuses (fail-closed:
// a target-facing step that asked for confinement must not silently run
// unconfined).
func New() *Controller {
	c := &Controller{}
	c.bwrap, _ = exec.LookPath("bwrap")
	v := strings.TrimSpace(os.Getenv(EnvEnable))
	c.enabled = (v == "1" || strings.EqualFold(v, "true") || strings.EqualFold(v, "on")) && c.bwrap != ""
	return c
}

// newForTest builds an enabled controller regardless of the env flag, for tests
// of the confinement mechanism itself.
func newForTest() *Controller {
	c := &Controller{}
	c.bwrap, _ = exec.LookPath("bwrap")
	c.enabled = c.bwrap != ""
	return c
}

// Available reports whether bubblewrap is present (independent of the toggle).
func (c *Controller) Available() bool { return c != nil && c.bwrap != "" }

// Enabled reports whether confinement is on (toggle set AND bwrap present).
func (c *Controller) Enabled() bool { return c != nil && c.enabled }

// Spec describes one confined execution.
type Spec struct {
	// Argv is the command + args to run INSIDE the sandbox. argv[0] must resolve
	// against the read-only system binds (e.g. /bin/sh, /usr/bin/curl).
	Argv []string
	// ExtraROBinds are additional host paths to expose read-only (e.g. a vetted
	// tool directory). Keep this minimal — every bind widens the blast radius.
	// Credential paths and the data store must NEVER be listed here.
	ExtraROBinds []string
	// Stdin is fed to the confined process (optional).
	Stdin []byte
	// Timeout bounds the run (0 = a conservative default).
	Timeout time.Duration
}

// defaultSystemBinds is the minimal read-only rootfs: system libraries + CA
// certs + a resolver config, and nothing under /home, /root, /srv or any secret
// directory. A target-facing tool gets what it needs to run and not a byte more.
var defaultSystemBinds = []string{"/usr", "/bin", "/sbin", "/lib", "/lib64", "/etc/ssl", "/etc/alternatives"}

const defaultTimeout = 2 * time.Minute

// Run executes spec.Argv confined. It returns the combined behaviour via stdout
// and stderr buffers and the process error. It refuses when the controller is
// disabled (fail-closed).
func (c *Controller) Run(ctx context.Context, spec Spec) (stdout, stderr []byte, err error) {
	if !c.Enabled() {
		return nil, nil, fmt.Errorf("sandbox: disabled (set %s=1 and install bubblewrap) — refusing to run a target-facing command unconfined", EnvEnable)
	}
	if len(spec.Argv) == 0 {
		return nil, nil, fmt.Errorf("sandbox: empty argv")
	}
	to := spec.Timeout
	if to <= 0 {
		to = defaultTimeout
	}
	runCtx, cancel := context.WithTimeout(ctx, to)
	defer cancel()

	args := c.bwrapArgs(spec)
	cmd := exec.CommandContext(runCtx, c.bwrap, args...)
	// A cleared environment is enforced by --clearenv; set nothing here that could
	// carry a rack secret. Give the confined process a harmless PATH/HOME only.
	cmd.Env = []string{"PATH=/usr/bin:/bin:/sbin:/usr/sbin", "HOME=/tmp"}
	if spec.Stdin != nil {
		cmd.Stdin = bytes.NewReader(spec.Stdin)
	}
	var so, se bytes.Buffer
	cmd.Stdout, cmd.Stderr = &so, &se
	err = cmd.Run()
	return so.Bytes(), se.Bytes(), err
}

// bwrapArgs builds the bubblewrap command line for a maximally-confined,
// disposable, netless sandbox. The ordering mirrors the prototype proven on-box.
func (c *Controller) bwrapArgs(spec Spec) []string {
	args := []string{
		"--clearenv",        // no rack creds leak in via env
		"--unshare-net",     // no network at all: fail-closed, reaches nothing
		"--unshare-pid",     // cannot see or signal host/sibling processes
		"--unshare-ipc",     // no shared SysV/POSIX IPC with host or siblings
		"--unshare-uts",     // own hostname namespace
		"--unshare-cgroup",  // own cgroup namespace
		"--die-with-parent", // teardown: parent death kills the sandbox
		"--new-session",     // no controlling tty to escape onto
		"--cap-drop", "ALL", // least privilege; bwrap also sets no-new-privs
		"--proc", "/proc",
		"--dev", "/dev",
		"--tmpfs", "/tmp", // fresh, disposable scratch; nothing persists
	}
	for _, b := range defaultSystemBinds {
		if _, statErr := os.Stat(b); statErr == nil {
			args = append(args, "--ro-bind", b, b)
		}
	}
	// A resolver config, read-only, so a tool that does resolve does not error on a
	// missing file (it still cannot reach DNS — there is no network).
	if _, statErr := os.Stat("/etc/resolv.conf"); statErr == nil {
		args = append(args, "--ro-bind", "/etc/resolv.conf", "/etc/resolv.conf")
	}
	for _, b := range spec.ExtraROBinds {
		if b == "" {
			continue
		}
		args = append(args, "--ro-bind", b, b)
	}
	args = append(args, "--")
	args = append(args, spec.Argv...)
	return args
}

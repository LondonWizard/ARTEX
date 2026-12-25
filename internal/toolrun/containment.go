package toolrun

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"

	actool "github.com/Autumn-27/norma/tool"
	"github.com/bcyw/artex/sandbox"
)

type controllerKey struct{}

func withController(ctx context.Context, c *sandbox.Controller) context.Context {
	return context.WithValue(ctx, controllerKey{}, c)
}

func controllerFrom(ctx context.Context) *sandbox.Controller {
	if ctx == nil {
		return nil
	}
	c, _ := ctx.Value(controllerKey{}).(*sandbox.Controller)
	return c
}

// RecordingProxy binds a controller-mediated HTTP client to this session's
// guest proxy. Strict custom HTTP uses this instead of the manager-global proxy.
func RecordingProxy(ctx context.Context) (proxyURL, caHostFile string, err error) {
	c := controllerFrom(ctx)
	if c == nil {
		return "", "", containmentError("HTTP has no per-session controller")
	}
	return c.RecordingProxy(ctx)
}

func containmentError(format string, args ...any) error {
	return fmt.Errorf("%w: %s", sandbox.ErrContainmentUnproven, fmt.Sprintf(format, args...))
}

// rewriteBash preserves the SDK Bash input schema while replacing only its
// command with the already-quoted sandbox invocation. No caller-controlled text
// becomes host argv; the original command remains one bash -lc argument.
func rewriteBash(ctx context.Context, input json.RawMessage, tc *actool.ToolContext) (json.RawMessage, error) {
	c := controllerFrom(ctx)
	if c == nil {
		return nil, containmentError("no per-session controller attached")
	}
	var in map[string]any
	if err := json.Unmarshal(input, &in); err != nil {
		return nil, err
	}
	command, _ := in["command"].(string)
	if strings.TrimSpace(command) == "" {
		return input, nil // retain the SDK's normal required-field validation
	}
	workDir, env := "", []string(nil)
	if tc != nil {
		workDir, env = tc.WorkingDir, tc.Env
	}
	wrapped, err := c.ShellCommand(ctx, command, workDir, env)
	if err != nil {
		return nil, err
	}
	in["command"] = wrapped
	return json.Marshal(in)
}

// ExecArgv returns the host command and environment for a strict argv-only
// execution. Flag-off behavior is deliberately the legacy host environment.
func ExecArgv(ctx context.Context, argv []string, workDir string, env []string, profile string) (string, []string, []string, error) {
	if len(argv) == 0 {
		return "", nil, nil, fmt.Errorf("empty argv")
	}
	if !sandbox.EnabledEnv() {
		return argv[0], argv[1:], append(os.Environ(), env...), nil
	}
	c := controllerFrom(ctx)
	if c == nil {
		return "", nil, nil, containmentError("exec has no per-session controller")
	}
	name, args, err := c.Command(ctx, sandbox.Spec{Argv: argv, WorkDir: workDir, Env: env, Profile: profile})
	if err != nil {
		return "", nil, nil, err
	}
	return name, args, []string{"PATH=/usr/bin:/bin:/sbin:/usr/sbin", "HOME=/tmp"}, nil
}

// CallBash is used by custom command tools, which intentionally reuse the SDK
// Bash implementation rather than exposing a model-visible nested Bash tool.
// It is also a fail-closed guard for direct callers that bypass Manager.Wrap.
func CallBash(ctx context.Context, input json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
	if !sandbox.EnabledEnv() {
		return actool.NewBash().Call(ctx, input, tc)
	}
	wrapped, err := rewriteBash(ctx, input, tc)
	if err != nil {
		return actool.Result{}, err
	}
	return actool.NewBash().Call(ctx, wrapped, tc)
}

func sessionID(input json.RawMessage) string {
	var in struct {
		SessionID string `json:"session_id"`
	}
	_ = json.Unmarshal(input, &in)
	return in.SessionID
}

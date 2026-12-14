package toolrun

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	actool "github.com/Autumn-27/norma/tool"
	"github.com/bcyw/artex/sandbox"
)

func TestContainedBashAndRecipeUseOneController(t *testing.T) {
	t.Setenv(sandbox.EnvEnable, "1")
	t.Setenv(sandbox.EnvNetnsBroker, "")
	m := New(t.Context())
	defer m.Close()
	if m.controller == nil || !m.controller.Enabled() {
		t.Skip("bubblewrap >=0.12.0 is not available")
	}
	tc := &actool.ToolContext{WorkingDir: t.TempDir()}
	in := json.RawMessage(`{"command":"printf contained-bash"}`)
	res, err := m.Wrap(actool.NewBash()).Call(t.Context(), in, tc)
	if err != nil || res.IsError || !strings.Contains(res.Flatten(), "contained-bash") {
		t.Fatalf("contained Bash: err=%v result=%s", err, res.Flatten())
	}
	ctx := withController(t.Context(), m.controller)
	res, err = RunCommand(ctx, "/bin/printf", []string{"contained-recipe"}, tc, 0)
	if err != nil || res.IsError || !strings.Contains(res.Flatten(), "contained-recipe") {
		t.Fatalf("contained recipe: err=%v result=%s", err, res.Flatten())
	}
}

func TestStrictRecipeWithoutControllerFailsClosed(t *testing.T) {
	t.Setenv(sandbox.EnvEnable, "1")
	_, err := RunCommand(t.Context(), "/bin/true", nil, &actool.ToolContext{WorkingDir: t.TempDir()}, 0)
	if !errors.Is(err, sandbox.ErrContainmentUnproven) {
		t.Fatalf("error=%v, want ErrContainmentUnproven", err)
	}
}

func TestContainedPTYSendRequiresTrackedSession(t *testing.T) {
	t.Setenv(sandbox.EnvEnable, "1")
	t.Setenv(sandbox.EnvNetnsBroker, "")
	m := New(t.Context())
	defer m.Close()
	if m.controller == nil || !m.controller.Enabled() {
		t.Skip("bubblewrap >=0.12.0 is not available")
	}
	tasks, err := actool.NewManager("containment-test-" + strings.ReplaceAll(t.Name(), "/", "-"))
	if err != nil {
		t.Fatal(err)
	}
	defer tasks.KillAll()
	tc := &actool.ToolContext{WorkingDir: t.TempDir(), Tasks: tasks}
	send := m.Wrap(actool.NewShellSend())
	bad, err := send.Call(t.Context(), json.RawMessage(`{"session_id":"sh_999","text":"x","wait":false}`), tc)
	if !errors.Is(err, sandbox.ErrContainmentUnproven) {
		t.Fatalf("untracked shell_send was not refused: err=%v result=%s", err, bad.Flatten())
	}
	open := m.Wrap(actool.NewShellOpen())
	res, err := open.Call(t.Context(), json.RawMessage(`{"command":"cat","mode":"hands-free"}`), tc)
	if err != nil || res.IsError {
		t.Fatalf("contained shell_open: err=%v result=%s", err, res.Flatten())
	}
	var opened struct {
		SessionID string `json:"session_id"`
	}
	if err := json.Unmarshal([]byte(res.Flatten()), &opened); err != nil || opened.SessionID == "" {
		t.Fatalf("session id: %v %s", err, res.Flatten())
	}
	payload, _ := json.Marshal(map[string]any{"session_id": opened.SessionID, "text": "contained-pty", "submit": true, "wait": false})
	res, err = send.Call(t.Context(), payload, tc)
	if err != nil || res.IsError {
		t.Fatalf("tracked shell_send: err=%v result=%s", err, res.Flatten())
	}
	closeIn, _ := json.Marshal(map[string]string{"session_id": opened.SessionID})
	closed, err := m.Wrap(actool.NewShellClose()).Call(t.Context(), closeIn, tc)
	if err != nil || closed.IsError {
		t.Fatalf("shell_close: err=%v result=%s", err, closed.Flatten())
	}
}

func TestFlagOffRecipeRetainsLegacyExecution(t *testing.T) {
	t.Setenv(sandbox.EnvEnable, "")
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	res, err := RunCommand(ctx, "/bin/printf", []string{"legacy-recipe"}, &actool.ToolContext{WorkingDir: t.TempDir()}, 0)
	if err != nil || res.IsError || !strings.Contains(res.Flatten(), "legacy-recipe") {
		t.Fatalf("legacy recipe: err=%v result=%s", err, res.Flatten())
	}
}

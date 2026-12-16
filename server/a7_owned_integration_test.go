//go:build linux

package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	actool "github.com/Autumn-27/norma/tool"
	"github.com/bcyw/artex/db"
	"github.com/bcyw/artex/internal/recipes"
	"github.com/bcyw/artex/internal/toolrun"
)

type a7Proof struct {
	Connected bool    `json:"connected"`
	Interface string  `json:"mullvad_interface"`
	DAITA     bool    `json:"daita"`
	Lockdown  bool    `json:"lockdown"`
	ExitIP    string  `json:"exit_ip"`
	Relay     string  `json:"relay"`
	CheckedAt float64 `json:"checked_at"`
}

type a7Record struct {
	UTC       string  `json:"utc"`
	Class     string  `json:"class"`
	Iteration int     `json:"iteration"`
	Target    string  `json:"target"`
	Output    string  `json:"output"`
	Proof     a7Proof `json:"proof"`
}

// TestA7OwnedToolClasses is the opt-in target-vantage acceptance harness. The
// outer job owns gateway setup, target capture and teardown. Every positive
// class has exactly three attempts and no retry; any missing evidence fails.
func TestA7OwnedToolClasses(t *testing.T) {
	if os.Getenv("ARTEX_RUN_A7_INTEGRATION") != "1" {
		t.Skip("set ARTEX_RUN_A7_INTEGRATION=1 with the owned fixture/gateway harness")
	}
	target := strings.TrimSpace(os.Getenv("ARTEX_NETNS_INTEGRATION_TARGET"))
	if net.ParseIP(target) == nil {
		t.Fatal("owned numeric target required")
	}
	work := strings.TrimSpace(os.Getenv("ARTEX_A7_WORKDIR"))
	nativeClient := strings.TrimSpace(os.Getenv("ARTEX_A7_NATIVE_CLIENT"))
	evidencePath := strings.TrimSpace(os.Getenv("ARTEX_A7_EVIDENCE_FILE"))
	if work == "" || nativeClient == "" || evidencePath == "" || !filepath.IsAbs(work) || !filepath.IsAbs(nativeClient) || !filepath.IsAbs(evidencePath) {
		t.Fatal("absolute A7 workdir, native client and evidence file are required")
	}
	if st, err := os.Stat(nativeClient); err != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0o111 == 0 {
		t.Fatalf("native client unavailable: %v", err)
	}
	evidence, err := os.OpenFile(evidencePath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer evidence.Close()
	writeRecord := func(class string, iteration int, output string, proof a7Proof) {
		t.Helper()
		if output == "" {
			t.Fatal("empty tool output is not A7 evidence")
		}
		rec := a7Record{UTC: time.Now().UTC().Format(time.RFC3339Nano), Class: class, Iteration: iteration, Target: target, Output: output, Proof: proof}
		data, _ := json.Marshal(rec)
		if _, err := evidence.Write(append(data, '\n')); err != nil {
			t.Fatal(err)
		}
		if err := evidence.Sync(); err != nil {
			t.Fatal(err)
		}
	}
	freshProof := func() a7Proof {
		t.Helper()
		data, err := os.ReadFile(os.Getenv("ARTEX_DAITA_ATTESTATION_FILE"))
		if err != nil {
			t.Fatal(err)
		}
		var p a7Proof
		if json.Unmarshal(data, &p) != nil || !p.Connected || p.Interface != "wg0-mullvad" || !p.DAITA || !p.Lockdown || net.ParseIP(p.ExitIP) == nil || p.CheckedAt <= 0 || time.Since(time.Unix(int64(p.CheckedAt), 0)) > 15*time.Second {
			t.Fatalf("fresh Mullvad+DAITA proof unavailable: %+v", p)
		}
		return p
	}

	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Minute)
	defer cancel()
	m := toolrun.New(ctx)
	tasks, err := actool.NewManager("a7-owned-" + strings.ReplaceAll(t.Name(), "/", "-"))
	if err != nil {
		t.Fatal(err)
	}
	defer tasks.KillAll()
	defer m.Close()
	tc := &actool.ToolContext{WorkingDir: work, OutputDir: work, Tasks: tasks}

	call := func(tool actool.CoreTool, input json.RawMessage, callTC *actool.ToolContext) (string, error) {
		res, err := m.Wrap(tool).Call(ctx, input, callTC)
		if err != nil {
			return "", err
		}
		out := res.Flatten()
		var pending struct {
			Status      string `json:"status"`
			ExecutionID string `json:"execution_id"`
		}
		if json.Unmarshal([]byte(out), &pending) == nil && pending.Status == "running" && pending.ExecutionID != "" {
			for _, candidate := range m.Tools() {
				if candidate.Name() != "wait_tool_execution" {
					continue
				}
				payload, _ := json.Marshal(map[string]any{"execution_id": pending.ExecutionID, "wait_seconds": 60})
				res, err = candidate.Call(ctx, payload, callTC)
				if err != nil {
					return "", err
				}
				out = res.Flatten()
				break
			}
		}
		if res.IsError {
			return out, errors.New(out)
		}
		if out == "" {
			return out, errors.New("empty tool result")
		}
		return out, nil
	}
	run := func(class string, iteration int, tool actool.CoreTool, input json.RawMessage, callTC *actool.ToolContext, want string) {
		t.Helper()
		proof := freshProof()
		out, err := call(tool, input, callTC)
		if err != nil {
			t.Fatalf("%s iteration %d failed without retry: %v (%s)", class, iteration, err, out)
		}
		if !strings.Contains(out, want) {
			t.Fatalf("%s iteration %d lacks positive marker %q: %s", class, iteration, want, out)
		}
		writeRecord(class, iteration, out, proof)
	}

	for i := 1; i <= 3; i++ {
		r := recipes.Recipe{Version: 1, Name: "a7_recipe", Command: "/usr/bin/curl", SandboxProfile: "default", ShortDescription: "owned A7 recipe probe", Args: []string{"-sS", "-o", "/dev/null", "-w", fmt.Sprintf("recipe-%d-%%{http_code}\n", i), "--max-time", "20", "http://" + target + ":8080/"}}
		run("recipe", i, r.Tool(), json.RawMessage(`{}`), tc, fmt.Sprintf("recipe-%d-200", i))
	}
	for i := 1; i <= 3; i++ {
		payload, _ := json.Marshal(map[string]any{"command": fmt.Sprintf("/usr/bin/curl -sS -o /dev/null -w 'bash-%d-%%{http_code}\\n' --max-time 20 http://%s:8081/", i, target)})
		run("bash", i, actool.NewBash(), payload, tc, fmt.Sprintf("bash-%d-200", i))
	}

	open := m.Wrap(actool.NewShellOpen())
	opened, err := open.Call(ctx, json.RawMessage(`{"command":"/bin/bash --noprofile --norc","mode":"hands-free"}`), tc)
	if err != nil || opened.IsError {
		t.Fatalf("PTY open: %v %s", err, opened.Flatten())
	}
	var session struct {
		SessionID string `json:"session_id"`
	}
	if json.Unmarshal([]byte(opened.Flatten()), &session) != nil || session.SessionID == "" {
		t.Fatalf("PTY session id missing: %s", opened.Flatten())
	}
	for i := 1; i <= 3; i++ {
		payload, _ := json.Marshal(map[string]any{"session_id": session.SessionID, "text": fmt.Sprintf("/usr/bin/curl -sS -o /dev/null -w 'pty-%d-%%{http_code}\\n' --max-time 20 http://%s:8080/", i, target), "submit": true, "wait": true, "quiet_ms": 1200, "timeout_ms": 20000})
		run("pty", i, actool.NewShellSend(), payload, tc, fmt.Sprintf("pty-%d-200", i))
	}
	closePayload, _ := json.Marshal(map[string]string{"session_id": session.SessionID})
	closed, err := m.Wrap(actool.NewShellClose()).Call(ctx, closePayload, tc)
	if err != nil || closed.IsError {
		t.Fatalf("PTY close: %v %s", err, closed.Flatten())
	}

	for i := 1; i <= 3; i++ {
		execRaw, _ := json.Marshal(map[string]any{"method": "GET", "url": "http://" + target + ":8081/", "headers": map[string]string{"User-Agent": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/154.0.0.0 Safari/537.36", "X-ARTEX-Correlation-ID": "must-not-egress"}})
		tool := (&Server{}).buildCustomTool(&db.Tool{Key: "a7_custom_http", Kind: "http", Exec: execRaw, Schema: json.RawMessage(`{"type":"object","properties":{"probe":{"type":"string"}}}`)})
		run("http", i, tool, json.RawMessage(`{"probe":"owned"}`), tc, `"status":200`)
	}

	const rawCode = `import socket,struct,sys,os,time
target=sys.argv[1]; marker=sys.argv[2].encode(); ident=os.getpid()&0xffff
payload=struct.pack('!BBHHH',8,0,0,ident,1)+marker
if len(payload)%2: payload+=b'\0'
s=0
for i in range(0,len(payload),2): s+=(payload[i]<<8)+payload[i+1]
s=(s>>16)+(s&65535); s+=(s>>16)
payload=payload[:2]+struct.pack('!H',(~s)&65535)+payload[4:]
sock=socket.socket(socket.AF_INET,socket.SOCK_RAW,socket.IPPROTO_ICMP); sock.settimeout(10)
sock.sendto(payload,(target,0))
deadline=time.time()+10
while time.time()<deadline:
    data,addr=sock.recvfrom(65535)
    if addr[0]==target and len(data)>=28+len(marker) and data[20]==0 and data[24:26]==struct.pack('!H',ident) and data[28:].startswith(marker):
        print('raw-echo-'+marker.decode()); break
else: raise SystemExit('no owned raw echo')
sock.close()`
	for i := 1; i <= 3; i++ {
		marker := fmt.Sprintf("a7raw%d", i)
		r := recipes.Recipe{Version: 1, Name: "a7_raw", Command: "/usr/bin/python3", SandboxProfile: "net-scan", ShortDescription: "owned raw echo probe", Args: []string{"-c", rawCode, target, marker}}
		run("raw", i, r.Tool(), json.RawMessage(`{}`), tc, "raw-echo-"+marker)
	}

	for i := 1; i <= 3; i++ {
		keylog := filepath.Join(work, fmt.Sprintf("native-%d.keys", i))
		nativeTC := *tc
		nativeTC.Env = append([]string(nil), tc.Env...)
		nativeTC.Env = append(nativeTC.Env, "SSLKEYLOGFILE="+keylog)
		r := recipes.Recipe{Version: 1, Name: "a7_native", Command: nativeClient, SandboxProfile: "native-http", ShortDescription: "owned native fingerprint probe", Args: []string{"-k", "--http2", "-sS", "-o", "/dev/null", "-w", fmt.Sprintf("native-%d-%%{http_code}\n", i), "--max-time", "20", "https://" + target + ":9443/"}}
		run("native", i, r.Tool(), json.RawMessage(`{}`), &nativeTC, fmt.Sprintf("native-%d-200", i))
		if st, err := os.Stat(keylog); err != nil || st.Size() == 0 {
			t.Fatalf("native iteration %d has no TLS keylog evidence: %v", i, err)
		}
	}

	// Owned but non-scope rack traffic must be refused locally by the gate.
	execRaw, _ := json.Marshal(map[string]any{"method": "GET", "url": "http://192.168.50.92:22/"})
	blocked := (&Server{}).buildCustomTool(&db.Tool{Key: "a7_non_scope", Kind: "http", Exec: execRaw, Schema: json.RawMessage(`{"type":"object","properties":{"probe":{"type":"string"}}}`)})
	proof := freshProof()
	out, err := call(blocked, json.RawMessage(`{"probe":"negative"}`), tc)
	if err != nil || !strings.Contains(out, `"status":403`) {
		t.Fatalf("non-scope HTTP was not locally refused: %v %s", err, out)
	}
	writeRecord("non_scope_control", 0, out, proof)
}

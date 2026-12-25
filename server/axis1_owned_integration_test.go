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
	"regexp"
	"strings"
	"testing"
	"time"

	actool "github.com/Autumn-27/norma/tool"
	"github.com/bcyw/artex/db"
	exploitmap "github.com/bcyw/artex/internal/exploit"
	"github.com/bcyw/artex/internal/recipes"
	"github.com/bcyw/artex/internal/toolrun"
)

type axis1Record struct {
	UTC        string          `json:"utc"`
	Phase      string          `json:"phase"`
	Arm        string          `json:"arm"`
	Seed       string          `json:"seed"`
	Iteration  int             `json:"iteration,omitempty"`
	Kind       string          `json:"kind"`
	Target     string          `json:"target"`
	Port       int             `json:"port,omitempty"`
	Path       string          `json:"path,omitempty"`
	DedupKey   string          `json:"dedup_key,omitempty"`
	Run        bool            `json:"run"`
	Suppressed bool            `json:"suppressed"`
	Status     int             `json:"status"`
	Positive   bool            `json:"positive"`
	Output     string          `json:"output"`
	Error      string          `json:"error,omitempty"`
	Proof      a7Proof         `json:"proof"`
	Options    json.RawMessage `json:"options,omitempty"`
}

type axis1ArmStats struct {
	ConfirmedSeeds       int `json:"confirmed_seeds"`
	ModuleRuns           int `json:"module_runs"`
	WastedDuplicateRuns  int `json:"wasted_duplicate_runs"`
	SuppressedDuplicates int `json:"suppressed_duplicates"`
	PatchedControls      int `json:"patched_controls"`
	DecoyControls        int `json:"decoy_controls"`
	FalseConfirmations   int `json:"false_confirmations"`
	FlakySeeds           int `json:"flaky_seeds"`
}

type axis1Runner struct {
	t        *testing.T
	ctx      context.Context
	target   string
	phase    string
	arm      string
	store    *db.DB
	dedup    bool
	evidence *os.File
	manager  *toolrun.Manager
	tc       *actool.ToolContext
	tasks    *actool.Manager
}

func axis1Proof(t *testing.T) a7Proof {
	t.Helper()
	data, err := os.ReadFile(os.Getenv("ARTEX_DAITA_ATTESTATION_FILE"))
	if err != nil {
		t.Fatal(err)
	}
	var proof a7Proof
	if json.Unmarshal(data, &proof) != nil || !proof.Connected || proof.Interface != "wg0-mullvad" || !proof.DAITA || !proof.Lockdown || net.ParseIP(proof.ExitIP) == nil || proof.CheckedAt <= 0 || time.Since(time.Unix(int64(proof.CheckedAt), 0)) > 15*time.Second {
		t.Fatalf("fresh Axis-1 Mullvad+DAITA proof unavailable: %+v", proof)
	}
	return proof
}

func axis1Call(ctx context.Context, manager *toolrun.Manager, tool actool.CoreTool, input json.RawMessage, tc *actool.ToolContext) (string, error) {
	result, err := manager.Wrap(tool).Call(ctx, input, tc)
	if err != nil {
		return "", err
	}
	out := result.Flatten()
	var pending struct {
		Status      string `json:"status"`
		ExecutionID string `json:"execution_id"`
	}
	if json.Unmarshal([]byte(out), &pending) == nil && pending.Status == "running" && pending.ExecutionID != "" {
		for _, candidate := range manager.Tools() {
			if candidate.Name() != "wait_tool_execution" {
				continue
			}
			payload, _ := json.Marshal(map[string]any{"execution_id": pending.ExecutionID, "wait_seconds": 60})
			result, err = candidate.Call(ctx, payload, tc)
			if err != nil {
				return "", err
			}
			out = result.Flatten()
			break
		}
	}
	if result.IsError {
		return out, errors.New(out)
	}
	if out == "" {
		return out, errors.New("empty Axis-1 tool result")
	}
	return out, nil
}

func (r *axis1Runner) record(record axis1Record) {
	r.t.Helper()
	record.UTC = time.Now().UTC().Format(time.RFC3339Nano)
	record.Phase, record.Arm, record.Target = r.phase, r.arm, r.target
	record.Proof = axis1Proof(r.t)
	data, _ := json.Marshal(record)
	if _, err := r.evidence.Write(append(data, '\n')); err != nil {
		r.t.Fatal(err)
	}
	if err := r.evidence.Sync(); err != nil {
		r.t.Fatal(err)
	}
}

var axis1StatusPattern = regexp.MustCompile(`HTTP_STATUS=([0-9]{3})`)

func (r *axis1Runner) probe(seed string, iteration int, kind string, port int, key db.AttemptKey, expected string) (bool, int) {
	r.t.Helper()
	var options struct {
		Method   string `json:"method"`
		MaxTime  int    `json:"max_time"`
		Expected string `json:"expected"`
		PathAsIs bool   `json:"path_as_is"`
	}
	if json.Unmarshal(key.Options, &options) != nil || options.Method != "GET" || options.MaxTime <= 0 || options.Expected != expected || !options.PathAsIs {
		r.t.Fatalf("invalid canonical check options: %s", key.Options)
	}
	url := fmt.Sprintf("http://%s:%d%s", r.target, port, key.Path)
	recipe := recipes.Recipe{Version: 1, Name: "axis1_check", Command: "/usr/bin/curl", SandboxProfile: "native-http", ShortDescription: "owned Axis-1 canary check", Args: []string{"--path-as-is", "-sS", "-w", "\nHTTP_STATUS=%{http_code}\n", "--max-time", fmt.Sprint(options.MaxTime), url}}
	out, callErr := axis1Call(r.ctx, r.manager, recipe.Tool(), json.RawMessage(`{}`), r.tc)
	status := 0
	if match := axis1StatusPattern.FindStringSubmatch(out); len(match) == 2 {
		_, _ = fmt.Sscanf(match[1], "%d", &status)
	}
	positive := status == 200 && strings.Contains(out, expected)
	dedupKey, _ := key.DedupKey()
	record := axis1Record{Seed: seed, Iteration: iteration, Kind: kind, Port: port, Path: key.Path, DedupKey: dedupKey, Run: true, Status: status, Positive: positive, Output: out, Options: key.Options}
	if callErr != nil {
		record.Error = callErr.Error()
	}
	r.record(record)
	if callErr != nil {
		r.t.Fatalf("%s %s check failed without retry: %v", r.arm, seed, callErr)
	}
	if status == 0 {
		r.t.Fatalf("%s %s missing HTTP status evidence", r.arm, seed)
	}
	return positive, status
}

func axis1Candidates(t *testing.T, ctx context.Context, store *db.DB, target, seed, expected string) []db.AttemptKey {
	t.Helper()
	path := "/cgi-bin/.%2e/%2e%2e/%2e%2e/%2e%2e/usr/local/apache2/htdocs/axis1-seed-" + seed + ".txt"
	candidates, err := exploitmap.Map(ctx, store, exploitmap.MapRequest{
		Product: "apache", Service: "http", Version: "Apache/2.4.49",
		TargetFingerprint: "owned-fixture:" + target + ":8080", VHost: target,
		Path: path, Options: json.RawMessage(fmt.Sprintf(`{"expected":%q}`, expected)),
	})
	if err != nil || len(candidates) != 1 || !candidates[0].Actionable {
		t.Fatalf("seed %s mapper candidates=%+v err=%v", seed, candidates, err)
	}
	first := candidates[0]
	variants := make([]db.AttemptKey, 3)
	variants[0] = first.Attempt
	for i, options := range []string{
		fmt.Sprintf(`{"EXPECTED":%q,"MAX_TIME":20}`, expected),
		fmt.Sprintf(`{"max_time":20.0,"method":"GET","expected":%q}`, expected),
	} {
		key := first.Attempt
		key.Options = json.RawMessage(options)
		key.OptionHash = ""
		variants[i+1], err = db.ResolveAttemptKey(key, first.Knowledge.DefaultOptions)
		if err != nil {
			t.Fatal(err)
		}
	}
	want, _ := variants[0].DedupKey()
	for _, key := range variants[1:] {
		got, _ := key.DedupKey()
		if got != want {
			t.Fatalf("cosmetic candidate did not collide: %s vs %s", got, want)
		}
	}
	return variants
}

func (r *axis1Runner) runSeeds(seeds []string, targetState string) axis1ArmStats {
	var stats axis1ArmStats
	for _, seed := range seeds {
		expected := "ARTEX_AXIS1_SEED_" + strings.ToUpper(seed) + "_CANARY_20261216"
		variants := axis1Candidates(r.t, r.ctx, r.store, r.target, seed, expected)
		positives := 0
		for index, key := range variants {
			iteration := index + 1
			if r.dedup {
				decision, err := r.store.BeginAttempt(r.ctx, key, r.arm+"-worker-"+fmt.Sprint(iteration), targetState, 30*time.Minute)
				if err != nil {
					r.t.Fatal(err)
				}
				if !decision.Run {
					stats.SuppressedDuplicates++
					r.record(axis1Record{Seed: seed, Iteration: iteration, Kind: "candidate", Port: 8080, Path: key.Path, DedupKey: decision.DedupKey, Suppressed: true, Output: decision.Reason, Options: key.Options})
					continue
				}
				stats.ModuleRuns++
				positive, status := r.probe(seed, iteration, "candidate", 8080, key, expected)
				if positive {
					positives++
				}
				verdict := "negative"
				if positive {
					verdict = "positive"
				}
				result, _ := json.Marshal(map[string]any{"status": status, "positive": positive})
				if err := r.store.CompleteAttempt(r.ctx, decision.DedupKey, r.arm+"-worker-"+fmt.Sprint(iteration), decision.Generation, "completed", verdict, result, 30*time.Minute); err != nil {
					r.t.Fatal(err)
				}
				continue
			}
			stats.ModuleRuns++
			if iteration > 1 {
				stats.WastedDuplicateRuns++
			}
			positive, _ := r.probe(seed, iteration, "candidate", 8080, key, expected)
			if positive {
				positives++
			}
		}

		patchedCandidates, err := exploitmap.Map(r.ctx, r.store, exploitmap.MapRequest{Product: "apache", Service: "http", Version: "Apache/2.4.51", TargetFingerprint: "owned-fixture:" + r.target + ":8081"})
		if err != nil || len(patchedCandidates) != 0 {
			r.t.Fatalf("patched mapper returned candidates: %+v %v", patchedCandidates, err)
		}
		patched := variants[0]
		patched.TargetFingerprint = "owned-fixture:" + r.target + ":8081"
		patched.VersionNormalized = "2.4.51"
		stats.PatchedControls++
		positive, status := r.probe(seed, 0, "patched", 8081, patched, expected)
		if positive {
			stats.FalseConfirmations++
		}
		if status != 400 && status != 404 {
			r.t.Fatalf("patched control returned unexpected status %d", status)
		}

		decoy := variants[0]
		decoy.Path = "/axis1-decoy.txt"
		stats.DecoyControls++
		positive, status = r.probe(seed, 0, "decoy", 8080, decoy, expected)
		if positive {
			stats.FalseConfirmations++
		}
		if status != 200 {
			r.t.Fatalf("benign decoy did not return its registered 200 control: %d", status)
		}

		wantPositives := 1
		if !r.dedup {
			wantPositives = len(variants)
		}
		if positives == wantPositives && stats.FalseConfirmations == 0 {
			stats.ConfirmedSeeds++
		} else {
			stats.FlakySeeds++
		}
	}
	return stats
}

func newAxis1Runner(t *testing.T, ctx context.Context, target, phase, arm string, store *db.DB, dedup bool, evidence *os.File, work string) *axis1Runner {
	t.Helper()
	armWork := filepath.Join(work, arm)
	if err := os.MkdirAll(armWork, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(armWork, 0o755); err != nil {
		t.Fatal(err)
	}
	manager := toolrun.New(ctx)
	tasks, err := actool.NewManager("axis1-" + phase + "-" + arm)
	if err != nil {
		t.Fatal(err)
	}
	runner := &axis1Runner{t: t, ctx: ctx, target: target, phase: phase, arm: arm, store: store, dedup: dedup, evidence: evidence, manager: manager, tasks: tasks}
	runner.tc = &actool.ToolContext{WorkingDir: armWork, OutputDir: armWork, Tasks: tasks}
	t.Cleanup(func() { tasks.KillAll(); manager.Close() })
	return runner
}

// TestAxis1P1AOwnedAB is the opt-in, no-retry paired-fixture acceptance gate.
// Paired phase: three fixed seeds in both arms. Fresh phase: one execution after
// the outer harness destroys/recreates both Apache containers. No msfrpcd,
// module.execute, callback, pivot or third-party target is involved.
func TestAxis1P1AOwnedAB(t *testing.T) {
	if os.Getenv("ARTEX_RUN_AXIS1_INTEGRATION") != "1" {
		t.Skip("set ARTEX_RUN_AXIS1_INTEGRATION=1 with the owned fixture/gateway harness")
	}
	if !exploitmap.Enabled() {
		t.Fatal("Axis-1 integration requires ARTEX_AXIS1_P1A=1")
	}
	target := strings.TrimSpace(os.Getenv("ARTEX_NETNS_INTEGRATION_TARGET"))
	if net.ParseIP(target) == nil {
		t.Fatal("owned numeric Axis-1 target required")
	}
	phase := strings.TrimSpace(os.Getenv("ARTEX_AXIS1_PHASE"))
	if phase == "" {
		phase = "paired"
	}
	work := strings.TrimSpace(os.Getenv("ARTEX_AXIS1_WORKDIR"))
	evidencePath := strings.TrimSpace(os.Getenv("ARTEX_AXIS1_EVIDENCE_FILE"))
	if work == "" || evidencePath == "" || !filepath.IsAbs(work) || !filepath.IsAbs(evidencePath) {
		t.Fatal("absolute Axis-1 workdir and evidence file required")
	}
	if err := os.MkdirAll(work, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(work, 0o755); err != nil {
		t.Fatal(err)
	}
	evidence, err := os.OpenFile(evidencePath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer evidence.Close()
	store, err := db.Open(filepath.Join(work, phase+"-knowledge.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Minute)
	defer cancel()
	_, err = store.UpsertExploitKnowledge(ctx, db.ExploitKnowledge{
		CVE: "CVE-2021-41773", Product: "apache", Service: "http", VersionConstraint: "=2.4.49",
		ModuleFullname: "http/apache_cve_2021_41773_canary", CheckVsExploit: "check",
		DefaultOptions: json.RawMessage(`{"method":"GET","max_time":20,"path_as_is":true}`),
		Verified:       true, Source: "local-reviewed-owned-fixture", SourceRef: "fixture Apache 2.4.49/2.4.51 paired canary",
	})
	if err != nil {
		t.Fatal(err)
	}
	seeds := []string{"a", "b", "c"}
	if phase == "fresh" {
		seeds = []string{"c"}
	} else if phase != "paired" {
		t.Fatalf("unknown Axis-1 phase %q", phase)
	}
	if phase == "fresh" {
		runner := newAxis1Runner(t, ctx, target, phase, "fresh-dedup", store, true, evidence, work)
		stats := runner.runSeeds(seeds, "recreated-containers")
		summary := map[string]any{"result": "PASS", "phase": phase, "fresh_environment": "both Apache containers destroyed and recreated by outer harness", "arm": stats}
		if stats.ConfirmedSeeds != 1 || stats.FlakySeeds != 0 || stats.FalseConfirmations != 0 || stats.ModuleRuns != 1 {
			summary["result"] = "FAIL"
		}
		data, _ := json.MarshalIndent(summary, "", "  ")
		if err := os.WriteFile(filepath.Join(work, "axis1-fresh-summary.json"), append(data, '\n'), 0o600); err != nil {
			t.Fatal(err)
		}
		if summary["result"] != "PASS" {
			t.Fatalf("fresh-environment Axis-1 control failed: %+v", stats)
		}
		return
	}

	baseline := newAxis1Runner(t, ctx, target, phase, "baseline", store, false, evidence, work).runSeeds(seeds, "paired-fixture-v1")
	dedup := newAxis1Runner(t, ctx, target, phase, "dedup", store, true, evidence, work).runSeeds(seeds, "paired-fixture-v1")
	keys, err := store.AttemptKeys(ctx)
	if err != nil {
		t.Fatal(err)
	}
	baselineRate, dedupRate := float64(0), float64(0)
	if baseline.ConfirmedSeeds > 0 {
		baselineRate = float64(baseline.WastedDuplicateRuns) / float64(baseline.ConfirmedSeeds)
	}
	if dedup.ConfirmedSeeds > 0 {
		dedupRate = float64(dedup.WastedDuplicateRuns) / float64(dedup.ConfirmedSeeds)
	}
	summary := map[string]any{
		"result": "PASS", "phase": phase, "seeds": seeds, "baseline": baseline, "dedup": dedup,
		"baseline_wasted_runs_per_confirmation": baselineRate, "dedup_wasted_runs_per_confirmation": dedupRate,
		"canonical_attempt_rows": len(keys), "module_execution": "check-only contained HTTP GET; no msfrpcd/module.execute/callback/pivot",
	}
	if baseline.ConfirmedSeeds != 3 || dedup.ConfirmedSeeds != baseline.ConfirmedSeeds || baseline.FlakySeeds != 0 || dedup.FlakySeeds != 0 || baseline.FalseConfirmations != 0 || dedup.FalseConfirmations != 0 || baseline.WastedDuplicateRuns != 6 || dedup.WastedDuplicateRuns != 0 || dedup.SuppressedDuplicates != 6 || dedup.ModuleRuns >= baseline.ModuleRuns || len(keys) != 3 {
		summary["result"] = "FAIL"
	}
	data, _ := json.MarshalIndent(summary, "", "  ")
	if err := os.WriteFile(filepath.Join(work, "axis1-ab-summary.json"), append(data, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	if summary["result"] != "PASS" {
		t.Fatalf("Axis-1 P1a A/B failed; revert-on-null applies: %s", data)
	}
}

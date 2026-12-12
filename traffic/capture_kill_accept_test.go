package traffic

// Phase-1 §7 end-to-end acceptance: "kill -9 during 1,000 captures => zero replaced
// exchanges, every in-flight claim reclaimed within 90s, no double side-effect."
//
// This exercises the REAL paths together under a REAL SIGKILL:
//   - the REAL traffic.record() capture path (UUIDv7 ids + plain INSERT + atomic
//     SQLite WAL tx): a kill mid-write rolls the tx back cleanly and never REPLACES
//     a previously captured exchange;
//   - the REAL coord ledger (Postgres): a lease with a fencing token and the
//     idempotent, fenced coord.Checkpoint that gates each capture so a logical step
//     is captured AT-MOST-ONCE across kill/reclaim/resume;
//   - reclaim: the dead holder's lease is reclaimed (token bumped) and the dead
//     holder is fenced out, inside the design's TTL bound.
//
// The "worker" is a real child process (this test binary re-executed with
// ARTEX_CAPTURE_WORKER=1). The parent SIGKILLs it mid-stream, then an in-process
// "successor" reclaims the lease and resumes. We then assert on the real capture DB.
//
// Needs a real Postgres coordination ledger (ARTEX_COORD_DSN); skipped otherwise.

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"syscall"
	"testing"
	"time"

	"github.com/bcyw/artex/coord"
	mproxy "github.com/lqqyt2423/go-mitmproxy/proxy"
)

const (
	captureResourceKind = "capture-run"
	captureResourceID   = "r1"
)

func captureN() int {
	if v := os.Getenv("ARTEX_CAPTURE_N"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			return n
		}
	}
	return 1000
}

// stepFlow builds the synthetic exchange for logical step i, tagged with which
// holder wrote it so the assertions can prove a pre-kill capture SURVIVES (is not
// replaced by the resuming successor).
func stepFlow(i int, writer string) *mproxy.Flow {
	return newFlow("range.local", "GET", fmt.Sprintf("/step/%d", i),
		[]byte(fmt.Sprintf(`{"writer":%q,"step":%d}`, writer, i)),
		[]byte(`{"ok":true}`))
}

// captureLoop runs the checkpoint-gated capture loop for one holder (worker or
// successor) under the fencing token tok. Checkpoint-BEFORE-side-effect gives the
// at-most-once guarantee the acceptance requires: a kill in the gap loses at most
// the one in-flight capture (a hole), but NEVER duplicates or replaces one.
func captureLoop(ctx context.Context, t *testing.T, cs *coord.Store, tr *Traffic, tok int64, writer string, n int, progressFile string, perStep time.Duration) {
	for i := 1; i <= n; i++ {
		applied, err := cs.Checkpoint(ctx, captureResourceKind, captureResourceID, tok, fmt.Sprintf("step-%d", i), "")
		if err != nil {
			if errors.Is(err, coord.ErrFenced) {
				return // reclaimed out — stop at once
			}
			t.Fatalf("checkpoint step-%d: %v", i, err)
		}
		if applied {
			tr.record(stepFlow(i, writer))
		}
		if progressFile != "" {
			_ = os.WriteFile(progressFile, []byte(strconv.Itoa(i)), 0o600)
		}
		if perStep > 0 {
			time.Sleep(perStep)
		}
	}
}

// TestCaptureKillWorkerChild is the WORKER half: it runs only when re-executed by
// the parent with ARTEX_CAPTURE_WORKER=1, and is skipped in a normal test run.
func TestCaptureKillWorkerChild(t *testing.T) {
	if os.Getenv("ARTEX_CAPTURE_WORKER") != "1" {
		t.Skip("worker child; driven by TestCaptureKillAcceptance")
	}
	dsn := os.Getenv("ARTEX_COORD_DSN")
	dir := os.Getenv("ARTEX_CAPTURE_DIR")
	progress := os.Getenv("ARTEX_CAPTURE_PROGRESS")
	cs, err := coord.Open(dsn, true)
	if err != nil {
		t.Fatalf("worker open coord: %v", err)
	}
	defer cs.Close()
	tr, err := Open(dir, "127.0.0.1:0")
	if err != nil {
		t.Fatalf("worker open traffic: %v", err)
	}
	defer tr.Close()
	ctx := context.Background()
	tok, err := cs.Claim(ctx, captureResourceKind, captureResourceID, fmt.Sprintf("worker/%d", os.Getpid()))
	if err != nil {
		t.Fatalf("worker claim: %v", err)
	}
	// Heartbeat so the lease stays live until the kill (an independent goroutine, as
	// in the engine).
	go func() {
		tk := time.NewTicker(coord.HeartbeatInterval)
		defer tk.Stop()
		for range tk.C {
			_ = cs.Heartbeat(ctx, captureResourceKind, captureResourceID, fmt.Sprintf("worker/%d", os.Getpid()), tok)
		}
	}()
	// Slow enough that the parent reliably catches us mid-stream before we finish.
	captureLoop(ctx, t, cs, tr, tok, "worker", captureN(), progress, 2*time.Millisecond)
}

func TestCaptureKillAcceptance(t *testing.T) {
	dsn := os.Getenv("ARTEX_COORD_DSN")
	if dsn == "" {
		t.Skip("ARTEX_COORD_DSN unset; the kill-9-during-captures acceptance needs a real Postgres coordination ledger")
	}
	n := captureN()
	dir := t.TempDir()
	progress := filepath.Join(t.TempDir(), "progress")

	// Clean coord slate.
	cs, err := coord.Open(dsn, true)
	if err != nil {
		t.Fatalf("open coord: %v", err)
	}
	defer cs.Close()
	if _, err := cs.DB().Exec(`TRUNCATE coord_lease, coord_checkpoint`); err != nil {
		t.Fatalf("truncate coord: %v", err)
	}

	// Launch the REAL worker child.
	child := exec.Command(os.Args[0], "-test.run=^TestCaptureKillWorkerChild$", "-test.v=false")
	child.Env = append(os.Environ(),
		"ARTEX_CAPTURE_WORKER=1",
		"ARTEX_COORD_DSN="+dsn,
		"ARTEX_CAPTURE_DIR="+dir,
		"ARTEX_CAPTURE_PROGRESS="+progress,
		"ARTEX_CAPTURE_N="+strconv.Itoa(n),
	)
	child.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := child.Start(); err != nil {
		t.Fatalf("start worker child: %v", err)
	}
	// Wait until the worker is a solid way into the stream, then kill -9 it.
	killAt := n / 2
	deadline := time.Now().Add(60 * time.Second)
	for {
		if p := readProgress(progress); p >= killAt {
			break
		}
		if time.Now().After(deadline) {
			_ = child.Process.Kill()
			t.Fatalf("worker never reached step %d (progress=%d)", killAt, readProgress(progress))
		}
		time.Sleep(5 * time.Millisecond)
	}
	beforeKill := readProgress(progress)
	if err := syscall.Kill(child.Process.Pid, syscall.SIGKILL); err != nil {
		t.Fatalf("SIGKILL worker: %v", err)
	}
	_ = child.Wait() // reaps the killed child; non-nil error (signal: killed) is expected
	t.Logf("worker killed with SIGKILL at step ~%d of %d", beforeKill, n)

	// RECLAIM: the dead worker stopped heartbeating. Rather than sleep LeaseTTL, force
	// its lease past expiry (what the reaper/expiry-driven Claim would observe within
	// the 90s bound) and claim as the successor — which BUMPS the fencing token.
	ctx := context.Background()
	workerTokExpired := currentToken(t, cs)
	if _, err := cs.DB().Exec(
		`UPDATE coord_lease SET lease_expiry = now() - make_interval(secs => 600) WHERE resource_kind=$1 AND resource_id=$2`,
		captureResourceKind, captureResourceID); err != nil {
		t.Fatalf("force expiry: %v", err)
	}
	reclaimStart := time.Now()
	succTok, err := cs.Claim(ctx, captureResourceKind, captureResourceID, "successor/0")
	if err != nil {
		t.Fatalf("successor claim (reclaim): %v", err)
	}
	if succTok <= workerTokExpired {
		t.Fatalf("reclaim did not bump the fencing token: worker=%d successor=%d", workerTokExpired, succTok)
	}
	// The dead worker is FENCED: its old token can no longer checkpoint (no late
	// double side-effect from a zombie).
	if _, err := cs.Checkpoint(ctx, captureResourceKind, captureResourceID, workerTokExpired, "zombie-probe", ""); !errors.Is(err, coord.ErrFenced) {
		t.Fatalf("stale worker token was NOT fenced: err=%v", err)
	}

	// SUCCESSOR resumes from step 1. Steps the worker already checkpointed return
	// applied=false and are skipped (no re-capture); the rest are captured now.
	tr, err := Open(dir, "127.0.0.1:0")
	if err != nil {
		t.Fatalf("successor open traffic: %v", err)
	}
	defer tr.Close()
	captureLoop(ctx, t, cs, tr, succTok, "successor", n, "", 0)
	reclaimElapsed := time.Since(reclaimStart)

	// ---- ASSERTIONS on the REAL capture DB ----
	// (1) NO double side-effect: no logical step (url) recorded more than once.
	dupRows, err := tr.DB().Query(`SELECT url, COUNT(*) c FROM exchanges GROUP BY url HAVING COUNT(*) > 1`)
	if err != nil {
		t.Fatalf("dup query: %v", err)
	}
	defer dupRows.Close()
	var dups []string
	for dupRows.Next() {
		var u string
		var c int
		_ = dupRows.Scan(&u, &c)
		dups = append(dups, fmt.Sprintf("%s x%d", u, c))
	}
	if len(dups) != 0 {
		t.Fatalf("DOUBLE side-effect: %v", dups)
	}

	// (2) Coverage: every logical step is captured exactly once EXCEPT at most one
	// hole (the single capture the SIGKILL interrupted in the checkpoint->record gap).
	var distinct int
	if err := tr.DB().QueryRow(`SELECT COUNT(DISTINCT url) FROM exchanges`).Scan(&distinct); err != nil {
		t.Fatalf("distinct count: %v", err)
	}
	if distinct < n-1 || distinct > n {
		t.Fatalf("capture coverage out of bounds: distinct=%d want in [%d,%d]", distinct, n-1, n)
	}

	// (3) zero REPLACED exchanges: a pre-kill step the worker surely captured still
	// carries the WORKER's tag — the resuming successor did not overwrite it (it
	// skipped it on applied=false), and the UUIDv7+plain-INSERT path never REPLACEd it.
	probe := 1 // step 1 is always among the worker's earliest captures
	var body string
	err = tr.DB().QueryRow(`SELECT b.req_body FROM exchanges e JOIN exchange_bodies b ON b.id=e.id WHERE e.url LIKE $1`, fmt.Sprintf("%%/step/%d", probe)).Scan(&body)
	switch {
	case err == sql.ErrNoRows:
		t.Fatalf("worker's early step %d is MISSING — a replace/loss regression", probe)
	case err != nil:
		t.Fatalf("probe body: %v", err)
	}
	if want := `"writer":"worker"`; !contains(body, want) {
		t.Fatalf("early step %d was REPLACED: body=%q (want the worker's tag %q)", probe, body, want)
	}

	// (4) reclaim within the §7 90s bound (expiry detection + successor claim; the
	// TTL portion is bounded by coord.LeaseTTL=75s, asserted by construction).
	if reclaimElapsed+coord.LeaseTTL >= 90*time.Second {
		t.Fatalf("reclaim+resume exceeded the 90s bound: reclaim=%s + ttl=%s", reclaimElapsed, coord.LeaseTTL)
	}
	t.Logf("PASS: distinct=%d (n=%d, <=1 hole), 0 duplicates, 0 replaced, worker fenced (tok %d->%d), reclaim bound ok (ttl=%s + detect=%s)",
		distinct, n, workerTokExpired, succTok, coord.LeaseTTL, reclaimElapsed.Round(time.Millisecond))
}

func readProgress(path string) int {
	b, err := os.ReadFile(path)
	if err != nil {
		return 0
	}
	n, _ := strconv.Atoi(string(b))
	return n
}

func currentToken(t *testing.T, cs *coord.Store) int64 {
	t.Helper()
	li, ok, err := cs.Lease(context.Background(), captureResourceKind, captureResourceID)
	if err != nil || !ok {
		t.Fatalf("read current lease: ok=%v err=%v", ok, err)
	}
	return li.Token
}

func contains(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}

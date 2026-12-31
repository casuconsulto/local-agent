package main

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// phase 3 exec gate tests (spec section 5). jobs run real local
// programs (python3 scripts in the allow root, sleep) on linux;
// nothing touches the Lenovo, a phone, or the network. the
// authenticator is generated keys (webauthn_test.go).

func pythonProgram(t *testing.T) string {
	t.Helper()
	p, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 not available")
	}
	canon, err := canonicalize(p)
	if err != nil {
		t.Fatal(err)
	}
	return canon
}

func sleepProgram(t *testing.T) string {
	t.Helper()
	p, err := exec.LookPath("sleep")
	if err != nil {
		t.Skip("sleep not available")
	}
	canon, err := canonicalize(p)
	if err != nil {
		t.Fatal(err)
	}
	return canon
}

func litArg(s string) execArg { return execArg{Literal: &s} }
func intPtr(n int64) *int64   { return &n }

// execRig builds a rig with a data subdir and a probe script that
// prints argv, cwd, and selected env, so job tests can prove slot
// filling, cwd, and env scrubbing from the log alone.
func execRig(t *testing.T) (*testRig, string) {
	t.Helper()
	rig := newTestRig(t)
	if err := os.MkdirAll(filepath.Join(rig.root, "data"), 0o755); err != nil {
		t.Fatal(err)
	}
	script := filepath.Join(rig.root, "probe.py")
	writeFile(t, script, "import os, sys\n"+
		"print('argv=' + repr(sys.argv[1:]))\n"+
		"print('cwd=' + os.getcwd())\n"+
		"print('marker=' + os.environ.get('EXEC_TEST_MARKER', '<absent>'))\n"+
		"print('secret=' + os.environ.get('EXEC_TEST_SECRET', '<absent>'))\n"+
		"print('stderr-line', file=sys.stderr)\n")
	return rig, script
}

func probeRequest(rig *testRig, script string) execRequest {
	return execRequest{
		Entries: []execEntry{{
			Program: pythonProgramPath,
			Args: []execArg{
				litArg(script),
				{Slot: "mode", Kind: "enum", Values: []string{"fast", "full"}},
				{Slot: "epochs", Kind: "int", Min: intPtr(1), Max: intPtr(100)},
				{Slot: "data", Kind: "path", Under: filepath.Join(rig.root, "data")},
			},
			Env: []string{"EXEC_TEST_MARKER"},
		}},
		Cwd: rig.root, MaxJobSeconds: 60, MaxConcurrent: 1,
		TTLSeconds: 1800, Reason: "probe job",
	}
}

// pythonProgramPath is resolved once per test binary run by
// TestMain-free lazy init in probeRequest callers via pythonProgram;
// tests set it through execRigPython.
var pythonProgramPath string

func issueExecLocal(t *testing.T, rig *testRig, req execRequest) *execGrant {
	t.Helper()
	g, err := rig.agent.caps.validateAndBuildExec(req, "oz-local-cli", rig.agent.cfg.NodeName, time.Now())
	if err != nil {
		t.Fatalf("validateAndBuildExec: %v", err)
	}
	if err := rig.agent.issueExecGrant(g, "oz-local-cli", nil); err != nil {
		t.Fatal(err)
	}
	return g
}

func startJob(t *testing.T, rig *testRig, args map[string]any) map[string]any {
	t.Helper()
	if args["confirm"] == nil {
		args["confirm"] = true
	}
	if args["reason"] == nil {
		args["reason"] = "test job"
	}
	result, _, err := rig.agent.callTool(context.Background(), "exec_start", args)
	if err != nil {
		t.Fatalf("exec_start %v: %v", args, err)
	}
	return result.(map[string]any)
}

func startJobErr(t *testing.T, rig *testRig, args map[string]any) error {
	t.Helper()
	if args["confirm"] == nil {
		args["confirm"] = true
	}
	if args["reason"] == nil {
		args["reason"] = "test job"
	}
	_, _, err := rig.agent.callTool(context.Background(), "exec_start", args)
	if err == nil {
		t.Fatalf("exec_start %v accepted, want refusal", args)
	}
	return err
}

func waitJob(t *testing.T, rig *testRig, jobID string, timeout time.Duration) map[string]any {
	t.Helper()
	job := rig.agent.lookupJob(jobID)
	if job == nil {
		t.Fatalf("no job %s", jobID)
	}
	select {
	case <-job.done:
	case <-time.After(timeout):
		t.Fatalf("job %s did not finish within %s (state %s)", jobID, timeout, rig.agent.jobView(job)["state"])
	}
	return rig.agent.jobView(job)
}

func jobOutput(t *testing.T, rig *testRig, jobID string) string {
	t.Helper()
	result, _, err := rig.agent.callTool(context.Background(), "exec_output", map[string]any{"job_id": jobID})
	if err != nil {
		t.Fatalf("exec_output: %v", err)
	}
	return result.(map[string]any)["content"].(string)
}

func TestExecCanonicalFixtures(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("testdata", "canonical-fixtures.json"))
	if err != nil {
		t.Fatal(err)
	}
	var fx struct {
		Exec []struct {
			Name              string    `json:"name"`
			PathNormalization string    `json:"path_normalization"`
			Exec              execGrant `json:"exec"`
			CanonicalBytes    string    `json:"canonical_bytes"`
			CanonicalSHA256   string    `json:"canonical_sha256"`
			NonceB64URL       string    `json:"nonce_b64url"`
			NodeID            string    `json:"node_id"`
			ChallengeB64URL   string    `json:"challenge_b64url"`
		} `json:"exec_vectors"`
	}
	if err := json.Unmarshal(data, &fx); err != nil {
		t.Fatal(err)
	}
	if len(fx.Exec) < 3 {
		t.Fatalf("exec fixture vectors = %d, want >= 3", len(fx.Exec))
	}
	for _, v := range fx.Exec {
		windows := v.PathNormalization == "windows"
		if got := string(v.Exec.canonicalBytesFor(windows)); got != v.CanonicalBytes {
			t.Fatalf("%s canonical bytes:\n got %s\nwant %s", v.Name, got, v.CanonicalBytes)
		}
		nonce, err := b64urlDecode(v.NonceB64URL)
		if err != nil {
			t.Fatal(err)
		}
		challenge := challengeFor(v.Exec.canonicalBytesFor(windows), nonce, v.NodeID)
		if got := b64urlEncode(challenge); got != v.ChallengeB64URL {
			t.Fatalf("%s challenge %s != %s", v.Name, got, v.ChallengeB64URL)
		}
	}
}

func TestExecCaps(t *testing.T) {
	rig, script := execRig(t)
	pythonProgramPath = pythonProgram(t)
	base := probeRequest(rig, script)
	cases := map[string]func(*execRequest){
		"no entries":        func(r *execRequest) { r.Entries = nil },
		"nine entries":      func(r *execRequest) { r.Entries = make([]execEntry, 9) },
		"relative program":  func(r *execRequest) { r.Entries[0].Program = "python3" },
		"missing program":   func(r *execRequest) { r.Entries[0].Program = filepath.Join(rig.root, "nope") },
		"directory program": func(r *execRequest) { r.Entries[0].Program = rig.root },
		"cwd outside roots": func(r *execRequest) { r.Cwd = rig.outside },
		"cwd missing":       func(r *execRequest) { r.Cwd = filepath.Join(rig.root, "nope") },
		"max job too long":  func(r *execRequest) { r.MaxJobSeconds = 14401 },
		"max job negative":  func(r *execRequest) { r.MaxJobSeconds = -5 },
		"concurrent 3":      func(r *execRequest) { r.MaxConcurrent = 3 },
		"ttl over max":      func(r *execRequest) { r.TTLSeconds = 99999 },
		"missing reason":    func(r *execRequest) { r.Reason = " " },
		"free string slot": func(r *execRequest) {
			r.Entries[0].Args[1] = execArg{Slot: "mode", Kind: "string"}
		},
		"enum no values": func(r *execRequest) {
			r.Entries[0].Args[1] = execArg{Slot: "mode", Kind: "enum"}
		},
		"enum dup values": func(r *execRequest) {
			r.Entries[0].Args[1].Values = []string{"fast", "fast"}
		},
		"int min over max": func(r *execRequest) {
			r.Entries[0].Args[2] = execArg{Slot: "epochs", Kind: "int", Min: intPtr(10), Max: intPtr(1)}
		},
		"int missing bound": func(r *execRequest) {
			r.Entries[0].Args[2] = execArg{Slot: "epochs", Kind: "int", Min: intPtr(1)}
		},
		"path under outside cwd": func(r *execRequest) {
			r.Entries[0].Args[3].Under = rig.outside
		},
		"path under relative": func(r *execRequest) {
			r.Entries[0].Args[3].Under = "data"
		},
		"dup slot": func(r *execRequest) {
			r.Entries[0].Args[2].Slot = "mode"
		},
		"bad env name":  func(r *execRequest) { r.Entries[0].Env = []string{"NOT A NAME"} },
		"dup env name":  func(r *execRequest) { r.Entries[0].Env = []string{"FOO", "foo"} },
		"literal u2028": func(r *execRequest) { r.Entries[0].Args[0] = litArg("bad\u2028arg") },
	}
	for name, mutate := range cases {
		req := base
		req.Entries = []execEntry{{
			Program: base.Entries[0].Program,
			Args:    append([]execArg{}, base.Entries[0].Args...),
			Env:     append([]string{}, base.Entries[0].Env...),
		}}
		mutate(&req)
		if _, err := rig.agent.caps.validateAndBuildExec(req, "oz-local-cli", "test-node", time.Now()); err == nil {
			t.Fatalf("%s: exec request accepted", name)
		}
	}
	// shell interpreters refuse by basename, including via symlink
	// and script extensions.
	for _, name := range []string{"bash", "sh", "dash", "zsh", "fish", "cmd.exe", "powershell.exe", "pwsh", "wsl.exe", "rundll32.exe", "run.bat", "x.ps1"} {
		p := filepath.Join(rig.root, name)
		writeFile(t, p, "echo hi\n")
		req := base
		req.Entries = []execEntry{{Program: p}}
		if _, err := rig.agent.caps.validateAndBuildExec(req, "oz-local-cli", "test-node", time.Now()); err == nil {
			t.Fatalf("shell program %s accepted", name)
		}
	}
	if bash, err := exec.LookPath("bash"); err == nil {
		link := filepath.Join(rig.root, "totally-python")
		if err := os.Symlink(bash, link); err == nil {
			req := base
			req.Entries = []execEntry{{Program: link}}
			if _, err := rig.agent.caps.validateAndBuildExec(req, "oz-local-cli", "test-node", time.Now()); err == nil {
				t.Fatal("symlink to bash accepted as program")
			}
		}
	}
	// a symlink NAMED sh pointing at an allowed program refuses by
	// its proposed name too (both-names check, slice 3 proof find:
	// /bin/sh -> dash originally slipped the basename list).
	if link := filepath.Join(rig.root, "sh"); os.Symlink(base.Entries[0].Program, link) == nil {
		req := base
		req.Entries = []execEntry{{Program: link}}
		if _, err := rig.agent.caps.validateAndBuildExec(req, "oz-local-cli", "test-node", time.Now()); err == nil {
			t.Fatal("symlink named sh accepted as program")
		}
	}
	// interpreter as named entry is allowed (python is the probe).
	if _, err := rig.agent.caps.validateAndBuildExec(base, "oz-local-cli", "test-node", time.Now()); err != nil {
		t.Fatalf("valid probe request refused: %v", err)
	}
}

func TestExecJobLifecycle(t *testing.T) {
	rig, script := execRig(t)
	pythonProgramPath = pythonProgram(t)
	t.Setenv("EXEC_TEST_MARKER", "marker-yes")
	t.Setenv("EXEC_TEST_SECRET", "should-not-leak")

	// R mode: 15 tools, exec_propose + ssh_propose present, job tools absent and refusing.
	names := rig.toolNames(t)
	if len(names) != 15 || !names["exec_propose"] || names["exec_start"] || names["exec_status"] {
		t.Fatalf("R tool list: %v", names)
	}
	if _, _, err := rig.agent.callTool(context.Background(), "exec_start", map[string]any{
		"entry_index": float64(0), "confirm": true, "reason": "x",
	}); err == nil {
		t.Fatal("exec_start accepted in R mode")
	}

	grant := issueExecLocal(t, rig, probeRequest(rig, script))
	names = rig.toolNames(t)
	if len(names) != 19 || !names["exec_start"] || !names["exec_status"] || !names["exec_output"] || !names["exec_kill"] {
		t.Fatalf("tool list under exec grant: %v", names)
	}
	if names["file_delete"] || names["file_write"] {
		t.Fatalf("exec grant exposed file write tools: %v", names)
	}

	dataFile := filepath.Join(rig.root, "data", "in.txt")
	writeFile(t, dataFile, "x")
	started := startJob(t, rig, map[string]any{
		"entry_index": float64(0),
		"slots":       map[string]any{"mode": "fast", "epochs": float64(3), "data": dataFile},
	})
	jobID := started["job_id"].(string)
	view := waitJob(t, rig, jobID, 15*time.Second)
	if view["state"] != "exited" || view["exit_code"] != 0 {
		t.Fatalf("job view: %v", view)
	}
	out := jobOutput(t, rig, jobID)
	for _, want := range []string{"'fast'", "'3'", "marker=marker-yes", "secret=<absent>", "stderr-line"} {
		if !strings.Contains(out, want) {
			t.Fatalf("job output missing %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "should-not-leak") {
		t.Fatalf("unnamed env leaked into job:\n%s", out)
	}
	canonRoot, _ := canonicalize(rig.root)
	if !strings.Contains(out, "cwd="+canonRoot) {
		t.Fatalf("job cwd wrong:\n%s", out)
	}
	// audit: start with full argv + hash, exit with code.
	entries := auditEvents(t, rig)
	var sawStart, sawExit bool
	for _, e := range entries {
		if e.Event == "exec_job_started" && e.Args["job_id"] == jobID {
			sawStart = true
			argv, _ := e.Args["argv"].([]any)
			if len(argv) != 5 || e.Args["argv_hash"] == "" || e.Args["cwd"] == "" {
				t.Fatalf("start audit args: %v", e.Args)
			}
		}
		if e.Event == "exec_job_exited" && e.Args["job_id"] == jobID {
			sawExit = true
			if e.Args["exit_code"] != float64(0) {
				t.Fatalf("exit audit args: %v", e.Args)
			}
		}
	}
	if !sawStart || !sawExit {
		t.Fatalf("audit missing start/exit: start=%v exit=%v", sawStart, sawExit)
	}
	_ = grant
}

func TestExecStartRefusals(t *testing.T) {
	rig, script := execRig(t)
	pythonProgramPath = pythonProgram(t)
	issueExecLocal(t, rig, probeRequest(rig, script))
	dataFile := filepath.Join(rig.root, "data", "in.txt")
	writeFile(t, dataFile, "x")
	good := map[string]any{"mode": "fast", "epochs": float64(3), "data": dataFile}
	cases := map[string]map[string]any{
		"entry out of range": {"entry_index": float64(1), "slots": good},
		"enum not allowed":   {"entry_index": float64(0), "slots": map[string]any{"mode": "slow", "epochs": float64(3), "data": dataFile}},
		"int over max":       {"entry_index": float64(0), "slots": map[string]any{"mode": "fast", "epochs": float64(101), "data": dataFile}},
		"int not integer":    {"entry_index": float64(0), "slots": map[string]any{"mode": "fast", "epochs": 1.5, "data": dataFile}},
		"path escapes under": {"entry_index": float64(0), "slots": map[string]any{"mode": "fast", "epochs": float64(3), "data": filepath.Join(rig.root, "probe.py")}},
		"path relative":      {"entry_index": float64(0), "slots": map[string]any{"mode": "fast", "epochs": float64(3), "data": "data/in.txt"}},
		"missing slot":       {"entry_index": float64(0), "slots": map[string]any{"mode": "fast"}},
		"extra slot": {"entry_index": float64(0), "slots": map[string]any{
			"mode": "fast", "epochs": float64(3), "data": dataFile, "shell": "rm -rf /"}},
		"no confirm":  {"entry_index": float64(0), "slots": good, "confirm": false},
		"wrong grant": {"entry_index": float64(0), "slots": good, "grant_id": "exec-nope"},
	}
	for name, args := range cases {
		if err := startJobErr(t, rig, args); err == nil {
			t.Fatalf("%s accepted", name)
		}
	}
	if rig.agent.exec.runningJobs() != 0 {
		t.Fatal("refused starts left running jobs")
	}
	if !hasAuditEvent(auditEvents(t, rig), "exec_job_refused") {
		t.Fatal("start refusals not audited")
	}
}

func TestExecConcurrencyTimeoutKillOutputCap(t *testing.T) {
	rig, _ := execRig(t)
	rig.agent.execLogCapOverride = 4096
	sleep := sleepProgram(t)
	chatty := filepath.Join(rig.root, "chatty.py")
	writeFile(t, chatty, "import sys\nsys.stdout.write('x' * 200000)\nsys.stdout.flush()\n")
	req := execRequest{
		Entries: []execEntry{
			{Program: sleep, Args: []execArg{litArg("30")}},
			{Program: pythonProgram(t), Args: []execArg{litArg(chatty)}},
		},
		Cwd: rig.root, MaxJobSeconds: 2, MaxConcurrent: 1, TTLSeconds: 1800,
		Reason: "concurrency/timeout/cap",
	}
	issueExecLocal(t, rig, req)

	// concurrency: second start refuses while one runs.
	first := startJob(t, rig, map[string]any{"entry_index": float64(0)})
	startJobErr(t, rig, map[string]any{"entry_index": float64(1)})

	// timeout at max_job_seconds kills the tree.
	view := waitJob(t, rig, first["job_id"].(string), 15*time.Second)
	if view["state"] != "timeout" || view["kill_reason"] != "timeout" {
		t.Fatalf("timeout view: %v", view)
	}
	if !hasAuditEvent(auditEvents(t, rig), "exec_job_timeout") {
		t.Fatal("timeout not audited")
	}

	// output cap: log truncated at cap, marker present, discard counted.
	second := startJob(t, rig, map[string]any{"entry_index": float64(1)})
	view = waitJob(t, rig, second["job_id"].(string), 15*time.Second)
	if view["state"] != "exited" || view["log_truncated"] != true {
		t.Fatalf("chatty view: %v", view)
	}
	if view["log_bytes"].(int64) > 4096 || view["discarded_bytes"].(int64) == 0 {
		t.Fatalf("chatty log accounting: %v", view)
	}
	out := jobOutput(t, rig, second["job_id"].(string))
	if !strings.Contains(out, "output truncated") {
		t.Fatalf("truncation marker missing from tail:\n%s", out[len(out)/2:])
	}
	// offset paging: first page then next_offset.
	result, _, err := rig.agent.callTool(context.Background(), "exec_output", map[string]any{
		"job_id": second["job_id"], "offset": float64(0), "max_bytes": float64(100),
	})
	if err != nil {
		t.Fatal(err)
	}
	page := result.(map[string]any)
	if page["bytes_returned"] != 100 || page["next_offset"] != int64(100) || page["eof"] != false {
		t.Fatalf("output page: %v", page)
	}
}

func TestExecKillAndRevoke(t *testing.T) {
	rig, _ := execRig(t)
	sleep := sleepProgram(t)
	req := execRequest{
		Entries: []execEntry{{Program: sleep, Args: []execArg{litArg("30")}}},
		Cwd:     rig.root, MaxJobSeconds: 120, MaxConcurrent: 2, TTLSeconds: 1800,
		Reason: "kill/revoke",
	}
	grant := issueExecLocal(t, rig, req)

	// exec_kill stops a running job.
	j1 := startJob(t, rig, map[string]any{"entry_index": float64(0)})
	if _, _, err := rig.agent.callTool(context.Background(), "exec_kill", map[string]any{
		"job_id": j1["job_id"], "confirm": true, "reason": "test kill",
	}); err != nil {
		t.Fatal(err)
	}
	if view := waitJob(t, rig, j1["job_id"].(string), 15*time.Second); view["state"] != "killed" {
		t.Fatalf("killed view: %v", view)
	}

	// local revoke of the exec grant kills its running jobs.
	j2 := startJob(t, rig, map[string]any{"entry_index": float64(0)})
	admin := &adminServer{agent: rig.agent}
	resp := admin.dispatch(adminRequest{Op: "revoke", ID: grant.ID})
	if !resp.OK {
		t.Fatalf("revoke exec grant: %+v", resp)
	}
	if view := waitJob(t, rig, j2["job_id"].(string), 15*time.Second); view["state"] != "killed" || view["kill_reason"] != "revoke" {
		t.Fatalf("revoke-killed view: %v", view)
	}
	if names := rig.toolNames(t); len(names) != 15 || names["exec_start"] {
		t.Fatalf("tools after revoke: %v", names)
	}

	// local revoke-all likewise.
	grant2 := issueExecLocal(t, rig, req)
	j3 := startJob(t, rig, map[string]any{"entry_index": float64(0)})
	resp = admin.dispatch(adminRequest{Op: "revoke_all"})
	if !resp.OK || len(resp.Revoked) != 1 || resp.Revoked[0] != grant2.ID {
		t.Fatalf("revoke_all: %+v", resp)
	}
	if view := waitJob(t, rig, j3["job_id"].(string), 15*time.Second); view["state"] != "killed" {
		t.Fatalf("revoke-all-killed view: %v", view)
	}
}

func TestExecGrantExpiryJobSurvives(t *testing.T) {
	rig, _ := execRig(t)
	sleep := sleepProgram(t)
	req := execRequest{
		Entries: []execEntry{{Program: sleep, Args: []execArg{litArg("30")}}},
		Cwd:     rig.root, MaxJobSeconds: 120, MaxConcurrent: 1, TTLSeconds: 60,
		Reason: "expiry survival",
	}
	grant := issueExecLocal(t, rig, req)
	j := startJob(t, rig, map[string]any{"entry_index": float64(0)})

	// expire the grant under the running job.
	rig.agent.exec.mu.Lock()
	rig.agent.exec.grants[grant.ID].ExpiresAt = time.Now().Add(-time.Minute)
	rig.agent.exec.mu.Unlock()

	// start vanishes, status/output/kill remain while job runs.
	names := rig.toolNames(t)
	if names["exec_start"] || !names["exec_status"] || !names["exec_output"] || !names["exec_kill"] {
		t.Fatalf("tools past grant expiry with running job: %v", names)
	}
	if _, _, err := rig.agent.callTool(context.Background(), "exec_start", map[string]any{
		"entry_index": float64(0), "confirm": true, "reason": "x",
	}); err == nil {
		t.Fatal("exec_start accepted past grant expiry")
	}
	if _, _, err := rig.agent.callTool(context.Background(), "exec_status", map[string]any{
		"job_id": j["job_id"],
	}); err != nil {
		t.Fatalf("exec_status past expiry: %v", err)
	}
	// kill still works past expiry; afterwards observe tools vanish.
	if _, _, err := rig.agent.callTool(context.Background(), "exec_kill", map[string]any{
		"job_id": j["job_id"], "confirm": true, "reason": "done",
	}); err != nil {
		t.Fatal(err)
	}
	waitJob(t, rig, j["job_id"].(string), 15*time.Second)
	if names := rig.toolNames(t); len(names) != 15 || names["exec_status"] {
		t.Fatalf("tools after job ended past expiry: %v", names)
	}
}

func execMessage(t *testing.T, rig *testRig, auth *testAuthenticator, signed *execGrant) signedMessage {
	t.Helper()
	var p *pendingProposal
	for _, q := range rig.agent.approve.signables {
		if q.kind == "exec" && q.exec.ID == signed.ID {
			p = q
		}
	}
	if p == nil {
		p = rig.agent.approve.firstSignable()
	}
	if p == nil {
		t.Fatal("execMessage with no pending proposal")
	}
	challenge := challengeFor(signed.canonicalBytes(), p.nonce, rig.agent.cfg.NodeName)
	a := auth.assertion(t, challenge)
	return signedMessage{Kind: "approval", RequestID: p.requestID, Exec: signed, Assertion: &a}
}

func cloneExecGrant(g *execGrant) *execGrant {
	c := *g
	c.Entries = append([]execEntry{}, g.Entries...)
	return &c
}

func TestExecProposalSignedApproval(t *testing.T) {
	rig, script := execRig(t)
	pythonProgramPath = pythonProgram(t)
	auth := newTestAuthenticator(t, -7)
	enrollKey(t, rig, auth, "phone")

	view, err := rig.agent.proposeExec(probeRequest(rig, script))
	if err != nil {
		t.Fatal(err)
	}
	if view["kind"] != "exec" || view["status"] != "pending" || view["exec"] == nil ||
		view["proposal"] == nil || view["canonical_bytes"] == "" || view["challenge_b64url"] == "" {
		t.Fatalf("exec proposal view: %v", view)
	}
	// proposal alone exposes no job tools; rig pins
	// max_signable=1, so other kinds queue fifo without a
	// nonce (phase 3.6; multisignable tests raise the bound).
	if names := rig.toolNames(t); len(names) != 15 || names["exec_start"] {
		t.Fatalf("proposal exposed tools: %v", names)
	}
	resetProposalRate(rig)
	queuedGrant, err := rig.agent.proposeGrant(grantRequest{Verbs: []string{"D"}, Paths: []string{rig.root}, Reason: "x"})
	if err != nil {
		t.Fatalf("grant proposal while exec signable: %v", err)
	}
	if queuedGrant["status"] != "queued" || queuedGrant["nonce_b64url"] != nil {
		t.Fatalf("queued grant view: %v", queuedGrant)
	}
	resetProposalRate(rig)
	rig.agent.currentVersion = testCurrentVersion
	queuedUpdate, err := rig.agent.proposeUpdate(validUpdateRequest())
	if err != nil {
		t.Fatalf("update proposal while exec signable: %v", err)
	}
	if queuedUpdate["status"] != "queued" || queuedUpdate["position"] != 2 {
		t.Fatalf("queued update view: %v", queuedUpdate)
	}
	for _, queued := range []map[string]any{queuedGrant, queuedUpdate} {
		if _, err := rig.agent.cancelQueuedProposal(queued["request_id"].(string), "test cleanup"); err != nil {
			t.Fatal(err)
		}
	}
	pending := rig.agent.approve.firstSignable()
	signed := cloneExecGrant(pending.exec)
	msg := execMessage(t, rig, auth, signed)
	result, err := rig.agent.processSignedMessage(msg, "relay")
	if err != nil {
		t.Fatalf("signed exec approval: %v", err)
	}
	if result["status"] != "approved" || result["kind"] != "exec" || result["grant_id"] != signed.ID {
		t.Fatalf("approval result: %v", result)
	}
	if names := rig.toolNames(t); !names["exec_start"] {
		t.Fatalf("exec_start not exposed after approval: %v", names)
	}
	if st := rig.agent.proposalStatus(view["request_id"].(string)); st["status"] != "approved" || st["kind"] != "exec" {
		t.Fatalf("status after approval: %v", st)
	}
	// replay: same signed message again refuses (nonce burned).
	if _, err := rig.agent.processSignedMessage(msg, "relay"); err == nil {
		t.Fatal("replayed exec approval accepted")
	}
}

func TestExecKindConfusionAndDenial(t *testing.T) {
	rig, script := execRig(t)
	pythonProgramPath = pythonProgram(t)
	auth := newTestAuthenticator(t, -7)
	enrollKey(t, rig, auth, "phone")

	// exec approval answering a grant proposal refuses, issues nothing.
	propose(t, rig, grantRequest{Verbs: []string{"D"}, Paths: []string{rig.root}})
	fakeExec, err := rig.agent.caps.validateAndBuildExec(probeRequest(rig, script), "oz-phone-passkey", rig.agent.cfg.NodeName, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rig.agent.processSignedMessage(execMessage(t, rig, auth, fakeExec), "relay"); err == nil {
		t.Fatal("exec approval answered grant proposal")
	}
	if grants, _ := rig.agent.exec.list(); len(grants) != 0 {
		t.Fatal("kind confusion issued an exec grant")
	}
	resetProposalRate(rig)

	// grant approval answering an exec proposal refuses.
	if _, err := rig.agent.proposeExec(probeRequest(rig, script)); err != nil {
		t.Fatal(err)
	}
	fakeGrant, err := rig.agent.caps.validateAndBuild(
		grantRequest{Verbs: []string{"D"}, Paths: []string{rig.root}, Reason: "x"},
		"oz-phone-passkey", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rig.agent.processSignedMessage(approvalMessage(t, rig, auth, fakeGrant), "relay"); err == nil {
		t.Fatal("grant approval answered exec proposal")
	}
	resetProposalRate(rig)

	// update approval answering an exec proposal refuses.
	if _, err := rig.agent.proposeExec(probeRequest(rig, script)); err != nil {
		t.Fatal(err)
	}
	upd := &updateProposal{Action: "update", Version: "9.9.9"}
	if _, err := rig.agent.processSignedMessage(updateMessage(t, rig, auth, upd), "relay"); err == nil {
		t.Fatal("update approval answered exec proposal")
	}
	resetProposalRate(rig)

	// exec approval answering an update proposal refuses.
	rig.agent.currentVersion = testCurrentVersion
	proposeUpdateOK(t, rig, validUpdateRequest())
	if _, err := rig.agent.processSignedMessage(execMessage(t, rig, auth, fakeExec), "relay"); err == nil {
		t.Fatal("exec approval answered update proposal")
	}
	resetProposalRate(rig)

	// denial answers an exec proposal and starts the cooldown.
	view, err := rig.agent.proposeExec(probeRequest(rig, script))
	if err != nil {
		t.Fatal(err)
	}
	result, err := rig.agent.processSignedMessage(denialMessage(t, rig, auth, "not tonight"), "relay")
	if err != nil {
		t.Fatalf("exec denial: %v", err)
	}
	if result["status"] != "denied" || result["kind"] != "exec" {
		t.Fatalf("denial result: %v", result)
	}
	if st := rig.agent.proposalStatus(view["request_id"].(string)); st["status"] != "denied" || st["denial_text"] != "not tonight" {
		t.Fatalf("status after denial: %v", st)
	}
	if _, err := rig.agent.proposeExec(probeRequest(rig, script)); err == nil {
		t.Fatal("proposal accepted during denial cooldown")
	}
}

func TestExecSignedScopeEditedRefuses(t *testing.T) {
	rig, script := execRig(t)
	pythonProgramPath = pythonProgram(t)
	auth := newTestAuthenticator(t, -7)
	enrollKey(t, rig, auth, "phone")
	if _, err := rig.agent.proposeExec(probeRequest(rig, script)); err != nil {
		t.Fatal(err)
	}
	// widen max_job_seconds after proposal: signature is over the
	// edited bytes, but the pending comparison refuses it.
	signed := cloneExecGrant(rig.agent.approve.firstSignable().exec)
	signed.MaxJobSeconds = 14400
	if _, err := rig.agent.processSignedMessage(execMessage(t, rig, auth, signed), "relay"); err == nil {
		t.Fatal("edited exec scope accepted")
	}
	if grants, _ := rig.agent.exec.list(); len(grants) != 0 {
		t.Fatal("edited scope issued a grant")
	}
}

func TestExecLocalIssueAdminAndSignedRevokeAll(t *testing.T) {
	rig, script := execRig(t)
	pythonProgramPath = pythonProgram(t)
	auth := newTestAuthenticator(t, -7)
	enrollKey(t, rig, auth, "phone")

	// local cli issuance through the admin channel.
	admin := &adminServer{agent: rig.agent}
	req := probeRequest(rig, script)
	resp := admin.dispatch(adminRequest{Op: "issue_exec", Exec: &req})
	if !resp.OK || resp.ExecGrant == nil {
		t.Fatalf("issue_exec: %+v", resp)
	}
	resp = admin.dispatch(adminRequest{Op: "list"})
	if len(resp.ExecGrants) != 1 {
		t.Fatalf("list exec grants: %+v", resp)
	}
	// shell program through admin refuses.
	bad := probeRequest(rig, script)
	bad.Entries[0].Program = filepath.Join(rig.root, "bash")
	writeFile(t, bad.Entries[0].Program, "echo hi\n")
	if resp := admin.dispatch(adminRequest{Op: "issue_exec", Exec: &bad}); resp.OK {
		t.Fatal("admin issued shell exec grant")
	}

	// signed revoke-all kills the running job and revokes the grant.
	sleepReq := execRequest{
		Entries: []execEntry{{Program: sleepProgram(t), Args: []execArg{litArg("30")}}},
		Cwd:     rig.root, MaxJobSeconds: 120, MaxConcurrent: 1, TTLSeconds: 1800,
		Reason: "signed revoke target",
	}
	grant := issueExecLocal(t, rig, sleepReq)
	j := startJob(t, rig, map[string]any{"entry_index": float64(0), "grant_id": grant.ID})
	nonce, _ := randomBytes(16)
	issuedAt := time.Now().UTC().Truncate(time.Second)
	challenge := challengeFor(revokeCanonicalBytes(rig.agent.cfg.NodeName, issuedAt), nonce, rig.agent.cfg.NodeName)
	a := auth.assertion(t, challenge)
	result, err := rig.agent.processSignedMessage(signedMessage{
		Kind: "revoke_all", NodeID: rig.agent.cfg.NodeName,
		IssuedAt: issuedAt.Format(time.RFC3339), Nonce: b64urlEncode(nonce),
		Assertion: &a,
	}, "relay")
	if err != nil {
		t.Fatalf("signed revoke-all: %v", err)
	}
	if result["status"] != "revoked_all" {
		t.Fatalf("revoke result: %v", result)
	}
	if view := waitJob(t, rig, j["job_id"].(string), 15*time.Second); view["state"] != "killed" {
		t.Fatalf("signed-revoke-killed view: %v", view)
	}
	if grants, _ := rig.agent.exec.list(); len(grants) != 0 {
		t.Fatal("exec grants survived signed revoke-all")
	}
}

func TestExecProposeToolSurface(t *testing.T) {
	rig, script := execRig(t)
	pythonProgramPath = pythonProgram(t)
	result := rig.callTool(t, "exec_propose", map[string]any{
		"entries": []any{map[string]any{
			"program": pythonProgramPath,
			"args":    []any{script, map[string]any{"slot": "mode", "kind": "enum", "values": []any{"fast", "full"}}},
			"env":     []any{},
		}},
		"cwd": rig.root, "max_job_seconds": float64(600), "reason": "tool surface",
	})
	if result["isError"] == true {
		t.Fatalf("exec_propose refused: %v", result)
	}
	structured := result["structuredContent"].(map[string]any)
	if structured["kind"] != "exec" || structured["status"] != "pending" {
		t.Fatalf("exec_propose structured: %v", structured)
	}
	// unknown slot field refuses at parse.
	clearPending(rig)
	result = rig.callTool(t, "exec_propose", map[string]any{
		"entries": []any{map[string]any{
			"program": pythonProgramPath,
			"args":    []any{map[string]any{"slot": "x", "kind": "enum", "values": []any{"a"}, "shell": true}},
			"env":     []any{},
		}},
		"cwd": rig.root, "reason": "smuggle",
	})
	if result["isError"] != true {
		t.Fatalf("exec_propose with unknown slot field accepted: %v", result)
	}
}

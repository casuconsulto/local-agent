package main

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

// phase 3 exec job model (spec section 5): exec_start returns a job
// id immediately; stdout+stderr merge to a capped log file in the
// agent data dir; exec_output tail-reads it with offset paging;
// exec_status reports state; exec_kill kills the process tree.
// stdin is closed (null device). the environment is scrubbed to a
// small built-in set plus the entry's named inherited variables —
// caller-supplied env values do not exist in v1.
//
// exposure: exec_start only under a live exec grant. a job
// authorized at start survives grant expiry and runs to its
// max_job_seconds cap; status/output/kill remain exposed while any
// job is still running, so oz and tacitus can always see and stop
// what is running. signed revoke-all and local revoke kill jobs.
//
// audit: start (full argv, argv hash, cwd, entry, env names), exit
// (code, duration), kill, timeout, and every refusal. argv in full,
// no exceptions — the argv is the scope oz approved plus slot values
// inside the signed template.

const (
	execLogCapBytes    = 64 << 20 // 64MiB per job log, then discard
	execOutputMaxBytes = 64 << 10 // 64KiB per exec_output call
	execJobsRetained   = 128      // finished jobs kept in memory
)

var execLogTruncationMarker = []byte("\n[local-agent: output truncated at log cap; further output discarded]\n")

// execJob is one running or finished job. fields are guarded by
// execStore.mu, except the log writer's counters (its own mutex,
// read back through snapshot) and done/cmd/tree after start.
type execJob struct {
	id         string
	grantID    string
	entryIndex int
	program    string
	argv       []string // full argv including program
	cwd        string
	envNames   []string
	reason     string
	pid        int
	state      string // running | exited | killed | timeout | failed
	exitCode   *int
	signal     string
	killReason string // exec_kill | timeout | revoke | revoke_all
	startedAt  time.Time
	endedAt    time.Time
	logPath    string
	writer     *cappedLogWriter
	cmd        *exec.Cmd
	tree       *execTree
	done       chan struct{}
	timer      *time.Timer
}

// cappedLogWriter merges stdout+stderr into the job log file up to
// the cap; beyond it, output is discarded, counted, and a truncation
// marker is recorded in the log (inside the cap). the job is never
// killed for being chatty, and Write never blocks the child on a
// full pipe: discarded bytes are still consumed.
type cappedLogWriter struct {
	mu        sync.Mutex
	file      *os.File
	cap       int64
	written   int64
	discarded int64
	truncated bool
}

func (w *cappedLogWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.file == nil {
		w.discarded += int64(len(p))
		return len(p), nil
	}
	// reserve room for the marker so the file never exceeds the cap.
	dataCap := w.cap - int64(len(execLogTruncationMarker))
	if dataCap < 0 {
		dataCap = 0
	}
	if w.written >= dataCap {
		if !w.truncated {
			w.truncated = true
			if _, err := w.file.Write(execLogTruncationMarker); err == nil {
				w.written += int64(len(execLogTruncationMarker))
			}
		}
		w.discarded += int64(len(p))
		return len(p), nil
	}
	keep := p
	if room := dataCap - w.written; int64(len(keep)) > room {
		keep = keep[:room]
	}
	if len(keep) > 0 {
		n, err := w.file.Write(keep)
		w.written += int64(n)
		if err != nil {
			// a dead log file must not wedge the child on a pipe;
			// count the rest discarded and keep draining.
			w.discarded += int64(len(p) - n)
			return len(p), nil
		}
	}
	if len(keep) < len(p) {
		w.discarded += int64(len(p) - len(keep))
		if !w.truncated {
			w.truncated = true
			if _, err := w.file.Write(execLogTruncationMarker); err == nil {
				w.written += int64(len(execLogTruncationMarker))
			}
		}
	}
	return len(p), nil
}

func (w *cappedLogWriter) snapshot() (written, discarded int64, truncated bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.written, w.discarded, w.truncated
}

func (w *cappedLogWriter) close() {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.file != nil {
		w.file.Close()
		w.file = nil
	}
}

// runningJobs counts jobs still running (exposure + health).
func (s *execStore) runningJobs() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for _, j := range s.jobs {
		if j.state == "running" {
			n++
		}
	}
	return n
}

// execExposure reports which job tools are exposed right now:
// start needs a live exec grant; status/output/kill need a live
// grant OR a still-running job (grant expiry stops new starts, it
// does not blind anyone to what is already running).
func (a *agent) execExposure() (start, observe bool) {
	grants, expired := a.exec.list()
	a.auditExecExpired(expired)
	start = len(grants) > 0
	observe = start || a.exec.runningJobs() > 0
	return start, observe
}

// execToolDefs is the gated job surface, appended to tools/list
// only as exposure allows.
func (a *agent) execToolDefs() []toolDef {
	start, observe := a.execExposure()
	if !observe {
		return nil
	}
	var defs []toolDef
	if start {
		defs = append(defs, toolDef{
			"exec_start",
			"start a job from a live exec grant entry: entry_index + slot values for the entry's typed slots. returns a job id immediately; stdin closed, stdout+stderr merge to a capped log. confirm + reason required. only programs/argv oz approved in the grant can run",
			schema(map[string]any{
				"entry_index": prop("integer", "index into the exec grant's entries"),
				"grant_id":    prop("string", "exec grant id (required only when multiple exec grants are live)"),
				"slots":       map[string]any{"type": "object", "description": "slot values by name: enum=string, int=integer, path=absolute path inside the slot's under dir"},
				"confirm":     prop("boolean", "must be true; every job start is explicitly confirmed"),
				"reason":      prop("string", "why this job, recorded in the audit log with the full argv"),
			}, "entry_index", "confirm", "reason"),
		})
	}
	defs = append(defs,
		toolDef{
			"exec_status",
			"exec job state: running/exited/killed/timeout, pid, exit code, duration, log size/truncation. omit job_id to list jobs",
			schema(map[string]any{"job_id": prop("string", "job id from exec_start (optional)")}),
		},
		toolDef{
			"exec_output",
			"read a job's merged stdout+stderr log: tail read capped 64KiB per call, offset paging via offset/next_offset",
			schema(map[string]any{
				"job_id":    prop("string", "job id from exec_start"),
				"offset":    prop("integer", "byte offset to read from (omit for tail)"),
				"max_bytes": prop("integer", "max bytes this call, default and cap 65536"),
			}, "job_id"),
		},
		toolDef{
			"exec_kill",
			"kill a running exec job's whole process tree. confirm + reason required",
			schema(map[string]any{
				"job_id":  prop("string", "job id from exec_start"),
				"confirm": prop("boolean", "must be true"),
				"reason":  prop("string", "why kill this job, recorded in the audit log"),
			}, "job_id", "confirm", "reason"),
		},
	)
	return defs
}

func isExecJobTool(name string) bool {
	switch name {
	case "exec_start", "exec_status", "exec_output", "exec_kill":
		return true
	}
	return false
}

// callExecTool dispatches the gated job tools. unexposed calls
// refuse and audit (server-side), same discipline as write tools.
func (a *agent) callExecTool(name string, args map[string]any) (any, *callMeta, error) {
	start, observe := a.execExposure()
	meta := &callMeta{verb: "exec", mutation: name == "exec_start" || name == "exec_kill"}
	switch name {
	case "exec_start":
		if !start {
			return nil, meta, errors.New("tool \"exec_start\" is not exposed: no live exec grant (exec grants are issued by oz locally or by passkey signature over an exact allowlist proposed as an api intent picked up outbound (legacy/internal: exec_propose))")
		}
		return a.execStart(args)
	case "exec_status", "exec_output", "exec_kill":
		if !observe {
			return nil, meta, fmt.Errorf("tool %q is not exposed: no live exec grant and no running exec job", name)
		}
		switch name {
		case "exec_status":
			return a.execStatus(args)
		case "exec_output":
			return a.execOutput(args)
		case "exec_kill":
			return a.execKill(args)
		}
	}
	return nil, meta, fmt.Errorf("unknown tool %q", name)
}

// resolveExecGrant picks the live grant for a start: the named one,
// or the only live one. multiple live grants without a grant_id
// refuse rather than guess which allowlist oz meant.
func (a *agent) resolveExecGrant(grantID string) (*execGrant, error) {
	grants, expired := a.exec.list()
	a.auditExecExpired(expired)
	if grantID != "" {
		for _, g := range grants {
			if g.ID == grantID {
				return g, nil
			}
		}
		return nil, fmt.Errorf("no live exec grant %q", grantID)
	}
	switch len(grants) {
	case 0:
		return nil, errors.New("no live exec grant")
	case 1:
		return grants[0], nil
	default:
		ids := make([]string, len(grants))
		for i, g := range grants {
			ids[i] = g.ID
		}
		return nil, fmt.Errorf("multiple live exec grants (%s); name grant_id", strings.Join(ids, ", "))
	}
}

// buildExecArgv fills an entry's argv template with slot values.
// every defined slot must be filled, no extra values, each value
// inside its signed constraint. refusals name the slot.
func (a *agent) buildExecArgv(entry execEntry, slots map[string]any) ([]string, error) {
	argv := []string{entry.Program}
	defined := map[string]bool{}
	for _, arg := range entry.Args {
		if arg.Literal != nil {
			argv = append(argv, *arg.Literal)
			continue
		}
		defined[arg.Slot] = true
		raw, present := slots[arg.Slot]
		if !present {
			return nil, fmt.Errorf("slot %q (%s) requires a value", arg.Slot, arg.Kind)
		}
		switch arg.Kind {
		case "enum":
			v, ok := raw.(string)
			if !ok {
				return nil, fmt.Errorf("slot %q (enum) value must be a string", arg.Slot)
			}
			found := false
			for _, allowed := range arg.Values {
				if v == allowed {
					found = true
				}
			}
			if !found {
				return nil, fmt.Errorf("slot %q value %q is not one of the signed enum values %v", arg.Slot, v, arg.Values)
			}
			argv = append(argv, v)
		case "int":
			f, ok := raw.(float64)
			if !ok || f < float64(*arg.Min) || f > float64(*arg.Max) || f != float64(int64(f)) {
				return nil, fmt.Errorf("slot %q (int) value must be an integer in %d..%d", arg.Slot, *arg.Min, *arg.Max)
			}
			n := int64(f)
			if n < *arg.Min || n > *arg.Max {
				return nil, fmt.Errorf("slot %q value %d outside signed range %d..%d", arg.Slot, n, *arg.Min, *arg.Max)
			}
			argv = append(argv, formatIntSlot(n))
		case "path":
			v, ok := raw.(string)
			if !ok || v == "" || len(v) > 4096 {
				return nil, fmt.Errorf("slot %q (path) value must be an absolute path string", arg.Slot)
			}
			if !execStringClean(v) {
				return nil, fmt.Errorf("slot %q (path) value contains NUL or U+2028/U+2029", arg.Slot)
			}
			expanded := expandPath(v)
			if !filepath.IsAbs(expanded) {
				return nil, fmt.Errorf("slot %q (path) value %q must be absolute (inside %q)", arg.Slot, v, arg.Under)
			}
			canon, err := canonicalize(expanded)
			if err != nil {
				return nil, fmt.Errorf("slot %q (path) value %q: %w", arg.Slot, v, err)
			}
			if !within(arg.Under, canon) {
				return nil, fmt.Errorf("slot %q (path) value %q resolves outside the signed under dir %q", arg.Slot, v, arg.Under)
			}
			if why, denied := deniedByName(canon); denied {
				return nil, fmt.Errorf("slot %q (path) value is denylisted (%s)", arg.Slot, why)
			}
			for _, d := range a.policy.denyPaths {
				if within(d, canon) {
					return nil, fmt.Errorf("slot %q (path) value is inside a deny path", arg.Slot)
				}
			}
			argv = append(argv, canon)
		default:
			return nil, fmt.Errorf("slot %q kind %q unknown", arg.Slot, arg.Kind)
		}
	}
	for name := range slots {
		if !defined[name] {
			return nil, fmt.Errorf("slot value %q names no slot in this entry", name)
		}
	}
	return argv, nil
}

// execEnv builds the scrubbed job environment: the built-in set
// (spec section 5) plus the entry's named variables inherited from
// the agent process. values are never audited, only names.
func execEnv(entry execEntry) (env []string, names []string) {
	builtins := []string{"PATH", "HOME", "TMPDIR", "LANG"}
	if runtime.GOOS == "windows" {
		builtins = []string{"SystemRoot", "WINDIR", "TEMP", "TMP", "PATH", "PATHEXT", "NUMBER_OF_PROCESSORS", "OS"}
	}
	seen := map[string]bool{}
	add := func(name string) {
		key := name
		if runtime.GOOS == "windows" {
			key = strings.ToUpper(name)
		}
		if seen[key] {
			return
		}
		seen[key] = true
		if v, ok := os.LookupEnv(name); ok {
			env = append(env, name+"="+v)
			names = append(names, name)
		}
	}
	for _, name := range builtins {
		add(name)
	}
	for _, name := range entry.Env {
		add(name)
	}
	sort.Strings(names)
	return env, names
}

func newExecJobID(now time.Time) (string, error) {
	buf := make([]byte, 4)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return fmt.Sprintf("job-%s-%s", now.UTC().Format("20060102-150405"), hex.EncodeToString(buf)), nil
}

// execLogDir is the agent data dir's job log tree, beside config
// and audit (same ACL story on windows).
func (a *agent) execLogDir() string {
	return filepath.Join(a.cfg.configDir, "jobs")
}

// execStart validates confirm/reason, grant, entry, and slots,
// re-checks program/cwd against the live filesystem, audits the
// full argv BEFORE spawning (audit failure = no spawn), enforces
// the concurrency cap, and launches the job.
func (a *agent) execStart(args map[string]any) (any, *callMeta, error) {
	meta := &callMeta{verb: "exec", mutation: true}
	refuse := func(err error) (any, *callMeta, error) {
		a.audit.append(auditEntry{
			Event: "exec_job_refused", Caller: a.cfg.TokenID, Result: "refused",
			Tool: "exec_start", Verb: "exec", GrantID: meta.grantID,
			Reason: err.Error(),
		})
		return nil, meta, err
	}
	reason, err := mutationArgs(args)
	if err != nil {
		return refuse(err)
	}
	entryIndex64, err := argInt(args, "entry_index", -1, -1, execMaxEntries-1)
	if err != nil {
		return refuse(err)
	}
	if _, present := args["entry_index"]; !present {
		return refuse(errors.New("entry_index is required"))
	}
	entryIndex := int(entryIndex64)
	grantID, _, err := argString(args, "grant_id")
	if err != nil {
		return refuse(err)
	}
	slots := map[string]any{}
	if raw, present := args["slots"]; present {
		m, ok := raw.(map[string]any)
		if !ok {
			return refuse(errors.New("slots must be an object of slot values by name"))
		}
		if len(m) > execMaxArgsPerEntry {
			return refuse(errors.New("too many slot values"))
		}
		slots = m
	}
	grant, err := a.resolveExecGrant(grantID)
	if err != nil {
		return refuse(err)
	}
	meta.grantID = grant.ID
	if entryIndex < 0 || entryIndex >= len(grant.Entries) {
		return refuse(fmt.Errorf("entry_index %d out of range: grant %s has %d entries", entryIndex, grant.ID, len(grant.Entries)))
	}
	entry := grant.Entries[entryIndex]
	argv, err := a.buildExecArgv(entry, slots)
	if err != nil {
		return refuse(err)
	}
	// re-validate against the live filesystem at start: the program
	// must still resolve to the exact signed program (a swapped
	// symlink target refuses), and cwd must still be a grant-valid
	// directory. caps bind at start, not only at issuance.
	program, err := validateExecProgram(entry.Program)
	if err != nil {
		return refuse(fmt.Errorf("entry program no longer valid: %w", err))
	}
	if normalizeForCompare(program) != normalizeForCompare(entry.Program) {
		return refuse(fmt.Errorf("entry program %q now resolves to %q; refusing to run a different program than oz approved", entry.Program, program))
	}
	if _, err := a.caps.validateGrantPath(grant.Cwd); err != nil {
		return refuse(fmt.Errorf("exec cwd no longer valid: %w", err))
	}
	env, envNames := execEnv(entry)

	// reserve the concurrency slot and create the job under the
	// store lock, so two simultaneous starts cannot both pass.
	a.exec.mu.Lock()
	running := 0
	for _, j := range a.exec.jobs {
		if j.state == "running" && j.grantID == grant.ID {
			running++
		}
	}
	if running >= grant.MaxConcurrent {
		a.exec.mu.Unlock()
		return refuse(fmt.Errorf("exec grant %s already has %d running job(s); max_concurrent is %d", grant.ID, running, grant.MaxConcurrent))
	}
	now := a.exec.now()
	jobID, err := newExecJobID(now)
	if err != nil {
		a.exec.mu.Unlock()
		return refuse(err)
	}
	job := &execJob{
		id: jobID, grantID: grant.ID, entryIndex: entryIndex,
		program: entry.Program, argv: argv, cwd: grant.Cwd,
		envNames: envNames, reason: reason, state: "running",
		startedAt: now, done: make(chan struct{}),
	}
	a.exec.jobs[jobID] = job
	a.pruneFinishedJobsLocked()
	a.exec.mu.Unlock()

	fail := func(err error) (any, *callMeta, error) {
		a.exec.mu.Lock()
		job.state = "failed"
		job.endedAt = a.exec.now()
		a.exec.mu.Unlock()
		close(job.done)
		return refuse(err)
	}

	// log file in the agent data dir, 0600, capped writer merged.
	if err := os.MkdirAll(a.execLogDir(), 0o700); err != nil {
		return fail(fmt.Errorf("create job log dir: %w", err))
	}
	logPath := filepath.Join(a.execLogDir(), jobID+".log")
	a.exec.mu.Lock()
	job.logPath = logPath
	a.exec.mu.Unlock()
	logFile, err := os.OpenFile(logPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return fail(fmt.Errorf("create job log: %w", err))
	}
	capBytes := int64(execLogCapBytes)
	if a.execLogCapOverride > 0 {
		capBytes = a.execLogCapOverride
	}
	writer := &cappedLogWriter{file: logFile, cap: capBytes}
	a.exec.mu.Lock()
	job.writer = writer
	a.exec.mu.Unlock()

	// audit the start (full argv) before spawning: fail closed.
	if err := a.audit.append(auditEntry{
		Event: "exec_job_started", Caller: a.cfg.TokenID, Result: "ok",
		Tool: "exec_start", Verb: "exec", GrantID: grant.ID, Reason: reason,
		Args: map[string]any{
			"job_id": jobID, "entry_index": entryIndex,
			"argv": argv, "argv_hash": execArgvHash(argv),
			"cwd": grant.Cwd, "env_names": envNames,
			"max_job_seconds": grant.MaxJobSeconds,
			"log_path":        logPath,
		},
	}); err != nil {
		writer.close()
		return fail(errors.New("audit log unwritable; job not started (fail closed)"))
	}

	cmd := exec.Command(argv[0], argv[1:]...)
	cmd.Dir = grant.Cwd
	cmd.Env = env
	cmd.Stdin = nil // closed: null device, no input surface
	cmd.Stdout = writer
	cmd.Stderr = writer // same writer: merged stream, one pipe
	tree, err := prepareExecTree(cmd)
	if err != nil {
		writer.close()
		return fail(fmt.Errorf("prepare process tree: %w", err))
	}
	a.exec.mu.Lock()
	job.cmd = cmd
	job.tree = tree
	a.exec.mu.Unlock()
	if err := cmd.Start(); err != nil {
		tree.close()
		writer.close()
		a.audit.append(auditEntry{
			Event: "exec_job_failed", Caller: "local-agent", Result: "error",
			Verb: "exec", GrantID: grant.ID,
			Reason: "job failed to start: " + err.Error(),
			Args:   map[string]any{"job_id": jobID, "argv": argv, "argv_hash": execArgvHash(argv)},
		})
		return fail(fmt.Errorf("start %q: %w", argv[0], err))
	}
	treeNote := tree.attach(cmd) // windows job object; linux no-op
	a.exec.mu.Lock()
	job.pid = cmd.Process.Pid
	killPending := job.killReason != ""
	a.exec.mu.Unlock()
	if killPending {
		// a kill/revoke landed while the job was starting, before
		// there was a tree to kill; honor it now.
		tree.kill(cmd)
	}

	job.timer = time.AfterFunc(time.Duration(grant.MaxJobSeconds)*time.Second, func() {
		a.killExecJob(jobID, "timeout", "local-agent",
			fmt.Sprintf("job exceeded max_job_seconds %d", grant.MaxJobSeconds))
	})
	go a.waitExecJob(job)
	return map[string]any{
		"job_id": jobID, "grant_id": grant.ID, "entry_index": entryIndex,
		"pid": job.pid, "state": "running", "argv": argv, "cwd": grant.Cwd,
		"started_at":      job.startedAt.UTC().Format(time.RFC3339),
		"max_job_seconds": grant.MaxJobSeconds,
		"tree":            treeNote,
	}, meta, nil
}

// waitExecJob reaps the process, records exit state, audits exit
// (code + duration; kill/timeout carry their reason), and releases
// the tree/log. runs in its own goroutine per job.
func (a *agent) waitExecJob(job *execJob) {
	err := job.cmd.Wait()
	if job.timer != nil {
		job.timer.Stop()
	}
	ended := a.exec.now()
	a.exec.mu.Lock()
	job.endedAt = ended
	switch {
	case job.killReason == "timeout":
		job.state = "timeout"
	case job.killReason != "":
		job.state = "killed"
	default:
		job.state = "exited"
	}
	if job.cmd.ProcessState != nil {
		code := job.cmd.ProcessState.ExitCode()
		if code >= 0 {
			job.exitCode = &code
		}
		if sig := exitSignal(job.cmd.ProcessState); sig != "" {
			job.signal = sig
		}
	}
	state, exitCode, signal, killReason := job.state, job.exitCode, job.signal, job.killReason
	a.exec.mu.Unlock()

	if job.tree != nil {
		job.tree.close()
	}
	job.writer.close()

	args := map[string]any{
		"job_id": job.id, "argv": job.argv, "argv_hash": execArgvHash(job.argv),
		"cwd": job.cwd, "state": state,
		"duration_ms": ended.Sub(job.startedAt).Milliseconds(),
	}
	if exitCode != nil {
		args["exit_code"] = *exitCode
	}
	if signal != "" {
		args["signal"] = signal
	}
	if killReason != "" {
		args["kill_reason"] = killReason
	}
	written, discarded, truncated := job.writer.snapshot()
	args["log_bytes"] = written
	args["discarded_bytes"] = discarded
	args["log_truncated"] = truncated
	reason := "job exited"
	if err != nil {
		reason = "job ended: " + err.Error()
	}
	a.audit.append(auditEntry{
		Event: "exec_job_exited", Caller: "local-agent", Result: "ok",
		Verb: "exec", GrantID: job.grantID, Reason: reason, Args: args,
		DurationMS: ended.Sub(job.startedAt).Milliseconds(),
	})
	// done closes after the exit audit lands, so waiters (tests,
	// future callers) never observe a finished job without its
	// audit entry.
	close(job.done)
}

// pruneFinishedJobsLocked bounds retained finished jobs in memory
// (log files stay on disk). caller holds execStore.mu.
func (a *agent) pruneFinishedJobsLocked() {
	if len(a.exec.jobs) <= execJobsRetained {
		return
	}
	var finished []*execJob
	for _, j := range a.exec.jobs {
		if j.state != "running" {
			finished = append(finished, j)
		}
	}
	sort.Slice(finished, func(i, j int) bool { return finished[i].startedAt.Before(finished[j].startedAt) })
	for len(a.exec.jobs) > execJobsRetained && len(finished) > 0 {
		delete(a.exec.jobs, finished[0].id)
		finished = finished[1:]
	}
}

// jobView is the status shape for one job.
func (a *agent) jobView(job *execJob) map[string]any {
	a.exec.mu.Lock()
	defer a.exec.mu.Unlock()
	return a.jobViewLocked(job)
}

func (a *agent) jobViewLocked(job *execJob) map[string]any {
	written, discarded, truncated := int64(0), int64(0), false
	if job.writer != nil {
		written, discarded, truncated = job.writer.snapshot()
	}
	out := map[string]any{
		"job_id": job.id, "grant_id": job.grantID, "entry_index": job.entryIndex,
		"program": job.program, "argv": job.argv, "cwd": job.cwd,
		"pid": job.pid, "state": job.state, "reason": job.reason,
		"started_at":      job.startedAt.UTC().Format(time.RFC3339),
		"log_bytes":       written,
		"discarded_bytes": discarded,
		"log_truncated":   truncated,
	}
	if job.exitCode != nil {
		out["exit_code"] = *job.exitCode
	}
	if job.signal != "" {
		out["signal"] = job.signal
	}
	if job.killReason != "" {
		out["kill_reason"] = job.killReason
	}
	if !job.endedAt.IsZero() {
		out["ended_at"] = job.endedAt.UTC().Format(time.RFC3339)
		out["duration_ms"] = job.endedAt.Sub(job.startedAt).Milliseconds()
	} else {
		out["duration_ms"] = a.exec.now().Sub(job.startedAt).Milliseconds()
	}
	return out
}

func (a *agent) lookupJob(jobID string) *execJob {
	a.exec.mu.Lock()
	defer a.exec.mu.Unlock()
	return a.exec.jobs[jobID]
}

func (a *agent) execStatus(args map[string]any) (any, *callMeta, error) {
	meta := &callMeta{verb: "exec"}
	jobID, present, err := argString(args, "job_id")
	if err != nil {
		return nil, meta, err
	}
	if !present || jobID == "" {
		a.exec.mu.Lock()
		jobs := make([]*execJob, 0, len(a.exec.jobs))
		for _, j := range a.exec.jobs {
			jobs = append(jobs, j)
		}
		sort.Slice(jobs, func(i, j int) bool { return jobs[i].startedAt.Before(jobs[j].startedAt) })
		views := make([]map[string]any, 0, len(jobs))
		for _, j := range jobs {
			views = append(views, a.jobViewLocked(j))
		}
		a.exec.mu.Unlock()
		grants, expired := a.exec.list()
		a.auditExecExpired(expired)
		grantViews := make([]map[string]any, 0, len(grants))
		for _, g := range grants {
			grantViews = append(grantViews, map[string]any{
				"grant_id": g.ID, "cwd": g.Cwd, "entries": len(g.Entries),
				"max_job_seconds": g.MaxJobSeconds, "max_concurrent": g.MaxConcurrent,
				"expires_at": g.ExpiresAt.UTC().Format(time.RFC3339), "reason": g.Reason,
			})
		}
		return map[string]any{"jobs": views, "exec_grants": grantViews}, meta, nil
	}
	job := a.lookupJob(jobID)
	if job == nil {
		return nil, meta, fmt.Errorf("no exec job %q", jobID)
	}
	meta.grantID = job.grantID
	return a.jobView(job), meta, nil
}

// execOutput tail-reads the job log: offset omitted = last
// max_bytes; offset given = page from there. next_offset pages
// forward; content is utf-8-lossy if the program wrote binary.
func (a *agent) execOutput(args map[string]any) (any, *callMeta, error) {
	meta := &callMeta{verb: "exec"}
	jobID, present, err := argString(args, "job_id")
	if err != nil {
		return nil, meta, err
	}
	if !present || jobID == "" {
		return nil, meta, errors.New("job_id is required")
	}
	maxBytes, err := argInt(args, "max_bytes", execOutputMaxBytes, 1, execOutputMaxBytes)
	if err != nil {
		return nil, meta, err
	}
	offset, err := argInt(args, "offset", -1, -1, 1<<62)
	if err != nil {
		return nil, meta, err
	}
	job := a.lookupJob(jobID)
	if job == nil {
		return nil, meta, fmt.Errorf("no exec job %q", jobID)
	}
	meta.grantID = job.grantID
	view := a.jobView(job)
	a.exec.mu.Lock()
	logPath := job.logPath
	a.exec.mu.Unlock()
	f, err := os.Open(logPath)
	if err != nil {
		return nil, meta, fmt.Errorf("open job log: %w", err)
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, meta, err
	}
	size := info.Size()
	start := offset
	if start < 0 { // tail
		start = size - maxBytes
		if start < 0 {
			start = 0
		}
	}
	if start > size {
		start = size
	}
	buf := make([]byte, 0, maxBytes)
	section := io.NewSectionReader(f, start, maxBytes)
	data, err := io.ReadAll(section)
	if err != nil {
		return nil, meta, err
	}
	buf = append(buf, data...)
	content := string(buf)
	lossy := !utf8.Valid(buf)
	if lossy {
		content = strings.ToValidUTF8(content, "�")
	}
	return map[string]any{
		"job_id": jobID, "state": view["state"],
		"offset": start, "next_offset": start + int64(len(buf)),
		"log_bytes": size, "bytes_returned": len(buf),
		"eof":             start+int64(len(buf)) >= size,
		"log_truncated":   view["log_truncated"],
		"discarded_bytes": view["discarded_bytes"],
		"utf8_lossy":      lossy,
		"content":         content,
	}, meta, nil
}

func (a *agent) execKill(args map[string]any) (any, *callMeta, error) {
	meta := &callMeta{verb: "exec", mutation: true}
	reason, err := mutationArgs(args)
	if err != nil {
		return nil, meta, err
	}
	jobID, present, err := argString(args, "job_id")
	if err != nil {
		return nil, meta, err
	}
	if !present || jobID == "" {
		return nil, meta, errors.New("job_id is required")
	}
	job := a.lookupJob(jobID)
	if job == nil {
		return nil, meta, fmt.Errorf("no exec job %q", jobID)
	}
	meta.grantID = job.grantID
	if !a.killExecJob(jobID, "exec_kill", a.cfg.TokenID, reason) {
		return a.jobView(job), meta, nil // already finished; report state
	}
	return map[string]any{"job_id": jobID, "state": "killing", "kill_reason": "exec_kill"}, meta, nil
}

// killExecJob kills one running job's process tree and audits the
// kill (or timeout). returns false if the job was not running.
// first kill reason wins: a timeout racing a manual kill records
// whichever landed first.
func (a *agent) killExecJob(jobID, killReason, caller, reason string) bool {
	a.exec.mu.Lock()
	job := a.exec.jobs[jobID]
	if job == nil || job.state != "running" || job.killReason != "" {
		a.exec.mu.Unlock()
		return false
	}
	job.killReason = killReason
	cmd, tree := job.cmd, job.tree
	grantID, argv := job.grantID, job.argv
	a.exec.mu.Unlock()

	event := "exec_job_killed"
	if killReason == "timeout" {
		event = "exec_job_timeout"
	}
	a.audit.append(auditEntry{
		Event: event, Caller: caller, Result: "ok",
		Verb: "exec", GrantID: grantID, Reason: reason,
		Args: map[string]any{
			"job_id": jobID, "kill_reason": killReason,
			"argv": argv, "argv_hash": execArgvHash(argv),
		},
	})
	if tree != nil && cmd != nil {
		tree.kill(cmd)
	} else if cmd != nil && cmd.Process != nil {
		cmd.Process.Kill()
	}
	return true
}

// killAllExecJobs kills every running job (revoke-all paths).
// returns the killed job ids for the revoke audit/result.
func (a *agent) killAllExecJobs(killReason, caller string) []string {
	a.exec.mu.Lock()
	var ids []string
	for _, j := range a.exec.jobs {
		if j.state == "running" {
			ids = append(ids, j.id)
		}
	}
	a.exec.mu.Unlock()
	sort.Strings(ids)
	killed := []string{}
	for _, id := range ids {
		if a.killExecJob(id, killReason, caller, "revoke-all kills running exec jobs") {
			killed = append(killed, id)
		}
	}
	return killed
}

// killExecJobsForGrant kills running jobs started under one grant
// (local revoke of that exec grant).
func (a *agent) killExecJobsForGrant(grantID, caller string) []string {
	a.exec.mu.Lock()
	var ids []string
	for _, j := range a.exec.jobs {
		if j.state == "running" && j.grantID == grantID {
			ids = append(ids, j.id)
		}
	}
	a.exec.mu.Unlock()
	sort.Strings(ids)
	killed := []string{}
	for _, id := range ids {
		if a.killExecJob(id, "revoke", caller, "exec grant revoked; its running jobs are killed") {
			killed = append(killed, id)
		}
	}
	return killed
}

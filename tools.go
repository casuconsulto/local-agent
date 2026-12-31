package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
	"unicode/utf8"
)

// read tools are always exposed. write tools (phase 2a) appear in
// tools/list only while a live grant covers them; in R mode the list is
// exactly the 9 reads plus grant_propose/grant_status/update_propose/
// exec_propose/ssh_propose (phases 2b/2b.2/3/3.5: a proposal exposes
// nothing and issues nothing; only oz's passkey signature over the
// exact scope, release, exec allowlist, or ssh scope can do that),
// and calling a write tool refuses and audits. the exec job tools
// appear only under a live exec grant (status/output/kill also while
// a job runs past grant expiry); ssh_revoke only while an ssh grant
// is live. screenshot does not exist in this build.

type toolDef struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	InputSchema map[string]any `json:"inputSchema"`
}

func schema(props map[string]any, required ...string) map[string]any {
	s := map[string]any{"type": "object", "properties": props, "additionalProperties": false}
	if len(required) > 0 {
		s["required"] = required
	}
	return s
}

func prop(typ, desc string) map[string]any {
	return map[string]any{"type": typ, "description": desc}
}

func readToolDefs() []toolDef {
	return []toolDef{
		{"health", "agent version, mode (R or R+grant), uptime, node name, live grant count", schema(map[string]any{})},
		{"system_info", "os, arch, cpus, ram, uptime, logged-in user", schema(map[string]any{})},
		{"disk_usage", "per-volume total/used/free; with path, that subtree's size breakdown one level deep",
			schema(map[string]any{"path": prop("string", "optional absolute path inside an allow root")})},
		{"dir_list", "directory entries with size and mtime, paged and capped",
			schema(map[string]any{
				"path":   prop("string", "absolute path inside an allow root"),
				"offset": prop("integer", "paging offset, default 0"),
				"limit":  prop("integer", "page size, capped by config"),
			}, "path")},
		{"file_read", "read a text file, size-capped; binary content and denylisted paths refuse",
			schema(map[string]any{
				"path":      prop("string", "absolute path inside an allow root"),
				"max_bytes": prop("integer", "cap for this read, at most the config cap"),
			}, "path")},
		{"file_stat", "size, mtime, type; sha256 on request",
			schema(map[string]any{
				"path": prop("string", "absolute path inside an allow root"),
				"hash": prop("boolean", "include sha256 (files up to 256MiB)"),
			}, "path")},
		{"process_list", "processes by memory, descending; command lines omitted",
			schema(map[string]any{
				"limit":         prop("integer", "max entries, default 50, max 500"),
				"name_contains": prop("string", "case-insensitive name filter"),
			})},
		{"service_list", "os services with state and start_type (automatic/automatic (delayed)/manual/disabled on windows; enabled/disabled/static on linux), so autostart is verifiable. filter by name (exact) or name_contains (substring, name or display name) to reach services past the alphabetical cap, e.g. sshd",
			schema(map[string]any{
				"state":         prop("string", "optional state filter, e.g. Running"),
				"name":          prop("string", "optional exact service name filter, case-insensitive, e.g. sshd"),
				"name_contains": prop("string", "optional substring filter over name and display name, case-insensitive"),
				"limit":         prop("integer", "max entries, default 200, max 1000"),
			})},
		{"diagnose", "fixed read-only diagnostics by name: disk_suspects, recent_large_files, listening_ports. no caller argv, no shell",
			schema(map[string]any{
				"name":      prop("string", "disk_suspects | recent_large_files | listening_ports"),
				"days":      prop("integer", "recent_large_files: modified within N days, default 3, max 90"),
				"min_bytes": prop("integer", "recent_large_files: minimum size, default 100MiB"),
				"limit":     prop("integer", "recent_large_files: max entries, default 20, max 100"),
			}, "name")},
	}
}

// writeToolDefs is the phase 2a C/U/D surface. every write tool requires
// confirm=true and a non-empty reason, enforced server-side.
func writeToolDefs() []toolDef {
	mutation := func(props map[string]any, required ...string) map[string]any {
		props["confirm"] = prop("boolean", "must be true; every mutation is explicitly confirmed")
		props["reason"] = prop("string", "why this mutation, recorded in the audit log")
		return schema(props, append(required, "confirm", "reason")...)
	}
	return []toolDef{
		{"file_create", "create a new text file (create-only; existing path refuses). C grant required",
			mutation(map[string]any{
				"path":    prop("string", "absolute path inside a granted path scope"),
				"content": prop("string", "utf-8 text content, size-capped"),
			}, "path")},
		{"dir_create", "create one directory level (create-only). C grant required",
			mutation(map[string]any{
				"path": prop("string", "absolute path inside a granted path scope"),
			}, "path")},
		{"file_write", "replace an existing text file atomically; timestamped backup unless the grant disabled backups. U grant required",
			mutation(map[string]any{
				"path":    prop("string", "absolute path inside a granted path scope"),
				"content": prop("string", "utf-8 text content, size-capped"),
			}, "path", "content")},
		{"file_move", "move a file or directory; dest must not exist; both endpoints inside one grant. U grant required",
			mutation(map[string]any{
				"source_path": prop("string", "absolute source path inside a granted path scope"),
				"dest_path":   prop("string", "absolute dest path inside the same grant"),
			}, "source_path", "dest_path")},
		{"file_copy", "copy a file create-only; dest must not exist; both endpoints inside one grant. U grant required",
			mutation(map[string]any{
				"source_path": prop("string", "absolute source path inside a granted path scope"),
				"dest_path":   prop("string", "absolute dest path inside the same grant"),
			}, "source_path", "dest_path")},
		{"file_delete", "delete a file to the agent trash dir; hard_delete=true only under a grant issued with hard_delete. D grant required",
			mutation(map[string]any{
				"path":        prop("string", "absolute path inside a granted path scope"),
				"hard_delete": prop("boolean", "permanent delete instead of trash; requires grant hard_delete"),
			}, "path")},
		{"dir_delete", "delete a directory: empty by default; recursive only when the grant names this exact path. D grant required",
			mutation(map[string]any{
				"path":        prop("string", "absolute path inside a granted path scope"),
				"recursive":   prop("boolean", "delete the whole tree; requires grant recursive_paths naming this exact path"),
				"hard_delete": prop("boolean", "permanent delete instead of trash; requires grant hard_delete"),
			}, "path")},
	}
}

// proposalToolDefs is the phase 2b phone-approval surface: always
// exposed, not write tools, expose nothing by themselves.
func proposalToolDefs() []toolDef {
	strArray := func(desc string) map[string]any {
		return map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": desc}
	}
	return []toolDef{
		{"grant_propose", "propose an exact grant scope for oz to approve, narrow, or deny from his phone with a passkey signature. exposes nothing and issues nothing; up to 64 signable requests at once across kinds (settings.max_signable, default 64; signing one frees its spot immediately), up to 64 more queued fifo (queued proposals carry no nonce and expire after 4h; signable ttl 15 minutes from promotion), denial cooldown. ask oz in chat first, with the exact scope and why",
			schema(map[string]any{
				"verbs":           strArray("verbs to propose, subset of C U D"),
				"paths":           strArray("absolute path scopes (existing directories inside allow roots)"),
				"tools":           strArray("optional narrowing to named write tools"),
				"ttl_seconds":     prop("integer", "grant lifetime seconds (default from config, hard max enforced)"),
				"hard_delete":     prop("boolean", "propose permanent delete instead of trash (D only)"),
				"backups":         prop("boolean", "file_write keeps timestamped backups (default true)"),
				"recursive_paths": strArray("exact paths recursive dir_delete may remove (must match a paths entry)"),
				"reason":          prop("string", "why this grant, shown to oz on the approval page and audited"),
			}, "verbs", "paths", "reason")},
		{"grant_status", "status of a grant, update, exec, or ssh proposal (result carries kind): pending (signable), queued, blocked, cancelled, approved, denied (with oz's denial text if any), expired, refused, update_failed, applied, rolled_back, or unknown; result carries queue state {max_live_ssh, max_signable, live_ssh_grants, signables, signable (first, compat), queued, cap_override}. omit request_id for the latest",
			schema(map[string]any{
				"request_id": prop("string", "request id from grant_propose, update_propose, exec_propose, or ssh_propose (optional)"),
			})},
		{"proposal_cancel", "withdraw one of your queued proposals by request_id (fifo queue, phase 3.6): removes the queued entry so the next can promote. a signable proposal cannot be caller-cancelled; it resolves by oz's approval/denial, expiry, or revoke-all. confirm + reason required",
			schema(map[string]any{
				"request_id": prop("string", "queued proposal request id to withdraw"),
				"confirm":    prop("boolean", "must be true"),
				"reason":     prop("string", "why withdraw it, recorded in the audit log"),
			}, "request_id", "confirm", "reason")},
		{"update_propose", "propose an exact agent self-update release for oz to approve or deny from his phone with a passkey signature. exposes nothing, issues nothing, downloads nothing; up to 64 signable requests at once across kinds (settings.max_signable, default 64), up to 64 queued fifo, 15-minute signable expiry from promotion, denial cooldown. ask oz in chat first, with the version, changelog, and why",
			schema(map[string]any{
				"version":    prop("string", "release version, semver-ish x.y.z[-prerelease]; must be newer than running unless rollback=true (then equal or older)"),
				"url":        prop("string", "exactly https://github.com/ozmos343/local-agent/releases/download/<tag>/local-agent-windows-amd64.zip with tag v<version> or <version>"),
				"zip_sha256": prop("string", "sha256 of the release zip, 64 lowercase hex"),
				"exe_sha256": prop("string", "sha256 of local-agent.exe inside the zip, 64 lowercase hex"),
				"changelog":  prop("string", "what changed, max 500 chars; oz reads it on the approval page"),
				"rollback":   prop("boolean", "true only for a downgrade or same-version reinstall; the approval page labels it rollback/reinstall"),
			}, "version", "url", "zip_sha256", "exe_sha256", "changelog")},
		{"exec_propose", "legacy/internal route only: exec proposals normally originate as api intents the agent picks up outbound from the relay; this inbound tool proposes the same exact exec allowlist directly for oz to approve or deny from his phone with a passkey signature: 1-8 entries {program (absolute existing file, never a shell), args (literal strings or typed slots {slot,kind:enum,values} / {slot,kind:int,min,max} / {slot,kind:path,under}), env (names to inherit)}, one cwd inside the allow roots, max_job_seconds (<=14400), max_concurrent (1-2). exposes nothing and issues nothing; up to 64 signable requests at once across grant, update, exec, and ssh (settings.max_signable, default 64), up to 64 queued fifo, 15-minute signable expiry from promotion, denial cooldown. ask oz in chat first, with the exact programs, argv templates, cwd, and why",
			schema(map[string]any{
				"entries":         map[string]any{"type": "array", "description": "1-8 allowlist entries: {program, args, env}", "items": map[string]any{"type": "object"}},
				"cwd":             prop("string", "existing directory inside an allow root; every job runs there"),
				"max_job_seconds": prop("integer", "per-job duration cap seconds, default 3600, hard max 14400"),
				"max_concurrent":  prop("integer", "concurrent job cap, default 1, max 2"),
				"ttl_seconds":     prop("integer", "grant lifetime seconds (window to start jobs; default from config, hard max enforced)"),
				"reason":          prop("string", "why this exec scope, shown to oz on the approval page and audited"),
			}, "entries", "cwd", "reason")},
		{"ssh_propose", "propose a temporary full-shell ssh grant for oz to approve or deny from his phone with a passkey signature: one ephemeral ed25519 public key (generate a fresh keypair per grant; the private key never transits), one cwd inside the allow roots (declared starting directory, shown on the card; sshd does not enforce it), ttl_seconds (default 3600, hard max 14400), reason (the purpose). on approval the key is authorized for the config ssh_user with expiry-time, from=100.64.0.0/10, and no forwarding; this is a full user shell, not a sandbox; ssh concurrency cap defaults to 64 live grants (unrealistically high, effectively uncapped) (an ssh proposal reaching the head while the cap is full queues blocked-on-cap until a grant ends or oz signs a cap override from the approve page queue view). proposals normally originate as api intents picked up outbound from the relay; this inbound tool is the same gate. exposes nothing and issues nothing; up to 64 signable requests at once across grant, update, exec, and ssh (settings.max_signable, default 64), up to 64 queued fifo, 15-minute signable expiry from promotion, denial cooldown. ask oz in chat first, with the purpose, cwd, ttl, and key fingerprint",
			schema(map[string]any{
				"public_key":  prop("string", "exactly one ed25519 public key, ssh-ed25519 <base64>, no comment"),
				"cwd":         prop("string", "existing directory inside an allow root; declared starting directory"),
				"ttl_seconds": prop("integer", "grant lifetime seconds, default 3600, hard max 14400"),
				"reason":      prop("string", "the purpose, shown to oz on the approval page and audited"),
			}, "public_key", "cwd", "reason")},
	}
}

var allowedArgs = map[string]map[string]bool{
	"health": {}, "system_info": {},
	"disk_usage":      {"path": true},
	"dir_list":        {"path": true, "offset": true, "limit": true},
	"file_read":       {"path": true, "max_bytes": true},
	"file_stat":       {"path": true, "hash": true},
	"process_list":    {"limit": true, "name_contains": true},
	"service_list":    {"state": true, "name": true, "name_contains": true, "limit": true},
	"diagnose":        {"name": true, "days": true, "min_bytes": true, "limit": true},
	"file_create":     {"path": true, "content": true, "confirm": true, "reason": true},
	"dir_create":      {"path": true, "confirm": true, "reason": true},
	"file_write":      {"path": true, "content": true, "confirm": true, "reason": true},
	"file_move":       {"source_path": true, "dest_path": true, "confirm": true, "reason": true},
	"file_copy":       {"source_path": true, "dest_path": true, "confirm": true, "reason": true},
	"file_delete":     {"path": true, "hard_delete": true, "confirm": true, "reason": true},
	"dir_delete":      {"path": true, "recursive": true, "hard_delete": true, "confirm": true, "reason": true},
	"grant_propose":   {"verbs": true, "paths": true, "tools": true, "ttl_seconds": true, "hard_delete": true, "backups": true, "recursive_paths": true, "reason": true},
	"grant_status":    {"request_id": true},
	"proposal_cancel": {"request_id": true, "confirm": true, "reason": true},
	"update_propose":  {"version": true, "url": true, "zip_sha256": true, "exe_sha256": true, "changelog": true, "rollback": true},
	"exec_propose":    {"entries": true, "cwd": true, "max_job_seconds": true, "max_concurrent": true, "ttl_seconds": true, "reason": true},
	"exec_start":      {"entry_index": true, "grant_id": true, "slots": true, "confirm": true, "reason": true},
	"exec_status":     {"job_id": true},
	"exec_output":     {"job_id": true, "offset": true, "max_bytes": true},
	"exec_kill":       {"job_id": true, "confirm": true, "reason": true},
	"ssh_propose":     {"public_key": true, "cwd": true, "ttl_seconds": true, "reason": true},
	"ssh_revoke":      {"grant_id": true, "confirm": true, "reason": true},
}

type agent struct {
	cfg     *config
	policy  *pathPolicy
	audit   *auditLog
	grants  *grantStore
	exec    *execStore
	ssh     *sshStore
	caps    grantCaps
	approve *approveState
	vault   *vaultFillState
	relay   *relayClient // nil when relay unconfigured
	started time.Time

	// phase 2b.2 self-update seams. currentVersion is the running
	// version caps judge against (the version const in production;
	// tests set it to exercise monotonicity). exePath/serveArgs are
	// resolved at serve time. updateFetch/updateApplyHook/exitProcess
	// are test seams, never reachable from the tool surface.
	currentVersion  string
	exePath         string
	serveArgs       []string
	healthWindow    time.Duration
	updateFetch     updateFetcher
	updateApplyHook func(*updateProposal)
	spawnHelperHook func(helperPath, pendingPath string) error
	// execLogCapOverride shrinks the 64MiB job log cap in tests so
	// truncation is exercisable without writing 64MiB. production 0.
	execLogCapOverride int64
	// phase 3.5 ssh seams, tests only, never reachable from the
	// tool surface: availability, session kill, session log.
	sshAvailableHook func() (bool, string)
	sshKillHook      func(g *sshGrant, blunt bool, ports []int) (sshKillResult, error)
	sshLogHook       func(g *sshGrant, since time.Time) ([]sshLogEvent, error)
	restartMode      string // "" = scm on windows, exec elsewhere
	updatePID        int    // 0 = os.Getpid; tests point at a dummy process
	exitProcess      func(int)
}

// newAgent wires an agent in R mode: the grant store starts empty, which
// is what makes restart return to R.
func newAgent(cfg *config, policy *pathPolicy, audit *auditLog) *agent {
	caps := grantCaps{
		maxTTL:     time.Duration(cfg.GrantMaxTTLSecond) * time.Second,
		defaultTTL: time.Duration(cfg.GrantDefaultTTLSecond) * time.Second,
		policy:     policy,
	}
	if cfg.configDir != "" {
		if canon, err := canonicalize(cfg.configDir); err == nil {
			caps.configDir = canon
		} else {
			caps.configDir = cfg.configDir
		}
	}
	if cfg.ProfileRoot != "" {
		if canon, err := canonicalize(expandPath(cfg.ProfileRoot)); err == nil {
			caps.profileRoot = canon
		}
	}
	a := &agent{
		cfg: cfg, policy: policy, audit: audit,
		grants: newGrantStore(), exec: newExecStore(), ssh: newSSHStore(), caps: caps, approve: newApproveState(cfg), vault: newVaultFillState(),
		started: time.Now(), currentVersion: version,
		healthWindow: updateHealthWindow, exitProcess: os.Exit,
	}
	a.relay = newRelayClient(a)
	// phase 3.5: no managed key line survives restart (grants are
	// memory-only; a surviving line would be a grant nobody
	// approved in this boot).
	a.clearSSHManagedAtStartup()
	return a
}

// auditExpired records lazy grant expiries. best-effort here because the
// caller-visible operation audits right after; if the audit log is dead,
// that audit fails and the result is withheld.
func (a *agent) auditExpired(expired []*grant) {
	for _, g := range expired {
		a.audit.append(auditEntry{
			Event: "grant_expired", GrantID: g.ID, Caller: "local-agent",
			Result: "ok", Reason: "grant expired: " + g.Reason,
			Args: map[string]any{"canonical_hash": g.canonicalHash()},
		})
	}
}

// mode is "R" at rest, "R+grant" while any grant is live. no scope
// details: healthz is unauthenticated.
func (a *agent) mode() string {
	n, expired := a.grants.activeCount()
	a.auditExpired(expired)
	execGrants, execExpired := a.exec.list()
	a.auditExecExpired(execExpired)
	if n > 0 || len(execGrants) > 0 || a.exec.runningJobs() > 0 || a.liveSSHGrant() != nil {
		return "R+grant"
	}
	return "R"
}

// listTools is the dynamic tools/list: 9 reads + grant_propose/
// grant_status/proposal_cancel/update_propose/exec_propose/
// ssh_propose always (15 in R), plus exactly the write tools
// live grants expose,
// plus the exec job tools a live exec grant (or a still-running
// job) exposes, plus ssh_revoke while an ssh grant is live.
func (a *agent) listTools() []toolDef {
	defs := readToolDefs()
	defs = append(defs, proposalToolDefs()...)
	exposed, expired := a.grants.exposedWriteTools()
	a.auditExpired(expired)
	for _, d := range writeToolDefs() {
		if exposed[d.Name] {
			defs = append(defs, d)
		}
	}
	defs = append(defs, a.execToolDefs()...)
	defs = append(defs, a.sshToolDefs()...)
	return defs
}

func argString(args map[string]any, key string) (string, bool, error) {
	v, ok := args[key]
	if !ok {
		return "", false, nil
	}
	s, ok := v.(string)
	if !ok {
		return "", true, fmt.Errorf("%s must be a string", key)
	}
	if len(s) > 4096 {
		return "", true, fmt.Errorf("%s is too long", key)
	}
	return s, true, nil
}

func argInt(args map[string]any, key string, def, min, max int64) (int64, error) {
	v, ok := args[key]
	if !ok {
		return def, nil
	}
	f, ok := v.(float64)
	if !ok || f != float64(int64(f)) {
		return 0, fmt.Errorf("%s must be an integer", key)
	}
	n := int64(f)
	if n < min || n > max {
		return 0, fmt.Errorf("%s must be between %d and %d", key, min, max)
	}
	return n, nil
}

func argBool(args map[string]any, key string) (bool, error) {
	v, ok := args[key]
	if !ok {
		return false, nil
	}
	b, ok := v.(bool)
	if !ok {
		return false, fmt.Errorf("%s must be a boolean", key)
	}
	return b, nil
}

func argStringArray(args map[string]any, key string) ([]string, bool, error) {
	v, ok := args[key]
	if !ok {
		return nil, false, nil
	}
	items, ok := v.([]any)
	if !ok {
		return nil, true, fmt.Errorf("%s must be an array of strings", key)
	}
	if len(items) > 64 {
		return nil, true, fmt.Errorf("%s has too many entries (max 64)", key)
	}
	out := make([]string, 0, len(items))
	for _, item := range items {
		s, ok := item.(string)
		if !ok || len(s) > 4096 {
			return nil, true, fmt.Errorf("%s must be an array of strings", key)
		}
		out = append(out, s)
	}
	return out, true, nil
}

// parseProposalArgs turns grant_propose arguments into the same
// grantRequest shape the local cli issues, so caps and canonicalization
// are literally the same code path.
func parseProposalArgs(args map[string]any) (grantRequest, error) {
	var req grantRequest
	var err error
	if req.Verbs, _, err = argStringArray(args, "verbs"); err != nil {
		return req, err
	}
	if req.Paths, _, err = argStringArray(args, "paths"); err != nil {
		return req, err
	}
	if req.Tools, _, err = argStringArray(args, "tools"); err != nil {
		return req, err
	}
	if req.RecursivePaths, _, err = argStringArray(args, "recursive_paths"); err != nil {
		return req, err
	}
	if req.TTLSeconds, err = argInt(args, "ttl_seconds", 0, 0, 24*3600); err != nil {
		return req, err
	}
	if req.HardDelete, err = argBool(args, "hard_delete"); err != nil {
		return req, err
	}
	if _, present := args["backups"]; present {
		b, err := argBool(args, "backups")
		if err != nil {
			return req, err
		}
		req.Backups = &b
	}
	reason, present, err := argString(args, "reason")
	if err != nil {
		return req, err
	}
	if !present || strings.TrimSpace(reason) == "" {
		return req, errors.New("reason is required: oz reads it on the approval page")
	}
	req.Reason = reason
	return req, nil
}

// parseUpdateArgs turns update_propose arguments into an
// updateRequest; caps and canonicalization live in update.go, shared
// with signed-object revalidation.
func parseUpdateArgs(args map[string]any) (updateRequest, error) {
	var req updateRequest
	var err error
	for _, f := range []struct {
		key string
		dst *string
	}{
		{"version", &req.Version}, {"url", &req.URL},
		{"zip_sha256", &req.ZipSHA256}, {"exe_sha256", &req.ExeSHA256},
		{"changelog", &req.Changelog},
	} {
		v, present, err := argString(args, f.key)
		if err != nil {
			return req, err
		}
		if !present || strings.TrimSpace(v) == "" {
			return req, fmt.Errorf("%s is required", f.key)
		}
		*f.dst = v
	}
	if req.Rollback, err = argBool(args, "rollback"); err != nil {
		return req, err
	}
	return req, nil
}

// parseExecArgs turns exec_propose arguments into the same
// execRequest shape the local cli issues from --exec-file, via the
// strict json decoder, so caps and canonicalization are one path.
func parseExecArgs(args map[string]any) (execRequest, error) {
	data, err := json.Marshal(args)
	if err != nil {
		return execRequest{}, err
	}
	req, err := parseExecRequestJSON(data)
	if err != nil {
		return execRequest{}, fmt.Errorf("exec_propose arguments: %w", err)
	}
	if strings.TrimSpace(req.Reason) == "" {
		return execRequest{}, errors.New("reason is required: oz reads it on the approval page")
	}
	return req, nil
}

// parseSSHArgs turns ssh_propose arguments into the same
// sshRequest shape api intents carry, via the strict json
// decoder, so caps and canonicalization are one path.
func parseSSHArgs(args map[string]any) (sshRequest, error) {
	data, err := json.Marshal(args)
	if err != nil {
		return sshRequest{}, err
	}
	req, err := parseSSHRequestJSON(data)
	if err != nil {
		return sshRequest{}, fmt.Errorf("ssh_propose arguments: %w", err)
	}
	if strings.TrimSpace(req.Reason) == "" {
		return sshRequest{}, errors.New("reason is required: oz reads it on the approval page")
	}
	return req, nil
}

func (a *agent) callTool(ctx context.Context, name string, args map[string]any) (any, *callMeta, error) {
	allowed, known := allowedArgs[name]
	if !known {
		// exec, screenshot, grant issuance, anything unexposed: refuse,
		// and the refusal is audited by the caller. there is no MCP tool
		// that issues, extends, or widens a grant (principle 3).
		return nil, &callMeta{verb: "R"}, fmt.Errorf("unknown tool %q: not exposed", name)
	}
	for k := range args {
		if !allowed[k] {
			return nil, &callMeta{verb: "R"}, fmt.Errorf("unknown argument %q for %s", k, name)
		}
	}
	if verb, isWrite := writeToolVerbs[name]; isWrite {
		// unexposed write tools refuse here too (defense in depth:
		// unexposed is the policy, refusal is the backstop). the write
		// implementations re-authorize against the exact paths.
		exposed, expired := a.grants.exposedWriteTools()
		a.auditExpired(expired)
		if !exposed[name] {
			return nil, &callMeta{verb: verb, mutation: true},
				fmt.Errorf("tool %q is not exposed: no live grant covers it (grants are issued locally by oz)", name)
		}
		switch name {
		case "file_create":
			return a.fileCreate(args)
		case "dir_create":
			return a.dirCreate(args)
		case "file_write":
			return a.fileWrite(args)
		case "file_move":
			return a.fileMoveCopy(args, "file_move")
		case "file_copy":
			return a.fileMoveCopy(args, "file_copy")
		case "file_delete":
			return a.fileDelete(args)
		case "dir_delete":
			return a.dirDelete(args)
		}
	}
	if isExecJobTool(name) {
		return a.callExecTool(name, args)
	}
	if name == "ssh_revoke" {
		if a.liveSSHGrant() == nil {
			return nil, &callMeta{verb: "ssh", mutation: true},
				errors.New("tool \"ssh_revoke\" is not exposed: no live ssh grant")
		}
		return a.sshRevokeTool(args)
	}
	read := func(v any, err error) (any, *callMeta, error) {
		return v, &callMeta{verb: "R"}, err
	}
	switch name {
	case "grant_propose":
		// a signed revoke-all waiting at the relay lands before a new
		// proposal is stored (caller-driven cycle; the ambient intent
		// cycle is the backstop).
		a.pollRelayOnce()
		req, err := parseProposalArgs(args)
		if err != nil {
			return read(nil, err)
		}
		return read(a.proposeGrant(req))
	case "update_propose":
		a.pollRelayOnce()
		req, err := parseUpdateArgs(args)
		if err != nil {
			return read(nil, err)
		}
		return read(a.proposeUpdate(req))
	case "exec_propose":
		a.pollRelayOnce()
		req, err := parseExecArgs(args)
		if err != nil {
			return read(nil, err)
		}
		return read(a.proposeExec(req))
	case "ssh_propose":
		a.pollRelayOnce()
		req, err := parseSSHArgs(args)
		if err != nil {
			return read(nil, err)
		}
		return read(a.proposeSSH(req))
	case "grant_status":
		a.pollRelayOnce()
		requestID, _, err := argString(args, "request_id")
		if err != nil {
			return read(nil, err)
		}
		return read(a.proposalStatus(requestID), nil)
	case "proposal_cancel":
		a.pollRelayOnce()
		requestID, present, err := argString(args, "request_id")
		if err != nil || !present || requestID == "" {
			return read(nil, errors.New("proposal_cancel requires request_id"))
		}
		confirm, err := argBool(args, "confirm")
		if err != nil {
			return read(nil, err)
		}
		reason, present, err := argString(args, "reason")
		if err != nil {
			return read(nil, err)
		}
		if !confirm {
			return read(nil, errors.New("proposal_cancel requires confirm=true"))
		}
		if !present || strings.TrimSpace(reason) == "" {
			return read(nil, errors.New("proposal_cancel requires a reason, recorded in the audit log"))
		}
		return read(a.cancelQueuedProposal(requestID, strings.TrimSpace(reason)))
	case "health":
		n, expired := a.grants.activeCount()
		a.auditExpired(expired)
		execGrants, execExpired := a.exec.list()
		a.auditExecExpired(execExpired)
		runningJobs := a.exec.runningJobs()
		sshGrants := a.liveSSHGrants()
		sshGrant := a.liveSSHGrant()
		sshAvailable, sshUnavailableReason := a.sshAvailability()
		mode := "R"
		if n > 0 || len(execGrants) > 0 || runningJobs > 0 || sshGrant != nil {
			mode = "R+grant"
		}
		a.approve.mu.Lock()
		a.promoteQueueLocked(a.approve.now())
		pending := len(a.approve.signables) > 0
		signableCount := len(a.approve.signables)
		queued := len(a.approve.queue)
		queueState := a.queueStateLocked(a.approve.now())
		approvers := a.approve.activeApprovers()
		a.approve.mu.Unlock()
		return read(map[string]any{
			"version": version, "mode": mode, "node": a.cfg.NodeName,
			"uptime_seconds": int64(time.Since(a.started).Seconds()),
			"tools":          len(a.listTools()), "allow_roots": len(a.policy.allowRoots),
			"live_grants": n, "live_exec_grants": len(execGrants),
			"running_exec_jobs": runningJobs, "pending_proposal": pending,
			"signable_proposals": signableCount, "max_signable": a.maxSignable(),
			"queued_proposals": queued, "queue": queueState,
			"ssh_available": sshAvailable, "live_ssh_grant": sshGrant != nil,
			"live_ssh_grants": len(sshGrants), "max_live_ssh": a.sshEffectiveCap(time.Now()),
			"ssh_unavailable_reason": sshUnavailableReason,
			"approvers":              approvers, "relay_configured": a.relay != nil,
			"relay_intent_poll_seconds": a.cfg.RelayIntentPollSeconds,
			"vault_prompt_configured":   a.cfg.VaultIdentityPubkeyB64 != "",
			"vault_prompts_pending":     a.vaultPendingCount(),
		}, nil)
	case "system_info":
		return read(osSystemInfo(), nil)
	case "disk_usage":
		return read(a.diskUsage(ctx, args))
	case "dir_list":
		return read(a.dirList(args))
	case "file_read":
		return read(a.fileRead(args))
	case "file_stat":
		return read(a.fileStat(args))
	case "process_list":
		return read(a.processList(ctx, args))
	case "service_list":
		return read(a.serviceList(ctx, args))
	case "diagnose":
		return read(a.diagnose(ctx, args))
	}
	return nil, &callMeta{verb: "R"}, fmt.Errorf("unknown tool %q", name)
}

func (a *agent) checkedPathArg(args map[string]any) (string, error) {
	path, present, err := argString(args, "path")
	if err != nil {
		return "", err
	}
	if !present || path == "" {
		return "", errors.New("path is required")
	}
	return a.policy.checkRead(path)
}

func (a *agent) dirList(args map[string]any) (any, error) {
	canon, err := a.checkedPathArg(args)
	if err != nil {
		return nil, err
	}
	offset, err := argInt(args, "offset", 0, 0, 1_000_000)
	if err != nil {
		return nil, err
	}
	limit, err := argInt(args, "limit", int64(a.cfg.MaxDirEntries), 1, int64(a.cfg.MaxDirEntries))
	if err != nil {
		return nil, err
	}
	entries, err := os.ReadDir(canon)
	if err != nil {
		return nil, err
	}
	type entry struct {
		Name    string `json:"name"`
		Path    string `json:"path"`
		IsDir   bool   `json:"is_dir"`
		Size    int64  `json:"size_bytes"`
		ModTime string `json:"mtime"`
	}
	all := make([]entry, 0, len(entries))
	for _, e := range entries {
		full := filepath.Join(canon, e.Name())
		info, err := e.Info()
		if err != nil {
			continue
		}
		all = append(all, entry{e.Name(), full, e.IsDir(), info.Size(), info.ModTime().UTC().Format(time.RFC3339)})
	}
	sort.Slice(all, func(i, j int) bool { return strings.ToLower(all[i].Name) < strings.ToLower(all[j].Name) })
	total := len(all)
	start := int(offset)
	if start > total {
		start = total
	}
	end := start + int(limit)
	if end > total {
		end = total
	}
	return map[string]any{
		"path": canon, "total": total, "offset": start,
		"entries": all[start:end], "truncated": end < total,
	}, nil
}

func (a *agent) fileRead(args map[string]any) (any, error) {
	canon, err := a.checkedPathArg(args)
	if err != nil {
		return nil, err
	}
	maxBytes, err := argInt(args, "max_bytes", a.cfg.MaxFileReadBytes, 1, a.cfg.MaxFileReadBytes)
	if err != nil {
		return nil, err
	}
	info, err := os.Stat(canon)
	if err != nil {
		return nil, err
	}
	if info.IsDir() {
		return nil, errors.New("path is a directory; use dir_list")
	}
	f, err := os.Open(canon)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, err
	}
	truncated := int64(len(data)) > maxBytes
	if truncated {
		data = data[:maxBytes]
	}
	if !utf8.Valid(data) || strings.IndexByte(string(data), 0) >= 0 {
		return nil, fmt.Errorf("binary content refused (size %d bytes, mtime %s)",
			info.Size(), info.ModTime().UTC().Format(time.RFC3339))
	}
	return map[string]any{
		"path": canon, "size_bytes": info.Size(),
		"mtime":     info.ModTime().UTC().Format(time.RFC3339),
		"truncated": truncated, "content": string(data),
	}, nil
}

func (a *agent) fileStat(args map[string]any) (any, error) {
	canon, err := a.checkedPathArg(args)
	if err != nil {
		return nil, err
	}
	wantHash, err := argBool(args, "hash")
	if err != nil {
		return nil, err
	}
	info, err := os.Stat(canon)
	if err != nil {
		return nil, err
	}
	out := map[string]any{
		"path": canon, "is_dir": info.IsDir(), "size_bytes": info.Size(),
		"mtime": info.ModTime().UTC().Format(time.RFC3339),
		"mode":  info.Mode().String(),
	}
	if wantHash {
		if info.IsDir() {
			return nil, errors.New("cannot hash a directory")
		}
		if info.Size() > 256<<20 {
			return nil, errors.New("file too large to hash (cap 256MiB)")
		}
		f, err := os.Open(canon)
		if err != nil {
			return nil, err
		}
		defer f.Close()
		h := sha256.New()
		if _, err := io.Copy(h, f); err != nil {
			return nil, err
		}
		out["sha256"] = hex.EncodeToString(h.Sum(nil))
	}
	return out, nil
}

// subtreeSize walks without following symlinks/junctions, bounded by entry
// count and context. partial=true means a bound was hit, so the number is
// a floor, not the truth.
func subtreeSize(ctx context.Context, root string, maxEntries int) (bytes int64, files int, partial bool) {
	info, err := os.Lstat(root)
	if err != nil {
		return 0, 0, true
	}
	if !info.IsDir() {
		return info.Size(), 1, false
	}
	seen := 0
	_ = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			partial = true
			if d != nil && d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		seen++
		if seen > maxEntries {
			partial = true
			return filepath.SkipAll
		}
		if seen%4096 == 0 && ctx.Err() != nil {
			partial = true
			return filepath.SkipAll
		}
		if d.Type()&fs.ModeSymlink != 0 {
			if li, err := os.Lstat(path); err == nil {
				bytes += li.Size()
			}
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if !d.IsDir() {
			if fi, err := d.Info(); err == nil {
				bytes += fi.Size()
				files++
			}
		}
		return nil
	})
	return bytes, files, partial
}

func (a *agent) diskUsage(ctx context.Context, args map[string]any) (any, error) {
	path, present, err := argString(args, "path")
	if err != nil {
		return nil, err
	}
	if !present || path == "" {
		vols, err := osVolumes(a.policy.allowRoots)
		if err != nil {
			return nil, err
		}
		return map[string]any{"volumes": vols}, nil
	}
	canon, err := a.policy.checkRead(path)
	if err != nil {
		return nil, err
	}
	entries, err := os.ReadDir(canon)
	if err != nil {
		return nil, err
	}
	type child struct {
		Name    string `json:"name"`
		Path    string `json:"path"`
		IsDir   bool   `json:"is_dir"`
		Size    int64  `json:"size_bytes"`
		Files   int    `json:"files"`
		Partial bool   `json:"partial,omitempty"`
	}
	children := make([]child, 0, len(entries))
	budget := 300_000
	for _, e := range entries {
		full := filepath.Join(canon, e.Name())
		size, files, partial := subtreeSize(ctx, full, budget)
		budget -= files + 1
		if budget < 0 {
			budget = 0
			partial = true
		}
		children = append(children, child{e.Name(), full, e.IsDir(), size, files, partial})
		if ctx.Err() != nil {
			break
		}
	}
	sort.Slice(children, func(i, j int) bool { return children[i].Size > children[j].Size })
	truncated := false
	if len(children) > 100 {
		children = children[:100]
		truncated = true
	}
	return map[string]any{"path": canon, "children": children, "truncated": truncated}, nil
}

func (a *agent) processList(ctx context.Context, args map[string]any) (any, error) {
	limit, err := argInt(args, "limit", 50, 1, 500)
	if err != nil {
		return nil, err
	}
	filter, _, err := argString(args, "name_contains")
	if err != nil {
		return nil, err
	}
	procs, err := osProcesses(ctx)
	if err != nil {
		return nil, err
	}
	if filter != "" {
		lf := strings.ToLower(filter)
		kept := procs[:0]
		for _, p := range procs {
			if strings.Contains(strings.ToLower(p.Name), lf) {
				kept = append(kept, p)
			}
		}
		procs = kept
	}
	sort.Slice(procs, func(i, j int) bool { return procs[i].MemBytes > procs[j].MemBytes })
	total := len(procs)
	if int64(len(procs)) > limit {
		procs = procs[:limit]
	}
	return map[string]any{"total": total, "processes": procs}, nil
}

func (a *agent) serviceList(ctx context.Context, args map[string]any) (any, error) {
	limit, err := argInt(args, "limit", 200, 1, 1000)
	if err != nil {
		return nil, err
	}
	state, _, err := argString(args, "state")
	if err != nil {
		return nil, err
	}
	name, _, err := argString(args, "name")
	if err != nil {
		return nil, err
	}
	nameContains, _, err := argString(args, "name_contains")
	if err != nil {
		return nil, err
	}
	svcs, err := osServices(ctx)
	if err != nil {
		return nil, err
	}
	// filters apply before the alphabetical cap, so a named
	// service (sshd, tailscale) is reachable however far down
	// the alphabet it sits.
	kept := svcs[:0]
	for _, s := range svcs {
		if state != "" && !strings.EqualFold(s.State, state) {
			continue
		}
		if name != "" && !strings.EqualFold(s.Name, name) {
			continue
		}
		if nameContains != "" &&
			!strings.Contains(strings.ToLower(s.Name), strings.ToLower(nameContains)) &&
			!strings.Contains(strings.ToLower(s.DisplayName), strings.ToLower(nameContains)) {
			continue
		}
		kept = append(kept, s)
	}
	svcs = kept
	sort.Slice(svcs, func(i, j int) bool { return strings.ToLower(svcs[i].Name) < strings.ToLower(svcs[j].Name) })
	total := len(svcs)
	if int64(len(svcs)) > limit {
		svcs = svcs[:limit]
	}
	return map[string]any{"total": total, "services": svcs}, nil
}

func (a *agent) diagnose(ctx context.Context, args map[string]any) (any, error) {
	name, present, err := argString(args, "name")
	if err != nil {
		return nil, err
	}
	if !present {
		return nil, errors.New("name is required")
	}
	switch name {
	case "disk_suspects":
		return a.diagDiskSuspects(ctx)
	case "recent_large_files":
		return a.diagRecentLarge(ctx, args)
	case "listening_ports":
		ports, err := osListeningPorts(ctx)
		if err != nil {
			return nil, err
		}
		sort.Slice(ports, func(i, j int) bool {
			if ports[i].Protocol != ports[j].Protocol {
				return ports[i].Protocol < ports[j].Protocol
			}
			return ports[i].Port < ports[j].Port
		})
		return map[string]any{"ports": ports, "total": len(ports)}, nil
	}
	return nil, fmt.Errorf("unknown diagnostic %q (catalog: disk_suspects, recent_large_files, listening_ports)", name)
}

func (a *agent) diagDiskSuspects(ctx context.Context) (any, error) {
	type suspect struct {
		Label   string `json:"label"`
		Path    string `json:"path"`
		Exists  bool   `json:"exists"`
		Size    int64  `json:"size_bytes,omitempty"`
		Files   int    `json:"files,omitempty"`
		Partial bool   `json:"partial,omitempty"`
		Refused string `json:"refused,omitempty"`
	}
	var out []suspect
	budget := 600_000 // shared across the catalog, so one huge cache cannot starve the rest
	for _, s := range osDiskSuspects(a.cfg.ProfileRoot) {
		entry := suspect{Label: s.Label, Path: s.Path, Exists: pathExists(s.Path)}
		if entry.Exists {
			canon, err := a.policy.checkDiagnosePath(s.Path)
			if err != nil {
				entry.Refused = err.Error()
			} else {
				entry.Path = canon
				entry.Size, entry.Files, entry.Partial = subtreeSize(ctx, canon, budget)
				budget -= entry.Files + 1
				if budget < 0 {
					budget = 0
				}
			}
		}
		out = append(out, entry)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Size > out[j].Size })
	// volumes ride along: suspects mean little without free space context
	vols, _ := osVolumes(a.policy.allowRoots)
	return map[string]any{"suspects": out, "volumes": vols}, nil
}

func (a *agent) diagRecentLarge(ctx context.Context, args map[string]any) (any, error) {
	days, err := argInt(args, "days", 3, 1, 90)
	if err != nil {
		return nil, err
	}
	minBytes, err := argInt(args, "min_bytes", 100<<20, 0, 1<<40)
	if err != nil {
		return nil, err
	}
	limit, err := argInt(args, "limit", 20, 1, 100)
	if err != nil {
		return nil, err
	}
	cutoff := time.Now().Add(-time.Duration(days) * 24 * time.Hour)
	type big struct {
		Path    string `json:"path"`
		Size    int64  `json:"size_bytes"`
		ModTime string `json:"mtime"`
	}
	var found []big
	scanned := 0
	partial := false
	for _, root := range a.policy.allowRoots {
		_ = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				if d != nil && d.IsDir() {
					return filepath.SkipDir
				}
				return nil
			}
			scanned++
			if scanned > 300_000 {
				partial = true
				return filepath.SkipAll
			}
			if scanned%4096 == 0 && ctx.Err() != nil {
				partial = true
				return filepath.SkipAll
			}
			if d.IsDir() {
				if _, denied := deniedByName(path); denied && path != root {
					return filepath.SkipDir
				}
				return nil
			}
			if d.Type()&fs.ModeSymlink != 0 {
				return nil
			}
			if _, denied := deniedByName(path); denied {
				return nil
			}
			info, err := d.Info()
			if err != nil {
				return nil
			}
			if info.Size() >= minBytes && info.ModTime().After(cutoff) {
				found = append(found, big{path, info.Size(), info.ModTime().UTC().Format(time.RFC3339)})
			}
			return nil
		})
	}
	sort.Slice(found, func(i, j int) bool { return found[i].Size > found[j].Size })
	if int64(len(found)) > limit {
		found = found[:limit]
	}
	if found == nil {
		found = []big{}
	}
	return map[string]any{
		"files": found, "scanned_entries": scanned, "partial": partial,
		"days": days, "min_bytes": minBytes,
	}, nil
}

package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// local-agent: gated MCP agent. R is the resting state; C/U/D file tools
// (phase 2a) are exposed only under narrow, expiring grants oz issues
// through the local admin channel or by passkey signature; exec
// (phase 3) is a program-allowlist job model under its own grant kind.
// screenshot is a later cut and does not exist here.

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "serve":
		err = cmdServe(os.Args[2:])
	case "audit":
		err = cmdAudit(os.Args[2:])
	case "token":
		err = cmdToken(os.Args[2:])
	case "grant":
		err = cmdGrant(os.Args[2:])
	case "grants":
		err = cmdGrants(os.Args[2:])
	case "revoke":
		err = cmdRevoke(os.Args[2:], false)
	case "revoke-all":
		err = cmdRevoke(os.Args[2:], true)
	case "config":
		err = cmdConfig(os.Args[2:])
	case "approve":
		err = cmdApprove(os.Args[2:])
	case "ssh-sync":
		err = cmdSSHSync(os.Args[2:])
	case "vault-prompt":
		err = cmdVaultPrompt(os.Args[2:])
	case "update-helper":
		err = cmdUpdateHelper(os.Args[2:])
	case "version", "--version", "-version":
		fmt.Println("local-agent", version)
	case "help", "--help", "-h":
		usage()
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n\n", os.Args[1])
		usage()
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "local-agent:", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Print(`local-agent - gated local harness (R by default, C/U/D under local grants)

usage:
  local-agent serve [--config path]
  local-agent grant --verbs UD --path <dir> [--path <dir>]... [--tool name]...
                    [--ttl 30m] [--hard-delete] [--no-backups]
                    [--recursive-path <dir>]... --reason "..." [--config path]
  local-agent grant --exec-file <exec.json> [--ttl 30m] [--reason "..."] [--config path]
                    exec.json: {"entries":[{"program":"C:\\...\\python.exe",
                      "args":["train.py",{"slot":"epochs","kind":"int","min":1,"max":100}],
                      "env":["CUDA_VISIBLE_DEVICES"]}],
                      "cwd":"C:\\Users\\oz\\Documents\\proj",
                      "max_job_seconds":14400,"max_concurrent":1,
                      "ttl_seconds":1800,"reason":"..."}
  local-agent grants [--config path]
  local-agent revoke <grant-id> [--config path]
  local-agent revoke-all [--config path]
  local-agent token generate [--config path] [--allow-root path]... [--port n] [--node name] [--profile-root path]
  local-agent token rotate [--config path]
  local-agent config ensure [--config path] [--profile-root path] [--relay-base-url url]
                    [--ssh-user user] [--ssh-managed-dir path] [--ssh-trusted-file path] [--ssh-sshd-path path]
  local-agent approve enroll --name <key-name> [--config path]
  local-agent approve list [--config path]
  local-agent approve revoke [--config path] <key-name>
  local-agent approve submit --file <signed-message.json> [--config path]
  local-agent approve notify-code [--config path]
  local-agent approve notify-revoke [--config path]
  local-agent audit verify [--config path] [--file path]
  local-agent version
  local-agent vault-prompt [--once] [--console] [--port n]  (oz-session fill window helper)
  local-agent ssh-sync --source <managed> --dest <trusted>  (internal: SYSTEM sync service)
  local-agent update-helper --pending <path>   (internal: spawned by a signed self-update)

the agent binds 127.0.0.1 only and is reached through tailscale serve.
grant issuance talks to a separate loopback admin channel and needs the
admin token file in the config dir (elevated powershell on windows).
grants are memory-only: restarting the service revokes everything.
`)
}

func cmdServe(args []string) error {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	configPath := fs.String("config", defaultConfigPath(), "config file path")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfg, err := loadConfig(*configPath)
	if err != nil {
		return fmt.Errorf("load config: %w (run 'local-agent token generate' first)", err)
	}
	if cfg.TokenHash == "" {
		return errors.New("config has no token; run 'local-agent token generate' (refusing to serve unauthenticated)")
	}
	policy, err := newPathPolicy(cfg)
	if err != nil {
		return err
	}
	for _, root := range policy.allowRoots {
		if within(cfg.configDir, root) {
			fmt.Fprintf(os.Stderr, "warning: allow root %s is inside the config dir %s; the denylist will refuse everything under it. move the config or the root.\n", root, cfg.configDir)
		}
	}
	audit, err := openAuditLog(cfg.AuditPath)
	if err != nil {
		return fmt.Errorf("audit log: %w (fail closed: not serving)", err)
	}
	defer audit.close()
	a := newAgent(cfg, policy, audit)
	if exe, err := os.Executable(); err == nil {
		if resolved, err := filepath.EvalSymlinks(exe); err == nil {
			exe = resolved
		}
		a.exePath = exe
	}
	a.serveArgs = []string{"serve", "--config", cfg.configPath}
	if a.approve.loadErr != nil {
		// fail closed for phone approval, not for R: proposals and
		// signed messages refuse until approvers.json is fixed locally.
		fmt.Fprintf(os.Stderr, "warning: approvers store unreadable (%v); phone approval disabled, local grants unaffected\n", a.approve.loadErr)
		audit.append(auditEntry{
			Event: "approvers_load_failed", Caller: "local-agent", Result: "error",
			Reason: a.approve.loadErr.Error(),
		})
	}
	admin, err := startAdmin(a)
	if err != nil {
		return fmt.Errorf("admin channel: %w (fail closed: not serving)", err)
	}
	defer admin.close()
	// vault fill prompt claim channel (phase 4): loopback only,
	// helper in oz's session claims verified prompts. failure
	// degrades vault fill by name, never R/grants.
	if err := startVaultPromptChannel(a); err != nil {
		fmt.Fprintf(os.Stderr, "warning: vault prompt channel unavailable (%v); vault fill prompts will queue unclaimed\n", err)
		audit.append(auditEntry{
			Event: "vault_prompt_channel_failed", Caller: "local-agent", Result: "error",
			Reason: err.Error(),
		})
	}
	srv := newServer(a).httpServer()
	ln, err := listenLoopback(cfg.Port)
	if err != nil {
		return err
	}
	fmt.Printf("local-agent %s serving mcp on http://127.0.0.1:%d/mcp (node %s, %d allow roots, mode R, admin 127.0.0.1:%d)\n",
		version, cfg.Port, cfg.NodeName, len(policy.allowRoots), cfg.AdminPort)
	// phase 2b.2: listeners are up; if this boot is an update target,
	// the boot-ok marker + audit entry are the helper's health proof.
	a.noteUpdateBoot()
	// ambient outbound api-intent pickup (relay.go): exec proposals
	// originate at the api and the agent pulls them every
	// relay_intent_poll_seconds while the relay is configured.
	stopAmbient := a.startRelayAmbient()
	defer stopAmbient()
	// phase 3.5: ssh expiry sweeper + session-log poller.
	stopSSH := a.startSSHSweeper()
	defer stopSSH()
	return runServer(srv, ln)
}

func cmdAudit(args []string) error {
	if len(args) < 1 || args[0] != "verify" {
		return errors.New("usage: local-agent audit verify [--config path] [--file path]")
	}
	fs := flag.NewFlagSet("audit verify", flag.ContinueOnError)
	configPath := fs.String("config", defaultConfigPath(), "config file path")
	file := fs.String("file", "", "audit jsonl path (overrides config)")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	path := *file
	if path == "" {
		cfg, err := loadConfig(*configPath)
		if err != nil {
			return err
		}
		path = cfg.AuditPath
	}
	n, err := verifyAuditFile(path)
	if err != nil {
		return fmt.Errorf("audit chain BROKEN after %d entries: %w", n, err)
	}
	fmt.Printf("audit chain ok: %d entries verified (%s)\n", n, path)
	return nil
}

type stringList []string

func (s *stringList) String() string { return strings.Join(*s, ",") }
func (s *stringList) Set(v string) error {
	*s = append(*s, v)
	return nil
}

func cmdToken(args []string) error {
	if len(args) < 1 || (args[0] != "generate" && args[0] != "rotate") {
		return errors.New("usage: local-agent token generate|rotate [--config path]")
	}
	mode := args[0]
	fs := flag.NewFlagSet("token "+mode, flag.ContinueOnError)
	configPath := fs.String("config", defaultConfigPath(), "config file path")
	port := fs.Int("port", 0, "listen port (generate only; default 47832)")
	node := fs.String("node", "", "node name (generate only; default hostname)")
	var roots stringList
	fs.Var(&roots, "allow-root", "allow root path (repeatable; generate only)")
	profileRoot := fs.String("profile-root", "", "oz's user profile (generate only; recorded for diagnose + grant caps)")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}

	cfg, err := loadConfig(*configPath)
	if err != nil {
		if !os.IsNotExist(err) {
			return err
		}
		cfg = &config{}
		abs, _ := filepath.Abs(*configPath)
		cfg.configPath, cfg.configDir = abs, filepath.Dir(abs)
		// explicit fields first: applyDefaults derives admin_port from
		// port, so defaults must run after --port lands
		if *port != 0 {
			cfg.Port = *port
		}
		if *node != "" {
			cfg.NodeName = *node
		}
		if *profileRoot != "" {
			cfg.ProfileRoot = *profileRoot
		}
		if len(roots) > 0 {
			cfg.AllowRoots = roots
		} else {
			cfg.AllowRoots = defaultAllowRoots(cfg.ProfileRoot)
		}
		cfg.applyDefaults()
	} else if mode == "generate" && cfg.TokenHash != "" {
		return errors.New("a token already exists; use 'token rotate' to replace it")
	}

	token, id, hash, err := newToken()
	if err != nil {
		return err
	}
	cfg.TokenID, cfg.TokenHash = id, hash
	if err := cfg.validate(); err != nil {
		return err
	}
	if err := cfg.save(*configPath); err != nil {
		return err
	}
	fmt.Printf("token id: %s\n", id)
	fmt.Printf("token (shown once, store it in the vault, never in chat or git):\n%s\n\n", token)
	fmt.Printf("config written: %s\n", *configPath)
	fmt.Printf("allow roots: %s\n", strings.Join(cfg.AllowRoots, ", "))
	fmt.Printf("next: start the service, then expose it tailnet-only with:\n")
	fmt.Printf("  tailscale serve --bg http://127.0.0.1:%d\n", cfg.Port)
	fmt.Printf("register the token as a custom connector against https://<node>.<tailnet>.ts.net/mcp (bearer, Authorization header).\n")
	if mode == "rotate" {
		fmt.Println("the old token stops working as soon as the service restarts with this config.")
	}
	return nil
}

// defaultAllowRoots is the explicit short list from spec section 12's open
// question, taking tacitus's leaning: downloads/documents/desktop, not the
// whole profile. the diagnose catalog covers cache/model locations with
// size-only reporting outside these roots.
func defaultAllowRoots(profileRoot string) []string {
	home := profileRoot
	if home == "" {
		var err error
		home, err = os.UserHomeDir()
		if err != nil {
			return nil
		}
	}
	var roots []string
	for _, name := range []string{"Downloads", "Documents", "Desktop"} {
		p := filepath.Join(home, name)
		if pathExists(p) {
			roots = append(roots, p)
		}
	}
	return roots
}

// --- grant cli (issuance channel 1: local, elevated on windows) ---

func loadConfigForAdmin(path string) (*config, error) {
	cfg, err := loadConfig(path)
	if err != nil {
		return nil, fmt.Errorf("load config: %w", err)
	}
	return cfg, nil
}

func parseVerbs(s string) ([]string, error) {
	var out []string
	for _, r := range strings.ToUpper(strings.ReplaceAll(s, ",", "")) {
		switch r {
		case 'C', 'U', 'D':
			out = append(out, string(r))
		case ' ', '\t':
		default:
			return nil, fmt.Errorf("unknown verb %q in %q (want subset of C, U, D, e.g. UD)", r, s)
		}
	}
	if len(out) == 0 {
		return nil, errors.New("--verbs is required (subset of C, U, D, e.g. UD)")
	}
	return out, nil
}

func cmdGrant(args []string) error {
	fs := flag.NewFlagSet("grant", flag.ContinueOnError)
	configPath := fs.String("config", defaultConfigPath(), "config file path")
	verbsFlag := fs.String("verbs", "", "verbs to grant, subset of C U D (e.g. UD)")
	ttlFlag := fs.String("ttl", "", "grant lifetime, e.g. 5m, 30m (default from config, hard max enforced by the agent)")
	reason := fs.String("reason", "", "why this grant (required, audited)")
	hardDelete := fs.Bool("hard-delete", false, "allow permanent delete instead of trash")
	noBackups := fs.Bool("no-backups", false, "file_write keeps no timestamped backup under this grant")
	execFile := fs.String("exec-file", "", "issue an exec allowlist grant from this json file (phase 3; instead of --verbs/--path)")
	var paths, tools, recursivePaths stringList
	fs.Var(&paths, "path", "path scope directory (repeatable, required)")
	fs.Var(&tools, "tool", "narrow to this write tool (repeatable)")
	fs.Var(&recursivePaths, "recursive-path", "exact path recursive dir_delete may remove (repeatable, must match a --path)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *execFile != "" {
		return cmdGrantExec(*configPath, *execFile, *ttlFlag, *reason, *verbsFlag, paths)
	}
	verbs, err := parseVerbs(*verbsFlag)
	if err != nil {
		return err
	}
	if len(paths) == 0 {
		return errors.New("at least one --path is required")
	}
	if strings.TrimSpace(*reason) == "" {
		return errors.New("--reason is required")
	}
	req := grantRequest{
		Verbs: verbs, Paths: paths, Tools: tools,
		RecursivePaths: recursivePaths, HardDelete: *hardDelete,
		Reason: *reason,
	}
	if *noBackups {
		f := false
		req.Backups = &f
	}
	if *ttlFlag != "" {
		ttl, err := time.ParseDuration(*ttlFlag)
		if err != nil {
			return fmt.Errorf("--ttl: %w", err)
		}
		req.TTLSeconds = int64(ttl.Seconds())
		if req.TTLSeconds <= 0 {
			return errors.New("--ttl must be at least 1s")
		}
	}
	cfg, err := loadConfigForAdmin(*configPath)
	if err != nil {
		return err
	}
	resp, err := adminCall(cfg, adminRequest{Op: "issue", Grant: &req})
	if err != nil {
		return err
	}
	g := resp.Grant
	fmt.Printf("grant issued: %s\n", g.ID)
	fmt.Printf("  verbs: %s  paths: %s\n", strings.Join(g.Verbs, ""), strings.Join(g.Paths, ", "))
	if len(g.Tools) > 0 {
		fmt.Printf("  tools: %s\n", strings.Join(g.Tools, ", "))
	}
	if g.HardDelete {
		fmt.Printf("  hard_delete: true (permanent delete allowed under this grant)\n")
	}
	fmt.Printf("  expires: %s (tools vanish from tools/list then)\n", g.ExpiresAt.Local().Format("2006-01-02 15:04:05 MST"))
	fmt.Printf("  canonical hash: %s\n", g.canonicalHash())
	fmt.Printf("revoke early: local-agent revoke %s\n", g.ID)
	return nil
}

// cmdGrantExec is local exec issuance (phase 3): oz writes the exact
// allowlist as json and issues it through the admin channel, same
// trust shape as file grants. --ttl/--reason override the file when
// given. the agent re-validates every cap; this cli validates
// nothing the agent would not.
func cmdGrantExec(configPath, execFile, ttlFlag, reasonFlag, verbsFlag string, paths []string) error {
	if verbsFlag != "" || len(paths) > 0 {
		return errors.New("--exec-file replaces --verbs/--path; do not combine them")
	}
	data, err := os.ReadFile(execFile)
	if err != nil {
		return err
	}
	req, err := parseExecRequestJSON(data)
	if err != nil {
		return fmt.Errorf("parse %s: %w", execFile, err)
	}
	if ttlFlag != "" {
		ttl, err := time.ParseDuration(ttlFlag)
		if err != nil {
			return fmt.Errorf("--ttl: %w", err)
		}
		req.TTLSeconds = int64(ttl.Seconds())
		if req.TTLSeconds <= 0 {
			return errors.New("--ttl must be at least 1s")
		}
	}
	if strings.TrimSpace(reasonFlag) != "" {
		req.Reason = reasonFlag
	}
	if strings.TrimSpace(req.Reason) == "" {
		return errors.New("exec grant reason is required (in the file or --reason)")
	}
	cfg, err := loadConfigForAdmin(configPath)
	if err != nil {
		return err
	}
	resp, err := adminCall(cfg, adminRequest{Op: "issue_exec", Exec: &req})
	if err != nil {
		return err
	}
	g := resp.ExecGrant
	fmt.Printf("exec grant issued: %s\n", g.ID)
	for i, e := range g.Entries {
		fmt.Printf("  entry %d: %s args=%v env=%v\n", i, e.Program, e.Args, e.Env)
	}
	fmt.Printf("  cwd: %s  max_job_seconds: %d  max_concurrent: %d\n", g.Cwd, g.MaxJobSeconds, g.MaxConcurrent)
	fmt.Printf("  expires: %s (new job starts stop then; running jobs continue to their cap)\n",
		g.ExpiresAt.Local().Format("2006-01-02 15:04:05 MST"))
	fmt.Printf("  canonical hash: %s\n", g.canonicalHash())
	fmt.Printf("revoke early (kills its running jobs): local-agent revoke %s\n", g.ID)
	return nil
}

func cmdGrants(args []string) error {
	fs := flag.NewFlagSet("grants", flag.ContinueOnError)
	configPath := fs.String("config", defaultConfigPath(), "config file path")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfg, err := loadConfigForAdmin(*configPath)
	if err != nil {
		return err
	}
	resp, err := adminCall(cfg, adminRequest{Op: "list"})
	if err != nil {
		return err
	}
	if len(resp.Grants) == 0 && len(resp.ExecGrants) == 0 && len(resp.SSHGrants) == 0 && resp.SSHGrant == nil {
		fmt.Println("no live grants; agent is in R mode")
		return nil
	}
	for _, g := range resp.Grants {
		fmt.Printf("%s  verbs=%s  expires=%s  paths=%s  reason=%q\n",
			g.ID, strings.Join(g.Verbs, ""),
			g.ExpiresAt.Local().Format("15:04:05"),
			strings.Join(g.Paths, ","), g.Reason)
	}
	sshGrants := resp.SSHGrants
	if len(sshGrants) == 0 && resp.SSHGrant != nil {
		sshGrants = []*sshGrant{resp.SSHGrant}
	}
	for _, g := range sshGrants {
		fmt.Printf("%s  ssh  expires=%s  user=%s  cwd=%s  fingerprint=%s  reason=%q\n",
			g.ID, g.ExpiresAt.Local().Format("15:04:05"), g.User, g.Cwd, g.fingerprint(), g.Reason)
	}
	for _, g := range resp.ExecGrants {
		progs := make([]string, len(g.Entries))
		for i, e := range g.Entries {
			progs[i] = e.Program
		}
		fmt.Printf("%s  exec  expires=%s  cwd=%s  programs=%s  max_job=%ds  concurrent=%d  reason=%q\n",
			g.ID, g.ExpiresAt.Local().Format("15:04:05"), g.Cwd,
			strings.Join(progs, ","), g.MaxJobSeconds, g.MaxConcurrent, g.Reason)
	}
	return nil
}

func cmdRevoke(args []string, all bool) error {
	fs := flag.NewFlagSet("revoke", flag.ContinueOnError)
	configPath := fs.String("config", defaultConfigPath(), "config file path")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfg, err := loadConfigForAdmin(*configPath)
	if err != nil {
		return err
	}
	if all {
		resp, err := adminCall(cfg, adminRequest{Op: "revoke_all"})
		if err != nil {
			return err
		}
		fmt.Printf("revoked %d grant(s); agent is in R mode\n", len(resp.Revoked))
		return nil
	}
	if fs.NArg() != 1 {
		return errors.New("usage: local-agent revoke <grant-id>")
	}
	resp, err := adminCall(cfg, adminRequest{Op: "revoke", ID: fs.Arg(0)})
	if err != nil {
		return err
	}
	fmt.Printf("revoked %s\n", strings.Join(resp.Revoked, ", "))
	return nil
}

// cmdConfig ensure is the upgrade path for config fields added after
// first install: it records profile_root and the phase 2b relay fields
// without touching the token, allow roots, audit settings, or
// approvers.json (the pinned passkey store beside the config).
func cmdConfig(args []string) error {
	if len(args) < 1 || args[0] != "ensure" {
		return errors.New("usage: local-agent config ensure [--config path] [--profile-root path] [--relay-base-url url] [--ssh-user user] [--ssh-managed-dir path] [--ssh-trusted-file path] [--ssh-sshd-path path]")
	}
	fs := flag.NewFlagSet("config ensure", flag.ContinueOnError)
	configPath := fs.String("config", defaultConfigPath(), "config file path")
	profileRoot := fs.String("profile-root", "", "oz's user profile to record")
	relayBaseURL := fs.String("relay-base-url", "", "phone-approval relay base url to record")
	sshUser := fs.String("ssh-user", "", "ssh login phase 3.5 grants authorize keys for (installer-recorded)")
	sshManagedDir := fs.String("ssh-managed-dir", "", "managed authorized_keys dir (default <config dir>/ssh)")
	sshTrustedFile := fs.String("ssh-trusted-file", "", "sshd-trusted authorized_keys written by SYSTEM sync service")
	sshSSHDPath := fs.String("ssh-sshd-path", "", "sshd binary path for the ssh availability check")
	vaultIdentity := fs.String("vault-identity-pubkey", "", "pinned vault identity spki b64 for vault fill prompts (installer-recorded)")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	cfg, err := loadConfig(*configPath)
	if err != nil {
		return err
	}
	changed := false
	if *profileRoot != "" && cfg.ProfileRoot != *profileRoot {
		cfg.ProfileRoot = *profileRoot
		changed = true
	}
	if *relayBaseURL != "" && cfg.RelayBaseURL != *relayBaseURL {
		cfg.RelayBaseURL = *relayBaseURL
		changed = true
	}
	if *sshUser != "" && cfg.SSHUser != *sshUser {
		cfg.SSHUser = *sshUser
		changed = true
	}
	if *sshManagedDir != "" && cfg.SSHManagedDir != *sshManagedDir {
		cfg.SSHManagedDir = *sshManagedDir
		changed = true
	}
	if *sshTrustedFile != "" && cfg.SSHTrustedFile != *sshTrustedFile {
		cfg.SSHTrustedFile = *sshTrustedFile
		changed = true
	}
	if *sshSSHDPath != "" && cfg.SSHDPath != *sshSSHDPath {
		cfg.SSHDPath = *sshSSHDPath
		changed = true
	}
	if *vaultIdentity != "" && cfg.VaultIdentityPubkeyB64 != *vaultIdentity {
		cfg.VaultIdentityPubkeyB64 = *vaultIdentity
		changed = true
	}
	generatedRelayKey := ""
	if cfg.RelayKey == "" {
		key, err := newRelayKey()
		if err != nil {
			return err
		}
		cfg.RelayKey = key
		generatedRelayKey = key
		changed = true
	}
	if err := cfg.validate(); err != nil {
		return err
	}
	if changed {
		if err := cfg.save(*configPath); err != nil {
			return err
		}
		fmt.Println("config updated (token, allow roots, audit, and approvers preserved)")
	} else {
		fmt.Println("config already current; nothing changed")
	}
	fmt.Printf("relay base url: %s\n", cfg.RelayBaseURL)
	if cfg.VaultIdentityPubkeyB64 != "" {
		fmt.Println("vault fill prompt: identity pinned")
	}
	if cfg.SSHUser != "" {
		fmt.Printf("ssh user: %s (managed authorized_keys: %s)\n", cfg.SSHUser, filepath.Join(cfg.SSHManagedDir, "authorized_keys"))
	}
	if generatedRelayKey != "" {
		fmt.Printf("relay key generated (shown once; configure the relay server with it, it is a mailbox credential, not an approval credential):\n%s\n", generatedRelayKey)
	}
	return nil
}

// --- approve cli (phase 2b enrollment ceremony + approver admin) ---
//
// enrollment is a local ceremony: this cli runs in an elevated window,
// shows a one-time code, oz enters it on the phone at the approval
// origin and registers the passkey, the agent verifies attestation +
// test signature, and this cli shows the credential fingerprint for oz
// to confirm before the key can approve anything.

func cmdApprove(args []string) error {
	if len(args) < 1 {
		return errors.New("usage: local-agent approve enroll|list|revoke|submit|notify-code|notify-revoke ...")
	}
	switch args[0] {
	case "enroll":
		return cmdApproveEnroll(args[1:])
	case "list":
		return cmdApproveList(args[1:])
	case "revoke":
		return cmdApproveRevoke(args[1:])
	case "submit":
		return cmdApproveSubmit(args[1:])
	case "notify-code":
		return cmdApproveNotifyCode(args[1:])
	case "notify-revoke":
		return cmdApproveNotifyRevoke(args[1:])
	}
	return fmt.Errorf("unknown approve subcommand %q (want enroll, list, revoke, submit, notify-code, notify-revoke)", args[0])
}

func cmdApproveEnroll(args []string) error {
	fs := flag.NewFlagSet("approve enroll", flag.ContinueOnError)
	configPath := fs.String("config", defaultConfigPath(), "config file path")
	name := fs.String("name", "", "name for this approver key, e.g. phone (required)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if strings.TrimSpace(*name) == "" {
		return errors.New("--name is required (e.g. --name phone)")
	}
	cfg, err := loadConfigForAdmin(*configPath)
	if err != nil {
		return err
	}
	resp, err := adminCall(cfg, adminRequest{Op: "approve_enroll_start", Name: *name})
	if err != nil {
		return err
	}
	info := resp.Enrollment
	fmt.Printf("enrollment ceremony open for approver %q (expires %s)\n\n", info.Name, info.ExpiresAt)
	fmt.Printf("1. on your phone, open: %s\n", info.ApprovalURL)
	fmt.Println("   or scan:")
	if err := printQRCode(os.Stdout, info.ApprovalURL); err != nil {
		fmt.Println("   (qr unavailable:", err, ")")
	}
	fmt.Printf("2. enter this one-time code: %s\n", info.Code)
	fmt.Printf("3. register the passkey (biometric/pin) when prompted.\n")
	fmt.Printf("4. the page then asks for a test signature; approve that too.\n\n")
	fmt.Println("waiting for the phone (ctrl-c cancels the ceremony)...")
	deadline := time.Now().Add(enrollmentExpiry + 30*time.Second)
	for {
		time.Sleep(2 * time.Second)
		resp, err := adminCall(cfg, adminRequest{Op: "approve_enroll_status"})
		if err != nil {
			return err
		}
		switch resp.Enrollment.State {
		case "test_verified":
			fmt.Printf("\nattestation + test signature verified.\n")
			fmt.Printf("credential fingerprint: %s\n", resp.Enrollment.Fingerprint)
			fmt.Println("confirm this is your phone's key.")
			if !confirmPrompt(bufio.NewReader(os.Stdin), os.Stdout, info.Name) {
				adminCall(cfg, adminRequest{Op: "approve_enroll_cancel"})
				return errors.New("not confirmed; enrollment cancelled, key not activated")
			}
			resp, err := adminCall(cfg, adminRequest{Op: "approve_enroll_confirm"})
			if err != nil {
				return err
			}
			ap := resp.Approvers[0]
			fmt.Printf("approver %q enrolled and active (alg %d, fingerprint %s).\n", ap.Name, ap.Alg, ap.Fingerprint)
			fmt.Println("it can now approve grant proposals from the phone. revoke any time: local-agent approve revoke " + ap.Name)
			return nil
		case "expired", "none":
			return errors.New("enrollment session expired or was cancelled; run approve enroll again")
		}
		if time.Now().After(deadline) {
			adminCall(cfg, adminRequest{Op: "approve_enroll_cancel"})
			return errors.New("enrollment timed out; ceremony cancelled")
		}
	}
}

// confirmPrompt is the enrollment fingerprint confirmation loop (phase
// 2b.1). only an explicit "yes" activates the key; explicit cancel
// words (no/cancel/quit) cancel immediately; anything else — a typo, a
// stray enter, "y" — re-prompts instead of cancelling the whole
// ceremony, up to a bounded number of attempts. eof cancels. the bound
// keeps a stuck or scripted stdin from spinning forever, and the
// ceremony itself expires agent-side regardless.
const confirmMaxAttempts = 5

func confirmPrompt(in *bufio.Reader, out io.Writer, name string) bool {
	for attempt := 1; attempt <= confirmMaxAttempts; attempt++ {
		fmt.Fprintf(out, "type yes to activate approver %q (no/cancel/quit to cancel): ", name)
		answer, err := in.ReadString('\n')
		switch strings.TrimSpace(strings.ToLower(answer)) {
		case "yes":
			return true
		case "no", "cancel", "quit":
			return false
		}
		if err != nil { // eof or read failure with no usable answer
			return false
		}
		if attempt < confirmMaxAttempts {
			fmt.Fprintf(out, "not a yes; the key is not activated yet. %d attempt(s) left.\n", confirmMaxAttempts-attempt)
		}
	}
	fmt.Fprintln(out, "too many non-yes answers; cancelling.")
	return false
}

func cmdApproveList(args []string) error {
	fs := flag.NewFlagSet("approve list", flag.ContinueOnError)
	configPath := fs.String("config", defaultConfigPath(), "config file path")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfg, err := loadConfigForAdmin(*configPath)
	if err != nil {
		return err
	}
	resp, err := adminCall(cfg, adminRequest{Op: "approve_list"})
	if err != nil {
		return err
	}
	if len(resp.Approvers) == 0 {
		fmt.Println("no approver keys enrolled; phone approval cannot succeed until: local-agent approve enroll --name phone")
		return nil
	}
	for _, ap := range resp.Approvers {
		fmt.Printf("%s  status=%s  alg=%d  enrolled=%s  fingerprint=%s\n",
			ap.Name, ap.Status, ap.Alg, ap.EnrolledAt, ap.Fingerprint)
	}
	return nil
}

func cmdApproveRevoke(args []string) error {
	fs := flag.NewFlagSet("approve revoke", flag.ContinueOnError)
	configPath := fs.String("config", defaultConfigPath(), "config file path")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return errors.New("usage: local-agent approve revoke [--config path] <key-name>")
	}
	cfg, err := loadConfigForAdmin(*configPath)
	if err != nil {
		return err
	}
	if _, err := adminCall(cfg, adminRequest{Op: "approve_revoke", Name: fs.Arg(0)}); err != nil {
		return err
	}
	fmt.Printf("approver %q revoked; its signatures refuse from now on\n", fs.Arg(0))
	return nil
}

// cmdApproveSubmit is the paste fallback: a signed message json (from
// the approval page, carried by hand) submitted through the local admin
// channel. verification is identical to the relay path.
func cmdApproveSubmit(args []string) error {
	fs := flag.NewFlagSet("approve submit", flag.ContinueOnError)
	configPath := fs.String("config", defaultConfigPath(), "config file path")
	file := fs.String("file", "", "signed message json file (required)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *file == "" {
		return errors.New("--file is required")
	}
	data, err := os.ReadFile(*file)
	if err != nil {
		return err
	}
	var msg signedMessage
	if err := json.Unmarshal(data, &msg); err != nil {
		return fmt.Errorf("parse signed message: %w", err)
	}
	cfg, err := loadConfigForAdmin(*configPath)
	if err != nil {
		return err
	}
	resp, err := adminCall(cfg, adminRequest{Op: "approve_submit", Message: &msg})
	if err != nil {
		return err
	}
	out, _ := json.MarshalIndent(resp.Result, "", "  ")
	fmt.Println(string(out))
	return nil
}

// cmdApproveNotifyCode mints the one-time push-subscribe code (phase
// 2b.1). the agent registers only the code's hash with the relay; if
// the relay cannot be reached the admin channel returns an error and
// no code is printed, because an unregistered code is not valid.
func cmdApproveNotifyCode(args []string) error {
	fs := flag.NewFlagSet("approve notify-code", flag.ContinueOnError)
	configPath := fs.String("config", defaultConfigPath(), "config file path")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfg, err := loadConfigForAdmin(*configPath)
	if err != nil {
		return err
	}
	resp, err := adminCall(cfg, adminRequest{Op: "approve_notify_code"})
	if err != nil {
		return err
	}
	info := resp.Notify
	fmt.Printf("push subscribe code (one-time, expires %s): %s\n\n", info.ExpiresAt, info.Code)
	fmt.Printf("1. on your phone, open: %s\n", info.ApprovalURL)
	fmt.Println("   or scan:")
	if err := printQRCode(os.Stdout, info.ApprovalURL); err != nil {
		fmt.Println("   (qr unavailable:", err, ")")
	}
	fmt.Println("2. enter the code when the page prompts for it.")
	fmt.Println("3. allow notifications; proposals will buzz this phone.")
	fmt.Println("the code only subscribes this phone to proposal notifications.")
	fmt.Println("it cannot approve anything. revoke subscriptions any time:")
	fmt.Println("  local-agent approve notify-revoke")
	return nil
}

func cmdApproveNotifyRevoke(args []string) error {
	fs := flag.NewFlagSet("approve notify-revoke", flag.ContinueOnError)
	configPath := fs.String("config", defaultConfigPath(), "config file path")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfg, err := loadConfigForAdmin(*configPath)
	if err != nil {
		return err
	}
	if _, err := adminCall(cfg, adminRequest{Op: "approve_notify_revoke"}); err != nil {
		return err
	}
	fmt.Println("all push subscriptions revoked at the relay; proposals will not buzz any phone")
	return nil
}

// cmdUpdateHelper is the detached self-update supervisor (phase
// 2b.2), spawned by the agent after a verified signed update. it is
// not an operator command: it reads the pending-update marker the
// agent wrote, supervises the swap/restart, and rolls back if the
// new binary does not prove health. see update_apply.go.
func cmdUpdateHelper(args []string) error {
	fs := flag.NewFlagSet("update-helper", flag.ContinueOnError)
	pending := fs.String("pending", "", "pending-update marker path (required)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *pending == "" {
		return errors.New("update-helper: --pending is required")
	}
	return runUpdateHelper(*pending)
}

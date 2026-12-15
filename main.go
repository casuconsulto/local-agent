package main

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// local-agent: gated MCP agent. R is the resting state; C/U/D file tools
// (phase 2a) are exposed only under narrow, expiring grants oz issues
// through the local admin channel. exec and screenshot are later cuts
// and do not exist here.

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
  local-agent grants [--config path]
  local-agent revoke <grant-id> [--config path]
  local-agent revoke-all [--config path]
  local-agent token generate [--config path] [--allow-root path]... [--port n] [--node name] [--profile-root path]
  local-agent token rotate [--config path]
  local-agent config ensure [--config path] [--profile-root path]
  local-agent audit verify [--config path] [--file path]
  local-agent version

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
	admin, err := startAdmin(a)
	if err != nil {
		return fmt.Errorf("admin channel: %w (fail closed: not serving)", err)
	}
	defer admin.close()
	srv := newServer(a).httpServer()
	ln, err := listenLoopback(cfg.Port)
	if err != nil {
		return err
	}
	fmt.Printf("local-agent %s serving mcp on http://127.0.0.1:%d/mcp (node %s, %d allow roots, mode R, admin 127.0.0.1:%d)\n",
		version, cfg.Port, cfg.NodeName, len(policy.allowRoots), cfg.AdminPort)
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
	var paths, tools, recursivePaths stringList
	fs.Var(&paths, "path", "path scope directory (repeatable, required)")
	fs.Var(&tools, "tool", "narrow to this write tool (repeatable)")
	fs.Var(&recursivePaths, "recursive-path", "exact path recursive dir_delete may remove (repeatable, must match a --path)")
	if err := fs.Parse(args); err != nil {
		return err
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
	if len(resp.Grants) == 0 {
		fmt.Println("no live grants; agent is in R mode")
		return nil
	}
	for _, g := range resp.Grants {
		fmt.Printf("%s  verbs=%s  expires=%s  paths=%s  reason=%q\n",
			g.ID, strings.Join(g.Verbs, ""),
			g.ExpiresAt.Local().Format("15:04:05"),
			strings.Join(g.Paths, ","), g.Reason)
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
// first install: it records profile_root (and nothing else) without
// touching the token, allow roots, or audit settings.
func cmdConfig(args []string) error {
	if len(args) < 1 || args[0] != "ensure" {
		return errors.New("usage: local-agent config ensure [--config path] [--profile-root path]")
	}
	fs := flag.NewFlagSet("config ensure", flag.ContinueOnError)
	configPath := fs.String("config", defaultConfigPath(), "config file path")
	profileRoot := fs.String("profile-root", "", "oz's user profile to record")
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
	if err := cfg.validate(); err != nil {
		return err
	}
	if changed {
		if err := cfg.save(*configPath); err != nil {
			return err
		}
		fmt.Printf("config updated: profile_root=%s (token and allow roots preserved)\n", cfg.ProfileRoot)
	} else {
		fmt.Println("config already current; nothing changed")
	}
	return nil
}

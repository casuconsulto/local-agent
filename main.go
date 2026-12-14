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

// local-agent phase 1: read-only MCP agent. R is the resting state and the
// only state this build has — C/U/D tools, grants, and exec arrive in
// phase 2 and do not exist here, not even as stubs.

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
	fmt.Print(`local-agent — gated local harness (phase 1: read-only)

usage:
  local-agent serve [--config path]
  local-agent token generate [--config path] [--allow-root path]... [--port n] [--node name]
  local-agent token rotate [--config path]
  local-agent audit verify [--config path] [--file path]
  local-agent version

the agent binds 127.0.0.1 only and is reached through tailscale serve.
write tools do not exist in this build; grants arrive in phase 2.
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
	a := &agent{cfg: cfg, policy: policy, audit: audit, started: time.Now()}
	srv := newServer(a).httpServer()
	ln, err := listenLoopback(cfg.Port)
	if err != nil {
		return err
	}
	fmt.Printf("local-agent %s serving R-only mcp on http://127.0.0.1:%d/mcp (node %s, %d allow roots)\n",
		version, cfg.Port, cfg.NodeName, len(policy.allowRoots))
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
		cfg.applyDefaults()
		if *port != 0 {
			cfg.Port = *port
		}
		if *node != "" {
			cfg.NodeName = *node
		}
		if len(roots) > 0 {
			cfg.AllowRoots = roots
		} else {
			cfg.AllowRoots = defaultAllowRoots()
		}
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
func defaultAllowRoots() []string {
	home, err := os.UserHomeDir()
	if err != nil {
		return nil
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

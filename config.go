package main

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

// config is the on-disk service configuration. the bearer token itself is
// never stored: only its sha256 hash and a short token id for audit entries.
type config struct {
	Port       int      `json:"port"`
	NodeName   string   `json:"node_name,omitempty"`
	TokenID    string   `json:"token_id,omitempty"`
	TokenHash  string   `json:"token_hash,omitempty"`
	AllowRoots []string `json:"allow_roots"`
	DenyPaths  []string `json:"deny_paths,omitempty"`
	AuditPath  string   `json:"audit_path,omitempty"`
	// ProfileRoot is oz's user profile, recorded by the installer. the
	// service runs as a virtual account whose own profile is not oz's,
	// so anything profile-relative (diagnose suspects, grant caps) must
	// resolve against this, never the service account's home.
	ProfileRoot string `json:"profile_root,omitempty"`
	// AdminPort is the loopback grant-issuance channel. separate from
	// Port so tailscale serve (which proxies Port only) can never route
	// to it. see admin.go.
	AdminPort             int    `json:"admin_port,omitempty"`
	GrantDefaultTTLSecond int64  `json:"grant_default_ttl_seconds,omitempty"`
	GrantMaxTTLSecond     int64  `json:"grant_max_ttl_seconds,omitempty"`
	MaxFileReadBytes      int64  `json:"max_file_read_bytes,omitempty"`
	MaxWriteBytes         int64  `json:"max_write_bytes,omitempty"`
	MaxCopyBytes          int64  `json:"max_copy_bytes,omitempty"`
	TrashDir              string `json:"trash_dir,omitempty"`
	MaxDirEntries         int    `json:"max_dir_entries,omitempty"`
	MaxRequestBytes       int64  `json:"max_request_bytes,omitempty"`
	RateLimitPerMinute    int    `json:"rate_limit_per_minute,omitempty"`
	CommandLines          bool   `json:"command_lines_enabled,omitempty"`

	// resolved at load time, not serialized
	configPath string
	configDir  string
}

const defaultPort = 47832

func (c *config) applyDefaults() {
	if c.Port == 0 {
		c.Port = defaultPort
	}
	if c.MaxFileReadBytes == 0 {
		c.MaxFileReadBytes = 1 << 20 // 1 MiB
	}
	if c.MaxDirEntries == 0 {
		c.MaxDirEntries = 500
	}
	if c.AdminPort == 0 {
		c.AdminPort = c.Port + 1
	}
	if c.GrantDefaultTTLSecond == 0 {
		c.GrantDefaultTTLSecond = 30 * 60
	}
	if c.GrantMaxTTLSecond == 0 {
		c.GrantMaxTTLSecond = 60 * 60
	}
	if c.MaxWriteBytes == 0 {
		c.MaxWriteBytes = 1 << 20 // 1 MiB of text per create/write
	}
	if c.MaxCopyBytes == 0 {
		c.MaxCopyBytes = 256 << 20
	}
	if c.MaxRequestBytes == 0 {
		// sized to carry a max_write_bytes content payload as json
		c.MaxRequestBytes = 2 << 20
	}
	if c.TrashDir == "" && c.configDir != "" {
		c.TrashDir = filepath.Join(c.configDir, "trash")
	}
	if c.RateLimitPerMinute == 0 {
		c.RateLimitPerMinute = 120
	}
	if c.NodeName == "" {
		if h, err := os.Hostname(); err == nil {
			c.NodeName = h
		}
	}
	if c.AuditPath == "" && c.configDir != "" {
		c.AuditPath = filepath.Join(c.configDir, "audit.jsonl")
	}
}

func (c *config) validate() error {
	if c.Port < 1 || c.Port > 65535 {
		return fmt.Errorf("port %d out of range", c.Port)
	}
	if c.MaxFileReadBytes < 1 || c.MaxFileReadBytes > 64<<20 {
		return errors.New("max_file_read_bytes out of range (1..64MiB)")
	}
	if c.MaxDirEntries < 1 || c.MaxDirEntries > 10000 {
		return errors.New("max_dir_entries out of range (1..10000)")
	}
	if c.AdminPort < 1 || c.AdminPort > 65535 || c.AdminPort == c.Port {
		return errors.New("admin_port must be a valid port distinct from port")
	}
	if c.GrantDefaultTTLSecond < 1 || c.GrantMaxTTLSecond < c.GrantDefaultTTLSecond ||
		c.GrantMaxTTLSecond > 24*3600 {
		return errors.New("grant ttl config invalid: need 1 <= default <= max <= 24h")
	}
	if c.MaxWriteBytes < 1 || c.MaxWriteBytes > 64<<20 {
		return errors.New("max_write_bytes out of range (1..64MiB)")
	}
	if c.MaxCopyBytes < 1 || c.MaxCopyBytes > 4<<30 {
		return errors.New("max_copy_bytes out of range")
	}
	if c.MaxRequestBytes < 1024 || c.MaxRequestBytes > 16<<20 {
		return errors.New("max_request_bytes out of range (1KiB..16MiB)")
	}
	if c.ProfileRoot != "" && !filepath.IsAbs(expandPath(c.ProfileRoot)) {
		return fmt.Errorf("profile_root %q is not absolute", c.ProfileRoot)
	}
	if c.RateLimitPerMinute < 1 || c.RateLimitPerMinute > 100000 {
		return errors.New("rate_limit_per_minute out of range")
	}
	for _, r := range c.AllowRoots {
		if !filepath.IsAbs(expandPath(r)) {
			return fmt.Errorf("allow root %q is not absolute", r)
		}
	}
	return nil
}

func loadConfig(path string) (*config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var c config
	dec := json.NewDecoder(strings.NewReader(string(data)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil {
		return nil, fmt.Errorf("parse config: %w", err)
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	c.configPath = abs
	c.configDir = filepath.Dir(abs)
	c.applyDefaults()
	if err := c.validate(); err != nil {
		return nil, err
	}
	return &c, nil
}

func (c *config) save(path string) error {
	abs, err := filepath.Abs(path)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(abs), 0o700); err != nil {
		return err
	}
	out := *c
	out.configPath, out.configDir = "", ""
	data, err := json.MarshalIndent(&out, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	tmp := abs + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, abs)
}

// defaultConfigPath is where serve/token look when --config is omitted.
func defaultConfigPath() string {
	if runtime.GOOS == "windows" {
		if pd := os.Getenv("ProgramData"); pd != "" {
			return filepath.Join(pd, "local-agent", "config.json")
		}
		return filepath.Join(`C:\ProgramData`, "local-agent", "config.json")
	}
	if x := os.Getenv("XDG_CONFIG_HOME"); x != "" {
		return filepath.Join(x, "local-agent", "config.json")
	}
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".config", "local-agent", "config.json")
}

// expandPath expands ~, $VAR and %VAR% references in config paths.
func expandPath(p string) string {
	if p == "~" || strings.HasPrefix(p, "~/") || strings.HasPrefix(p, `~\`) {
		if home, err := os.UserHomeDir(); err == nil {
			p = filepath.Join(home, p[1:])
		}
	}
	p = os.ExpandEnv(p)
	// windows-style %VAR% (also useful in configs written by install.ps1)
	for {
		i := strings.Index(p, "%")
		if i < 0 {
			break
		}
		j := strings.Index(p[i+1:], "%")
		if j < 0 {
			break
		}
		name := p[i+1 : i+1+j]
		val, ok := os.LookupEnv(name)
		if !ok {
			break
		}
		p = p[:i] + val + p[i+1+j+1:]
	}
	return p
}

func hashToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// newToken returns a fresh bearer token, its audit id, and its stored hash.
func newToken() (token, id, hash string, err error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", "", "", err
	}
	token = "la_" + hex.EncodeToString(buf)
	idBuf := make([]byte, 4)
	if _, err := rand.Read(idBuf); err != nil {
		return "", "", "", err
	}
	id = "tok-" + hex.EncodeToString(idBuf)
	return token, id, hashToken(token), nil
}

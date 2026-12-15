package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

// pathPolicy decides what the read tools may touch. phase 1 is R-only, but
// the policy is written as the permanent gate: allow roots bound every
// tool, the denylist binds even inside allow roots, and every check runs
// on the canonical (symlink/junction-resolved) path.
type pathPolicy struct {
	allowRoots []string // canonical
	denyPaths  []string // canonical, config-supplied + config dir
}

func newPathPolicy(cfg *config) (*pathPolicy, error) {
	p := &pathPolicy{}
	for _, r := range cfg.AllowRoots {
		canon, err := canonicalize(expandPath(r))
		if err != nil {
			return nil, fmt.Errorf("allow root %q: %w", r, err)
		}
		p.allowRoots = append(p.allowRoots, canon)
	}
	deny := append([]string{}, cfg.DenyPaths...)
	if cfg.configDir != "" {
		deny = append(deny, cfg.configDir) // agent's own config/audit dir
	}
	for _, d := range deny {
		canon, err := canonicalize(expandPath(d))
		if err != nil {
			continue // a deny path that cannot canonicalize still gets name checks
		}
		p.denyPaths = append(p.denyPaths, canon)
	}
	return p, nil
}

// canonicalize resolves ., .., symlinks and junctions. for a path that does
// not exist yet it resolves the deepest existing ancestor and reattaches
// the remainder, so escape checks still see the real destination tree.
func canonicalize(path string) (string, error) {
	if !filepath.IsAbs(path) {
		return "", errors.New("path must be absolute")
	}
	path = filepath.Clean(path)
	rest := []string{}
	cur := path
	for {
		if resolved, err := filepath.EvalSymlinks(cur); err == nil {
			for i := len(rest) - 1; i >= 0; i-- {
				resolved = filepath.Join(resolved, rest[i])
			}
			return longPath(filepath.Clean(resolved)), nil
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return "", fmt.Errorf("cannot canonicalize %q", path)
		}
		rest = append(rest, filepath.Base(cur))
		cur = parent
	}
}

// normalizeForCompare folds case on windows and unifies separators, so
// C:\Users\OZ\Downloads and c:/users/oz/downloads compare equal there.
func normalizeForCompare(path string) string {
	p := filepath.Clean(path)
	if runtime.GOOS == "windows" {
		p = strings.ToLower(strings.ReplaceAll(p, "/", `\`))
	}
	return p
}

func within(root, path string) bool {
	return withinFold(root, path, runtime.GOOS == "windows")
}

// withinFold is within with explicit case-folding, so windows semantics
// are fixture-testable on any os. separators unify to / when folding.
func withinFold(root, path string, fold bool) bool {
	norm := func(p string) string {
		if fold {
			return normalizeCanonicalPath(p, true)
		}
		return filepath.Clean(p)
	}
	r := norm(root)
	p := norm(path)
	if p == r {
		return true
	}
	sep := string(filepath.Separator)
	if fold {
		sep = "/"
	}
	if !strings.HasSuffix(r, sep) {
		r += sep
	}
	return strings.HasPrefix(p, r)
}

// denySegments are directory names that are never readable, anywhere.
var denySegments = map[string]bool{
	".ssh": true, ".gnupg": true, ".aws": true, ".azure": true,
	".kube": true, ".password-store": true,
	"bitwarden": true, "1password": true, "keepass": true,
}

// denySegmentSequences are multi-segment path fragments (browser profiles
// and password-manager data) that are never readable.
var denySegmentSequences = [][]string{
	{"google", "chrome", "user data"},
	{"microsoft", "edge", "user data"},
	{"brave-browser", "user data"},
	{"mozilla", "firefox", "profiles"},
	{"mozilla", "firefox", "profile"},
	{"opera software"},
	{"vivaldi", "user data"},
	{"chromium", "user data"},
}

// deniedName reports whether a single file/dir basename matches the secret
// name patterns: .env*, keys, tokens, secrets, credentials, vaults.
func deniedName(base string) bool {
	b := strings.ToLower(base)
	switch {
	case b == ".env" || strings.HasPrefix(b, ".env."):
		return true
	case strings.HasPrefix(b, "id_rsa") || strings.HasPrefix(b, "id_ed25519") ||
		strings.HasPrefix(b, "id_ecdsa") || strings.HasPrefix(b, "id_dsa"):
		return true
	}
	for _, suf := range []string{".pem", ".key", ".pfx", ".p12", ".kdbx", ".keystore", ".jks"} {
		if strings.HasSuffix(b, suf) {
			return true
		}
	}
	for _, frag := range []string{"token", "secret", "credential", "password", "passwd", "private_key", "privatekey", "api_key", "apikey"} {
		if strings.Contains(b, frag) {
			return true
		}
	}
	return false
}

// deniedByName checks every segment of a canonical path against the
// denylist name rules. case-insensitive on every os: erring toward refusal
// costs nothing here.
func deniedByName(canon string) (string, bool) {
	parts := strings.FieldsFunc(canon, func(r rune) bool { return r == '/' || r == '\\' })
	lower := make([]string, len(parts))
	for i, p := range parts {
		lower[i] = strings.ToLower(p)
	}
	for _, seg := range lower {
		if denySegments[seg] {
			return seg, true
		}
	}
	for _, seq := range denySegmentSequences {
		for i := 0; i+len(seq) <= len(lower); i++ {
			match := true
			for j, s := range seq {
				if lower[i+j] != s {
					match = false
					break
				}
			}
			if match {
				return strings.Join(seq, "/"), true
			}
		}
	}
	if len(parts) > 0 && deniedName(parts[len(parts)-1]) {
		return parts[len(parts)-1], true
	}
	return "", false
}

var (
	errOutsideAllowRoots = errors.New("path is outside the allow roots")
	errDenied            = errors.New("path is on the denylist")
)

// checkRead canonicalizes path and enforces allow roots + denylist.
// it returns the canonical path tools must actually open, so the checked
// path and the used path are the same string.
func (p *pathPolicy) checkRead(path string) (string, error) {
	if path == "" {
		return "", errors.New("path is required")
	}
	canon, err := canonicalize(expandPath(path))
	if err != nil {
		return "", err
	}
	if why, denied := deniedByName(canon); denied {
		return "", fmt.Errorf("%w: %s", errDenied, why)
	}
	for _, d := range p.denyPaths {
		if within(d, canon) {
			return "", fmt.Errorf("%w: agent config/audit tree or configured deny path", errDenied)
		}
	}
	for _, root := range p.allowRoots {
		if within(root, canon) {
			return canon, nil
		}
	}
	return "", errOutsideAllowRoots
}

// checkWrite is checkRead under a write name: allow roots and denylist
// bind writes exactly as they bind reads. grant scope is checked
// separately by the caller; both must pass.
func (p *pathPolicy) checkWrite(path string) (string, error) {
	return p.checkRead(path)
}

// checkDiagnosePath is for the fixed diagnose catalog only: catalog paths
// may sit outside the allow roots (caches live in AppData), but the
// denylist still binds, and callers may only report sizes/metadata for
// these, never contents.
func (p *pathPolicy) checkDiagnosePath(path string) (string, error) {
	canon, err := canonicalize(expandPath(path))
	if err != nil {
		return "", err
	}
	if why, denied := deniedByName(canon); denied {
		return "", fmt.Errorf("%w: %s", errDenied, why)
	}
	for _, d := range p.denyPaths {
		if within(d, canon) {
			return "", errDenied
		}
	}
	return canon, nil
}

// pathExists is a small helper for catalog construction.
func pathExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}
